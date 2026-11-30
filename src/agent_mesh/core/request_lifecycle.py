"""Truthful request lifecycle and deterministic hygiene projections."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from agent_mesh.store.sqlite import json_loads


REQUEST_HYGIENE_SCHEMA = "agent-mesh.request-hygiene.v1"
REQUEST_STATUS_SCHEMA = "agent-mesh.request-status.v1"
REQUEST_LIFECYCLE_STATES = ("waiting_for_response", "response_recorded", "closed")
REQUEST_HYGIENE_ACTIONS = ("keep_open", "snooze")
REQUEST_HYGIENE_VIEWS = ("needs_review", "kept_open", "snoozed", "not_applicable")
MAX_REQUEST_LIFECYCLE_ROWS = 500
MAX_REQUEST_LIFECYCLE_SCAN = 10_000


class RequestLifecycleError(ValueError):
    """Raised when lifecycle query or hygiene input is invalid."""


def parse_utc(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise RequestLifecycleError(f"invalid UTC timestamp: {value}") from exc
    if parsed.tzinfo is None:
        raise RequestLifecycleError(f"UTC timestamp lacks timezone: {value}")
    return parsed.astimezone(UTC)


def validate_request_hygiene_payload(
    payload: dict[str, Any],
    *,
    request_id: str,
) -> dict[str, Any]:
    """Validate and normalize one append-only request-hygiene event payload."""

    if payload.get("schema") != REQUEST_HYGIENE_SCHEMA:
        raise RequestLifecycleError("request hygiene schema is invalid")
    if str(payload.get("request_id") or "").strip() != request_id:
        raise RequestLifecycleError("request hygiene request_id does not match the event")
    action = str(payload.get("action") or "").strip()
    if action not in REQUEST_HYGIENE_ACTIONS:
        raise RequestLifecycleError("request hygiene action must be keep_open or snooze")
    actor = str(payload.get("actor") or "").strip()
    reason = str(payload.get("reason") or "").strip()
    if not actor or not reason:
        raise RequestLifecycleError("request hygiene actor and reason are required")
    if len(reason.encode("utf-8")) > 2_000:
        raise RequestLifecycleError("request hygiene reason exceeds 2000 bytes")
    until_utc = str(payload.get("until_utc") or "").strip()
    if action == "snooze":
        if not until_utc:
            raise RequestLifecycleError("snooze requires until_utc")
        parse_utc(until_utc)
    elif until_utc:
        raise RequestLifecycleError("keep_open must not include until_utc")
    expected_latest_response_id = str(
        payload.get("expected_latest_response_id") or ""
    ).strip()
    if not expected_latest_response_id:
        raise RequestLifecycleError("request hygiene requires expected_latest_response_id")
    return {
        "schema": REQUEST_HYGIENE_SCHEMA,
        "request_id": request_id,
        "action": action,
        "until_utc": until_utc,
        "reason": reason,
        "actor": actor,
        "expected_latest_response_id": expected_latest_response_id,
        "human_source": str(payload.get("human_source") or "").strip(),
        "approval_authority_mode": str(payload.get("approval_authority_mode") or "").strip(),
        "approval_authority_revision": str(
            payload.get("approval_authority_revision") or ""
        ).strip(),
    }


def request_lifecycle_report(
    conn,
    *,
    state: str = "",
    hygiene: str = "",
    query: str = "",
    minimum_age_days: int = 0,
    include_snoozed: bool = False,
    limit: int = 100,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Return one bounded, deterministic lifecycle and hygiene report."""

    if state and state not in REQUEST_LIFECYCLE_STATES:
        raise RequestLifecycleError(f"unsupported request lifecycle state: {state}")
    if hygiene and hygiene not in REQUEST_HYGIENE_VIEWS:
        raise RequestLifecycleError(f"unsupported request hygiene view: {hygiene}")
    if not 1 <= limit <= MAX_REQUEST_LIFECYCLE_ROWS:
        raise RequestLifecycleError(
            f"request lifecycle limit must be between 1 and {MAX_REQUEST_LIFECYCLE_ROWS}"
        )
    if minimum_age_days < 0 or minimum_age_days > 36500:
        raise RequestLifecycleError("minimum request age must be between 0 and 36500 days")
    now = parse_utc(now_utc) if now_utc else datetime.now(UTC)
    normalized_now = now.isoformat()
    state_counts = {name: 0 for name in REQUEST_LIFECYCLE_STATES}
    for row in conn.execute(
        "SELECT lifecycle_state, COUNT(*) AS count FROM request_lifecycle "
        "GROUP BY lifecycle_state"
    ).fetchall():
        state_counts[str(row["lifecycle_state"])] = int(row["count"])

    sql = (
        "SELECT lifecycle.*, messages.title, messages.sender, messages.recipients_json, "
        "messages.feature_id, messages.workflow_origin, messages.status "
        "FROM request_lifecycle AS lifecycle "
        "JOIN messages ON messages.id=lifecycle.request_id AND messages.kind='request' "
        "WHERE 1=1"
    )
    params: list[Any] = []
    if state:
        sql += " AND lifecycle.lifecycle_state=?"
        params.append(state)
    if query:
        sql += (
            " AND (lifecycle.request_id LIKE ? OR messages.title LIKE ? "
            "OR messages.sender LIKE ? OR messages.feature_id LIKE ?)"
        )
        like = f"%{query.strip()}%"
        params.extend((like, like, like, like))
    sql += " ORDER BY lifecycle.activity_utc DESC, lifecycle.request_id LIMIT ?"
    params.append(MAX_REQUEST_LIFECYCLE_SCAN + 1)
    candidates = conn.execute(sql, params).fetchall()
    scan_truncated = len(candidates) > MAX_REQUEST_LIFECYCLE_SCAN
    candidates = candidates[:MAX_REQUEST_LIFECYCLE_SCAN]

    hygiene_counts = {"needs_review": 0, "kept_open": 0, "snoozed": 0}
    age_buckets = {
        name: {"under_1d": 0, "days_1_7": 0, "days_8_30": 0, "days_31_90": 0, "over_90d": 0}
        for name in REQUEST_LIFECYCLE_STATES
    }
    oldest_age_seconds = {name: 0 for name in REQUEST_LIFECYCLE_STATES}
    selected: list[dict[str, Any]] = []
    matched = 0
    for row in candidates:
        lifecycle_state = str(row["lifecycle_state"])
        anchor = str(
            row[
                "opened_utc"
                if lifecycle_state == "waiting_for_response"
                else "latest_response_utc"
                if lifecycle_state == "response_recorded"
                else "closed_utc"
            ]
            or row["activity_utc"]
        )
        age_seconds = max(0, int((now - parse_utc(anchor)).total_seconds()))
        oldest_age_seconds[lifecycle_state] = max(
            oldest_age_seconds[lifecycle_state], age_seconds
        )
        age_buckets[lifecycle_state][_age_bucket(age_seconds)] += 1
        hygiene_view = _hygiene_view(row, now)
        if lifecycle_state == "response_recorded":
            hygiene_counts[hygiene_view] += 1
        if hygiene and hygiene_view != hygiene:
            continue
        if not include_snoozed and hygiene_view == "snoozed":
            continue
        if age_seconds < minimum_age_days * 86400:
            continue
        matched += 1
        if len(selected) >= limit:
            continue
        selected.append(
            {
                "request_id": row["request_id"],
                "title": row["title"] or "",
                "sender": row["sender"],
                "recipients": json_loads(row["recipients_json"], []),
                "feature": row["feature_id"] or "",
                "workflow_origin": row["workflow_origin"] or "",
                "status": row["status"],
                "lifecycle_state": lifecycle_state,
                "opened_utc": row["opened_utc"],
                "latest_response_id": row["latest_response_id"] or "",
                "latest_response_utc": row["latest_response_utc"] or "",
                "closed_utc": row["closed_utc"] or "",
                "activity_utc": row["activity_utc"],
                "age_seconds": age_seconds,
                "age_bucket": _age_bucket(age_seconds),
                "hygiene_view": hygiene_view,
                "hygiene_action": row["hygiene_action"] or "",
                "hygiene_until_utc": row["hygiene_until_utc"] or "",
                "hygiene_reason": row["hygiene_reason"] or "",
                "hygiene_actor": row["hygiene_actor"] or "",
                "unreviewed_response_recorded": bool(
                    lifecycle_state == "response_recorded" and not row["hygiene_event_seq"]
                ),
            }
        )
    return {
        "schema": "agent-mesh.request-lifecycle-report.v1",
        "privacy_class": "project_private",
        "complete": not scan_truncated,
        "as_of_utc": normalized_now,
        "counts": state_counts,
        "hygiene_counts": hygiene_counts,
        "age_buckets": age_buckets,
        "oldest_age_seconds": oldest_age_seconds,
        "filters": {
            "state": state,
            "hygiene": hygiene,
            "query": query.strip(),
            "minimum_age_days": minimum_age_days,
            "include_snoozed": include_snoozed,
            "limit": limit,
        },
        "matched": matched,
        "returned": len(selected),
        "omitted": max(0, matched - len(selected)),
        "scan_truncated": scan_truncated,
        "items": selected,
        "diagnostics": (
            [f"request lifecycle scan exceeded {MAX_REQUEST_LIFECYCLE_SCAN} rows"]
            if scan_truncated
            else []
        ),
    }


def _hygiene_view(row, now: datetime) -> str:
    if str(row["lifecycle_state"]) != "response_recorded":
        return "not_applicable"
    action = str(row["hygiene_action"] or "")
    if action == "keep_open":
        return "kept_open"
    if action == "snooze" and row["hygiene_until_utc"]:
        if parse_utc(str(row["hygiene_until_utc"])) > now:
            return "snoozed"
    return "needs_review"


def _age_bucket(age_seconds: int) -> str:
    days = age_seconds / 86400
    if days < 1:
        return "under_1d"
    if days < 8:
        return "days_1_7"
    if days < 31:
        return "days_8_30"
    if days < 91:
        return "days_31_90"
    return "over_90d"
