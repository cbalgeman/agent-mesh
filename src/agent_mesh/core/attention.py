"""Bounded, read-only Attention projection and reviewed-cursor helpers."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any, Iterable, Mapping

from agent_mesh.core.backlog_attention import (
    BacklogAttentionError,
    backlog_status_is_terminal,
    derive_active_backlog_attention_provenances,
    normalize_backlog_human_attention,
)
from agent_mesh.core.backlog_tracking import (
    legacy_attention_revision_sha256,
    reduce_backlog_tracking,
)
from agent_mesh.core.agent_notifications import (
    AgentNotificationError,
    public_agent_outcome_notification,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.human_actions import (
    ATTENTION_LABELS,
    HumanActionSchemaError,
    MAX_BLOCKERS,
    _normalize_blockers,
    human_action_reference_freshness,
)
from agent_mesh.core.decision_import_triage import decision_import_provenance
from agent_mesh.core.request_lifecycle import parse_utc
from agent_mesh.message_packet import public_instance_handle_for_id
from agent_mesh.store.sqlite import json_loads


ATTENTION_SCHEMA = "agent-mesh.attention.v1"
ATTENTION_CURSOR_SCHEMA = "agent-mesh.attention-reviewed-cursor.v1"
ATTENTION_SOURCES = ("human_action", "backlog", "request", "decision", "dispatch")
ATTENTION_CODES = tuple(ATTENTION_LABELS)
MAX_ATTENTION_ITEMS = 100
MAX_ATTENTION_PROJECTS = 32
MAX_ATTENTION_CURSOR_BYTES = 32 * 1024
FAILED_DISPATCH_STATUSES = ("failed", "timed_out", "parent_lost")
RECENTLY_RESOLVED_WINDOW_DAYS = 7
MAX_RECENTLY_RESOLVED_ITEMS = 50
MAX_RECENT_NOTIFICATION_DIAGNOSTICS = 20


class AttentionError(ValueError):
    """Raised when an Attention selector or reviewed cursor is invalid."""


def project_attention_items(
    conn,
    *,
    recipient: str,
    approval_identities: Iterable[str],
    project: Mapping[str, str],
    records: Iterable[Mapping[str, Any]] = (),
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Project exact actionable records from one verified repository snapshot."""

    normalized_recipient = recipient.strip()
    if not normalized_recipient:
        raise AttentionError("Attention requires one exact human recipient")
    now = parse_utc(now_utc) if now_utc else datetime.now(UTC)
    items: list[dict[str, Any]] = []
    backlog_human_action_ids: set[str] = set()
    stale_count = 0
    legacy_decision_candidate_count = 0
    configuration_row = conn.execute(
        "SELECT revision_sha256 FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    current_configuration_revision = (
        str(configuration_row["revision_sha256"])
        if configuration_row is not None
        else ""
    )
    backlog_attention_provenance = derive_active_backlog_attention_provenances(records)
    backlog_tracking = reduce_backlog_tracking(records)

    for row in conn.execute(
        "SELECT * FROM human_actions WHERE state='pending' AND recipient=? "
        "ORDER BY event_seq, action_id",
        (normalized_recipient,),
    ).fetchall():
        attention_code = str(row["attention_code"] or "A2")
        if attention_code not in ATTENTION_CODES:
            attention_code = "A2"
        source_ref = json_loads(row["source_ref_json"], {})
        if (
            isinstance(source_ref, dict)
            and source_ref.get("kind") == "canonical_reference"
            and source_ref.get("domain") == "backlog"
            and source_ref.get("public_id")
        ):
            backlog_human_action_ids.add(str(source_ref["public_id"]))
        freshness = human_action_reference_freshness(conn, source_ref)
        stale = str(freshness["status"]) not in {
            "current",
            "version_bound_not_refetched",
        }
        stale_count += int(stale)
        blockers = json_loads(row["blockers_json"], [])
        projected_blockers, blockers_omitted = _project_human_action_blockers(
            conn, blockers
        )
        authored_revision = conn.execute(
            "SELECT authored_utc FROM human_action_revisions "
            "WHERE action_id=? AND revision_number=? AND revision_sha256=?",
            (str(row["action_id"]), int(row["revision_number"]), str(row["revision_sha256"])),
        ).fetchone()
        authored_utc = (
            str(authored_revision["authored_utc"])
            if authored_revision is not None
            else str(row["updated_utc"])
        )
        raw_urgency = json_loads(row["urgency_json"], {})
        urgency = _project_urgency(raw_urgency)
        urgency_sort_value = _effective_urgency_sort_value(
            urgency, blockers, projected_blockers, blockers_omitted
        )
        items.append(
            _item(
                source="human_action",
                record_type="human_action",
                record_id=str(row["action_id"]),
                title=str(row["ask"]),
                summary=str(row["reason"]),
                attention_code=attention_code,
                attention_basis=(
                    str(row["attention_origin"] or "unranked")
                    if row["attention_code"]
                    else "default_next_review"
                ),
                recipient=normalized_recipient,
                project=project,
                status="pending",
                blocker=bool(blockers),
                blocker_reason=(
                    "; ".join(str(item.get("reason") or "") for item in blockers[:3])
                    if isinstance(blockers, list)
                    else ""
                ),
                blockers=projected_blockers,
                blockers_omitted=blockers_omitted,
                source_context=_project_human_action_source_context(conn, source_ref),
                created_utc=str(row["created_utc"]),
                updated_utc=authored_utc,
                queue_updated_utc=str(row["updated_utc"]),
                event_seq=int(row["event_seq"]),
                relative_order=int(row["relative_order"]),
                human_pinned=bool(row["human_pinned"]),
                revision_sha256=str(row["revision_sha256"]),
                revision_number=int(row["revision_number"]),
                urgency=urgency,
                urgency_sort_value=urgency_sort_value,
                curation_revision_sha256=str(row["curation_revision_sha256"]),
                configuration_revision_sha256=current_configuration_revision,
                stale=stale,
                author=str(row["author"]),
                author_instance=public_instance_handle_for_id(
                    conn,
                    str(row["author_instance_id"] or ""),
                ),
            )
        )

    for row in conn.execute("SELECT * FROM backlog_items ORDER BY event_seq, id").fetchall():
        status = str(row["status"] or "")
        item_id = str(row["id"])
        active_tracking = backlog_tracking.active.get(item_id)
        if (
            active_tracking is not None
            and active_tracking.recipient == normalized_recipient
            and item_id not in backlog_human_action_ids
        ):
            items.append(
                _item(
                    source="backlog",
                    record_type="backlog",
                    record_id=item_id,
                    title=str(row["title"]),
                    summary=active_tracking.reason,
                    attention_code="",
                    attention_label=f"Tracking requested by {active_tracking.recipient}",
                    attention_basis="direct_human_backlog_tracking",
                    recipient=normalized_recipient,
                    project=project,
                    status=status,
                    blocker=False,
                    blocker_reason="",
                    created_utc=active_tracking.occurred_utc,
                    updated_utc=active_tracking.occurred_utc,
                    event_seq=active_tracking.event_seq,
                    readiness="tracking",
                    actionable=False,
                    human_pinned=True,
                    author=active_tracking.actor,
                    author_instance="",
                    revision_sha256=active_tracking.revision_sha256,
                    configuration_revision_sha256=current_configuration_revision,
                )
            )
            continue
        if backlog_status_is_terminal(status):
            continue
        meta = json_loads(row["meta_json"], {})
        raw_attention = meta.get("human_attention") if isinstance(meta, dict) else None
        try:
            human_attention = normalize_backlog_human_attention(raw_attention)
        except BacklogAttentionError:
            continue
        if (
            not human_attention["required"]
            or human_attention["recipient"] != normalized_recipient
            or str(row["id"]) in backlog_human_action_ids
        ):
            continue
        provenance = backlog_attention_provenance.get(str(row["id"]))
        if provenance is not None:
            legacy_revision = legacy_attention_revision_sha256(
                human_attention, provenance
            )
            if (
                backlog_tracking.withdrawn_legacy_revisions.get(item_id)
                == legacy_revision
            ):
                continue
        author = str(provenance["actor"]) if provenance is not None else ""
        resolved_author_instance = (
            public_instance_handle_for_id(
                conn,
                str(provenance["actor_instance_id"]),
            )
            if provenance is not None
            else ""
        )
        author_instance = (
            ""
            if resolved_author_instance == "[unknown-instance]"
            else resolved_author_instance
        )
        items.append(
            _item(
                source="backlog",
                record_type="backlog",
                record_id=str(row["id"]),
                title=str(row["title"]),
                summary=str(human_attention["reason"]),
                attention_code="",
                attention_label="Legacy ask — readiness unverified",
                attention_basis="legacy_backlog_human_attention",
                recipient=normalized_recipient,
                project=project,
                status=status,
                blocker=False,
                blocker_reason="",
                created_utc=(
                    str(provenance["occurred_utc"])
                    if provenance is not None
                    else str(row["created_utc"])
                ),
                updated_utc=(
                    str(provenance["occurred_utc"])
                    if provenance is not None
                    else str(row["updated_utc"])
                ),
                event_seq=(
                    int(provenance["event_seq"])
                    if provenance is not None
                    else int(row["event_seq"])
                ),
                readiness="unverified",
                actionable=False,
                author=author,
                author_instance=author_instance,
            )
        )

    request_rows = conn.execute(
        "SELECT lifecycle.*, messages.title, messages.sender, messages.recipients_json "
        "FROM request_lifecycle AS lifecycle JOIN messages "
        "ON messages.id=lifecycle.request_id AND messages.kind='request' "
        "WHERE lifecycle.lifecycle_state='waiting_for_response' "
        "ORDER BY lifecycle.activity_event_seq, lifecycle.request_id"
    ).fetchall()
    for row in request_rows:
        if normalized_recipient not in set(json_loads(row["recipients_json"], [])):
            continue
        items.append(
            _item(
                source="request",
                record_type="message",
                record_id=str(row["request_id"]),
                title=str(row["title"] or row["request_id"]),
                summary=f"Awaiting a response from {normalized_recipient}",
                attention_code="A2",
                attention_basis="unanswered_human_address",
                recipient=normalized_recipient,
                project=project,
                status="waiting_for_response",
                blocker=False,
                blocker_reason="",
                created_utc=str(row["opened_utc"]),
                updated_utc=str(row["activity_utc"]),
                event_seq=int(row["activity_event_seq"]),
                author=str(row["sender"] or ""),
            )
        )

    if normalized_recipient in set(approval_identities):
        for row in conn.execute(
            "SELECT * FROM decisions WHERE status='proposed' ORDER BY event_seq, human_id"
        ).fetchall():
            meta = json_loads(row["meta_json"], {})
            if isinstance(meta, dict) and decision_import_provenance(row, meta) is not None:
                legacy_decision_candidate_count += 1
                continue
            items.append(
                _item(
                    source="decision",
                    record_type="decision",
                    record_id=str(row["human_id"]),
                    title=str(row["title"]),
                    summary=f"Proposed {row['tier']} decision requires human review",
                    attention_code="A2",
                    attention_basis="proposed_decision",
                    recipient=normalized_recipient,
                    project=project,
                    status="proposed",
                    blocker=False,
                    blocker_reason="",
                    created_utc=str(row["proposed_utc"]),
                    updated_utc=str(row["proposed_utc"]),
                    event_seq=int(row["event_seq"]),
                )
            )

        placeholders = ",".join("?" for _ in FAILED_DISPATCH_STATUSES)
        dispatch_rows = conn.execute(
            "SELECT runs.*, messages.title FROM dispatch_runs AS runs "
            "LEFT JOIN messages ON messages.id=runs.input_message_id "
            "JOIN request_lifecycle AS lifecycle "
            "ON lifecycle.request_id=runs.input_message_id "
            f"WHERE runs.status IN ({placeholders}) "
            "AND messages.sender=? "
            "AND lifecycle.lifecycle_state='waiting_for_response' "
            "AND ((runs.policy_id IS NOT NULL AND runs.event_seq=(SELECT MAX(newer.event_seq) "
            "FROM dispatch_runs AS newer WHERE newer.policy_id=runs.policy_id)) "
            "OR (runs.policy_id IS NULL AND runs.event_seq=(SELECT MAX(newer.event_seq) "
            "FROM dispatch_runs AS newer WHERE newer.policy_id IS NULL "
            "AND newer.input_message_id=runs.input_message_id))) "
            "ORDER BY runs.event_seq, runs.run_id",
            (*FAILED_DISPATCH_STATUSES, normalized_recipient),
        ).fetchall()
        for row in dispatch_rows:
            status = str(row["status"])
            terminal_code = str(row["terminal_code"] or row["error_class"] or status)
            items.append(
                _item(
                    source="dispatch",
                    record_type="dispatch",
                    record_id=str(row["policy_id"] or row["run_id"]),
                    title=str(row["title"] or row["input_message_id"]),
                    summary=_dispatch_failure_summary(terminal_code, status=status),
                    attention_code="A2",
                    attention_basis="human_initiated_unresolved_failed_dispatch",
                    recipient=normalized_recipient,
                    project=project,
                    status=status,
                    blocker=False,
                    blocker_reason="",
                    created_utc=str(row["planned_utc"] or row["failed_utc"]),
                    updated_utc=str(row["failed_utc"] or row["planned_utc"]),
                    event_seq=int(row["event_seq"]),
                )
            )

    snoozed_count = int(
        conn.execute(
            "SELECT COUNT(*) FROM request_lifecycle WHERE lifecycle_state='response_recorded' "
            "AND hygiene_action='snooze' AND hygiene_until_utc>?",
            (now.isoformat(),),
        ).fetchone()[0]
    )
    for item in items:
        age_seconds = max(
            0,
            int((now - parse_utc(str(item["updated_utc"]))).total_seconds()),
        )
        item["age_seconds"] = age_seconds
        item["age_bucket"] = _age_bucket(age_seconds)
    items.sort(key=attention_sort_key)
    source_counts = {source: 0 for source in ATTENTION_SOURCES}
    for item in items:
        source_counts[item["source"]] += 1
    return {
        "items": items,
        "source_counts": source_counts,
        "snoozed_count": snoozed_count,
        "stale_count": stale_count,
        "legacy_decision_candidate_count": legacy_decision_candidate_count,
    }
def project_recently_resolved_attention_items(
    conn,
    *,
    recipient: str,
    approval_identities: Iterable[str],
    project: Mapping[str, str],
    records: Iterable[Mapping[str, Any]] = (),
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Project records provably removed from one recipient's Needs You queue.

    This is a bounded-by-age read projection over an already verified snapshot.
    It does not infer notification delivery and does not create canonical state.
    """

    normalized_recipient = recipient.strip()
    if not normalized_recipient:
        raise AttentionError("Recently resolved requires one exact human recipient")
    now = parse_utc(now_utc) if now_utc else datetime.now(UTC)
    cutoff = now - timedelta(days=RECENTLY_RESOLVED_WINDOW_DAYS)
    resolved: dict[str, dict[str, Any]] = {}
    mirrored_backlog_ids: set[str] = set()
    notification_diagnostics: list[dict[str, str]] = []
    notification_diagnostics_omitted = 0

    def add(
        *,
        source: str,
        record_type: str,
        record_id: str,
        title: str,
        summary: str,
        status: str,
        resolution_kind: str,
        resolution_label: str,
        resolved_utc: str,
        event_seq: int,
        requesting_agent_notification: Mapping[str, Any] | None = None,
    ) -> None:
        if not resolved_utc or parse_utc(resolved_utc) < cutoff:
            return
        item = _resolved_item(
            source=source,
            record_type=record_type,
            record_id=record_id,
            title=title,
            summary=summary,
            recipient=normalized_recipient,
            project=project,
            status=status,
            resolution_kind=resolution_kind,
            resolution_label=resolution_label,
            resolved_utc=resolved_utc,
            event_seq=event_seq,
            requesting_agent_notification=requesting_agent_notification,
        )
        prior = resolved.get(item["key"])
        if prior is None or (
            parse_utc(str(item["resolved_utc"])), int(item["event_seq"])
        ) > (parse_utc(str(prior["resolved_utc"])), int(prior["event_seq"])):
            resolved[item["key"]] = item

    for row in conn.execute(
        "SELECT * FROM human_actions WHERE state='resolved' AND recipient=? "
        "AND resolved_utc IS NOT NULL AND julianday(resolved_utc)>=julianday(?) "
        "ORDER BY resolved_utc DESC, event_seq DESC",
        (normalized_recipient, cutoff.isoformat()),
    ).fetchall():
        source_ref = json_loads(row["source_ref_json"], {})
        if (
            isinstance(source_ref, dict)
            and source_ref.get("kind") == "canonical_reference"
            and source_ref.get("domain") == "backlog"
            and source_ref.get("public_id")
        ):
            mirrored_backlog_ids.add(str(source_ref["public_id"]))
        resolution_ref = json_loads(row["resolution_ref_json"], {})
        if (
            str(row["kind"]) == "approval"
            and isinstance(resolution_ref, dict)
            and resolution_ref.get("kind") == "decision_acceptance_event"
        ):
            resolution_kind, resolution_label = "approved", "Approved"
        elif str(row["selected_choice_id"] or ""):
            resolution_kind, resolution_label = "answered", "Answered"
        elif str(row["response_origin"] or ""):
            resolution_kind, resolution_label = "replied", "Replied"
        else:
            resolution_kind, resolution_label = "resolved", "Resolved"
        requesting_agent_notification, notification_diagnostic = (
            _current_human_action_notification(conn, row)
        )
        if notification_diagnostic is not None:
            if len(notification_diagnostics) < MAX_RECENT_NOTIFICATION_DIAGNOSTICS:
                notification_diagnostics.append(notification_diagnostic)
            else:
                notification_diagnostics_omitted += 1
        add(
            source="human_action",
            record_type="human_action",
            record_id=str(row["action_id"]),
            title=str(row["ask"]),
            summary=str(row["reason"]),
            status="resolved",
            resolution_kind=resolution_kind,
            resolution_label=resolution_label,
            resolved_utc=str(row["resolved_utc"] or ""),
            event_seq=int(row["event_seq"]),
            requesting_agent_notification=requesting_agent_notification,
        )

    request_rows = conn.execute(
        "SELECT lifecycle.*, messages.title, messages.summary, messages.recipients_json "
        "FROM request_lifecycle AS lifecycle JOIN messages "
        "ON messages.id=lifecycle.request_id AND messages.kind='request' "
        "WHERE lifecycle.lifecycle_state IN ('response_recorded','closed') "
        "AND julianday(CASE lifecycle.lifecycle_state WHEN 'closed' THEN "
        "lifecycle.closed_utc ELSE lifecycle.latest_response_utc END)>=julianday(?) "
        "ORDER BY lifecycle.activity_utc DESC, lifecycle.activity_event_seq DESC",
        (cutoff.isoformat(),),
    ).fetchall()
    for row in request_rows:
        if normalized_recipient not in set(json_loads(row["recipients_json"], [])):
            continue
        closed = str(row["lifecycle_state"]) == "closed"
        add(
            source="request",
            record_type="message",
            record_id=str(row["request_id"]),
            title=str(row["title"] or row["summary"] or row["request_id"]),
            summary=("Request closed" if closed else "Response recorded"),
            status=str(row["lifecycle_state"]),
            resolution_kind=("closed" if closed else "replied"),
            resolution_label=("Closed" if closed else "Replied"),
            resolved_utc=str(
                (row["closed_utc"] if closed else row["latest_response_utc"])
                or row["activity_utc"]
                or ""
            ),
            event_seq=int(
                (row["closed_event_seq"] if closed else row["latest_response_event_seq"])
                or row["activity_event_seq"]
            ),
        )

    if normalized_recipient in set(approval_identities):
        for row in conn.execute(
            "SELECT * FROM decisions WHERE status IN ('accepted','in_force','rejected') "
            "ORDER BY event_seq DESC, human_id"
        ).fetchall():
            meta = json_loads(row["meta_json"], {})
            if isinstance(meta, dict) and decision_import_provenance(row, meta) is not None:
                continue
            rejected = str(row["status"]) == "rejected"
            resolved_utc = (
                _decision_rejected_utc(meta) if rejected else str(row["accepted_utc"] or "")
            )
            add(
                source="decision",
                record_type="decision",
                record_id=str(row["human_id"]),
                title=str(row["title"]),
                summary=("Decision rejected" if rejected else "Decision approved"),
                status=str(row["status"]),
                resolution_kind=("rejected" if rejected else "approved"),
                resolution_label=("Rejected" if rejected else "Approved"),
                resolved_utc=resolved_utc,
                event_seq=int(row["event_seq"]),
            )

    _add_recent_backlog_resolutions(
        conn,
        records=records,
        recipient=normalized_recipient,
        mirrored_backlog_ids=mirrored_backlog_ids,
        add=add,
    )
    _add_recent_dispatch_resolutions(
        conn,
        recipient=normalized_recipient,
        add=add,
    )

    items = sorted(
        resolved.values(),
        key=lambda item: (
            parse_utc(str(item["resolved_utc"])),
            int(item["event_seq"]),
            str(item["project"].get("id") or ""),
            str(item["record_id"]),
        ),
        reverse=True,
    )
    return {
        "items": items,
        "total": len(items),
        "window_days": RECENTLY_RESOLVED_WINDOW_DAYS,
        "notification_diagnostics": notification_diagnostics,
        "notification_diagnostics_omitted": notification_diagnostics_omitted,
    }


def _current_human_action_notification(
    conn,
    row,
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    """Return only the intent bound to this row's exact current terminal event."""

    action_id = str(row["action_id"])
    resolution_ref = json_loads(row["resolution_ref_json"], {})
    terminal_event_id = ""
    terminal_event_seq = 0
    if (
        isinstance(resolution_ref, dict)
        and resolution_ref.get("kind") == "decision_acceptance_event"
    ):
        terminal_event_id = str(resolution_ref.get("event_id") or "")
        terminal_event_seq = int(resolution_ref.get("event_seq") or 0)
    else:
        terminal = conn.execute(
            "SELECT event_id, event_seq FROM human_action_events "
            "WHERE action_id=? AND event_kind IN "
            "('human_action_responded','human_action_resolved') "
            "ORDER BY event_seq DESC, event_id DESC LIMIT 1",
            (action_id,),
        ).fetchone()
        if terminal is not None:
            terminal_event_id = str(terminal["event_id"] or "")
            terminal_event_seq = int(terminal["event_seq"] or 0)
    if not terminal_event_id or terminal_event_seq < 1:
        return None, None
    matches = conn.execute(
        "SELECT * FROM agent_outcome_notifications WHERE source_action_id=? "
        "AND terminal_event_id=? AND terminal_event_seq=? "
        "ORDER BY notification_id LIMIT 2",
        (action_id, terminal_event_id, terminal_event_seq),
    ).fetchall()
    if not matches:
        return None, None
    if len(matches) != 1:
        return None, {
            "code": "AGENT_NOTIFICATION_AMBIGUOUS",
            "record_id": action_id,
            "detail": "more than one notification matched the current terminal event",
        }
    try:
        notification = public_agent_outcome_notification(matches[0])
    except AgentNotificationError as exc:
        return None, {
            "code": exc.code,
            "record_id": action_id,
            "detail": exc.detail[:240],
        }
    source = notification.get("source", {})
    if (
        not isinstance(source, dict)
        or str(source.get("public_id") or "") != action_id
        or str(source.get("terminal_event_id") or "") != terminal_event_id
        or int(source.get("terminal_event_seq") or 0) != terminal_event_seq
    ):
        return None, {
            "code": "AGENT_NOTIFICATION_SOURCE_MISMATCH",
            "record_id": action_id,
            "detail": "notification source does not match the current terminal event",
        }
    return notification, None


def filter_attention_items(
    items: Iterable[dict[str, Any]],
    *,
    source: str = "",
    attention: str = "",
    blocker: str = "",
    project_id: str = "",
    query: str = "",
    minimum_age_days: int = 0,
    maximum_age_days: int = 0,
) -> list[dict[str, Any]]:
    """Apply exact bounded Attention filters without changing canonical priority."""

    if source and source not in ATTENTION_SOURCES:
        raise AttentionError(f"unsupported Attention source: {source}")
    attention_codes = _attention_filter_codes(attention)
    if blocker and blocker not in {"true", "false"}:
        raise AttentionError("Attention blocker filter must be true or false")
    if not 0 <= minimum_age_days <= 36_500:
        raise AttentionError("Attention minimum age must be between 0 and 36500 days")
    if not 0 <= maximum_age_days <= 36_500:
        raise AttentionError("Attention maximum age must be between 0 and 36500 days")
    needle = query.strip().casefold()
    selected = []
    for item in items:
        if source and item["source"] != source:
            continue
        if attention_codes and item["attention_code"] not in attention_codes:
            continue
        if blocker and bool(item["blocker"]) is not (blocker == "true"):
            continue
        if project_id and item["project"]["id"] != project_id:
            continue
        if int(item.get("age_seconds") or 0) < minimum_age_days * 86_400:
            continue
        if maximum_age_days and int(item.get("age_seconds") or 0) > maximum_age_days * 86_400:
            continue
        if (
            needle
            and needle
            not in " ".join(
                str(item.get(field) or "")
                for field in (
                    "record_id",
                    "title",
                    "summary",
                    "status",
                    "author",
                    "author_instance",
                )
            ).casefold()
        ):
            continue
        selected.append(item)
    return selected


def _attention_filter_codes(value: str) -> tuple[str, ...]:
    """Return a stable, validated OR-set for the private display filter."""

    codes = tuple(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))
    invalid = [code for code in codes if code not in ATTENTION_CODES]
    if invalid:
        raise AttentionError(f"unsupported Attention code: {invalid[0]}")
    return codes


def build_attention_cursor(
    *, recipient: str, projects: Iterable[Mapping[str, Any]], as_of_utc: str
) -> dict[str, Any]:
    """Build the private browser-stored reviewed boundary for exact stores."""

    material: dict[str, Any] = {
        "schema": ATTENTION_CURSOR_SCHEMA,
        "recipient": recipient,
        "as_of_utc": as_of_utc,
        "projects": sorted(
            [
                {
                    "project_id": str(project["project_id"]),
                    "root_sha256": str(project["root_sha256"]),
                    "store_id": str(project["store_id"]),
                    "event_seq": int(project["event_seq"]),
                    "tail_event_sha256": str(project["tail_event_sha256"]),
                }
                for project in projects
            ],
            key=lambda item: (item["root_sha256"], item["project_id"]),
        ),
    }
    material["cursor_sha256"] = hashlib.sha256(canonical_json(material)).hexdigest()
    return material


def validate_attention_cursor(value: Any, *, recipient: str) -> dict[str, Any]:
    """Validate a closed reviewed cursor; corrupt local state never advances review."""

    if not isinstance(value, Mapping) or set(value) != {
        "schema",
        "recipient",
        "as_of_utc",
        "projects",
        "cursor_sha256",
    }:
        raise AttentionError("Attention reviewed cursor has invalid fields")
    if value.get("schema") != ATTENTION_CURSOR_SCHEMA or value.get("recipient") != recipient:
        raise AttentionError("Attention reviewed cursor has the wrong recipient or schema")
    parse_utc(str(value.get("as_of_utc") or ""))
    projects = value.get("projects")
    if not isinstance(projects, list) or len(projects) > MAX_ATTENTION_PROJECTS:
        raise AttentionError("Attention reviewed cursor has invalid projects")
    for project in projects:
        if not isinstance(project, Mapping) or set(project) != {
            "project_id",
            "root_sha256",
            "store_id",
            "event_seq",
            "tail_event_sha256",
        }:
            raise AttentionError("Attention reviewed cursor project entry is invalid")
        if (
            not isinstance(project["event_seq"], int)
            or isinstance(project["event_seq"], bool)
            or project["event_seq"] < 0
        ):
            raise AttentionError("Attention reviewed cursor event sequence is invalid")
        for field in ("root_sha256", "tail_event_sha256"):
            if not _sha256(str(project[field])):
                raise AttentionError(f"Attention reviewed cursor {field} is invalid")
    material = {key: item for key, item in value.items() if key != "cursor_sha256"}
    expected = hashlib.sha256(canonical_json(material)).hexdigest()
    if value.get("cursor_sha256") != expected:
        raise AttentionError("Attention reviewed cursor digest is invalid")
    return dict(value)


def attention_cursor_status(
    prior: Mapping[str, Any] | None,
    current: Mapping[str, Any],
    *,
    records: Iterable[dict[str, Any]],
) -> str:
    """Classify reviewed continuity for one current project snapshot."""

    if prior is None:
        return "not_reviewed"
    if str(prior["store_id"]) != str(current["store_id"]):
        return "store_mismatch"
    prior_seq = int(prior["event_seq"])
    current_seq = int(current["event_seq"])
    if prior_seq > current_seq:
        return "rolled_back"
    if prior_seq == current_seq:
        return (
            "unchanged"
            if str(prior["tail_event_sha256"]) == str(current["tail_event_sha256"])
            else "history_changed"
        )
    if prior_seq == 0:
        return "advanced"
    successor = next(
        (record for record in records if int(record.get("event_seq") or 0) == prior_seq + 1),
        None,
    )
    return (
        "advanced"
        if successor is not None
        and str(successor.get("prev_event_hash") or "") == str(prior["tail_event_sha256"])
        else "history_changed"
    )


def attention_sort_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    pinned = bool(item.get("human_pinned"))
    relative_order = int(item.get("relative_order") or 0)
    return (
        not pinned,
        {"A0": 0, "A1": 1, "A2": 2, "A3": 3, "A4": 4}.get(str(item.get("attention_code") or ""), 5),
        not pinned and relative_order <= 0,
        relative_order,
        str(item.get("created_utc") or ""),
        str(item.get("project", {}).get("store_id") or item.get("project", {}).get("id") or ""),
        str(item.get("record_id") or ""),
    )


def rank_attention_items(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy and rank a filtered scope, numbering each effective tier before paging.

    Callers supply effective codes (pending unset direct asks use A2). Legacy
    unverified/tracking records without a tier remain unnumbered. Positions are
    display metadata, never stored curator keys or canonical authority.
    """

    counts: dict[str, int] = {}
    ranked = []
    for item in sorted(items, key=attention_sort_key):
        code = str(item.get("attention_code") or "")
        position = None
        if code in ATTENTION_CODES:
            counts[code] = counts.get(code, 0) + 1
            position = counts[code]
        ranked.append({**item, "position_within_tier": position})
    return ranked


def _project_urgency(value: Any) -> dict[str, str]:
    """Preserve authored typed urgency independently of current blocker state."""

    if not isinstance(value, Mapping):
        return {"value": "unknown", "reason": ""}
    code = str(value.get("value") or "unknown")
    reason = str(value.get("reason") or "")
    if code not in {"blocking_now", "time_sensitive", "routine", "unknown"}:
        return {"value": "unknown", "reason": ""}
    return {"value": code, "reason": reason}


def _effective_urgency_sort_value(
    urgency: Mapping[str, str],
    blockers: Any,
    projected_blockers: list[dict[str, Any]],
    blockers_omitted: int,
) -> str:
    code = urgency["value"]
    if code != "blocking_now":
        return code
    try:
        validated_blockers = _normalize_blockers(blockers)
    except HumanActionSchemaError:
        return "unknown"
    if not validated_blockers or blockers_omitted:
        return "unknown"
    return (
        code
        if any(
            blocker.get("blocked_ref", {}).get("kind") == "canonical_reference"
            and blocker.get("resolution", {}).get("status") == "current"
            for blocker in projected_blockers
        )
        else "unknown"
    )


def _urgency_rank(item: Mapping[str, Any]) -> int:
    urgency = item.get("urgency")
    code = str(item.get("urgency_sort_value") or (
        urgency.get("value") if isinstance(urgency, Mapping) else "unknown"
    ))
    if code == "blocking_now" and not item.get("blocker"):
        code = "unknown"
    return {"blocking_now": 0, "time_sensitive": 1, "routine": 2, "unknown": 3}.get(code, 3)


def _urgency_sort_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    ranked = attention_sort_key(item)
    return ranked[:4] + (_urgency_rank(item),) + ranked[4:]


def order_attention_items(
    items: Iterable[dict[str, Any]], sort: str = "ranked"
) -> list[dict[str, Any]]:
    """Order a private view without changing any canonical Attention rank."""

    if sort not in {"ranked", "newest", "oldest", "urgency"}:
        raise AttentionError(f"unsupported Attention sort: {sort}")
    if sort == "ranked":
        return rank_attention_items(items)
    ranked = sorted(
        ({key: value for key, value in item.items() if key != "position_within_tier"}
         for item in items),
        key=attention_sort_key,
    )
    if sort == "urgency":
        return sorted(ranked, key=_urgency_sort_key)
    return sorted(
        ranked,
        key=lambda item: str(item.get("updated_utc") or ""),
        reverse=sort == "newest",
    )


def _decision_rejected_utc(meta: Any) -> str:
    if not isinstance(meta, Mapping):
        return ""
    event_log = meta.get("event_log", [])
    if not isinstance(event_log, list):
        return ""
    for item in reversed(event_log):
        if isinstance(item, Mapping) and item.get("kind") == "decision_rejected":
            return str(item.get("occurred_utc") or "")
    return ""


def _add_recent_backlog_resolutions(
    conn,
    *,
    records: Iterable[Mapping[str, Any]],
    recipient: str,
    mirrored_backlog_ids: set[str],
    add: Any,
) -> None:
    current_rows = {
        str(row["id"]): row
        for row in conn.execute("SELECT * FROM backlog_items ORDER BY id").fetchall()
    }
    current_active: set[str] = set()
    for item_id, row in current_rows.items():
        if backlog_status_is_terminal(str(row["status"] or "")):
            continue
        meta = json_loads(row["meta_json"], {})
        raw_attention = meta.get("human_attention") if isinstance(meta, dict) else None
        try:
            attention = normalize_backlog_human_attention(raw_attention)
        except BacklogAttentionError:
            continue
        if attention["required"] and attention["recipient"] == recipient:
            current_active.add(item_id)

    states: dict[str, dict[str, Any]] = {}
    candidates: dict[str, dict[str, Any]] = {}
    for sequence, record in enumerate(records, start=1):
        if str(record.get("kind") or "") != "backlog_item_upserted":
            continue
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            continue
        item_id = str(payload.get("id") or record.get("entity_id") or "")
        if not item_id:
            continue
        prior = states.get(item_id)
        supplied = "human_attention" in payload
        next_attention = prior
        if supplied:
            try:
                next_attention = normalize_backlog_human_attention(
                    payload.get("human_attention")
                )
            except BacklogAttentionError:
                next_attention = None
        status = str(payload.get("status") or "")
        terminal = backlog_status_is_terminal(status)
        prior_matches = bool(
            prior and prior.get("required") and prior.get("recipient") == recipient
        )
        supplied_matches = bool(
            next_attention
            and next_attention.get("required")
            and next_attention.get("recipient") == recipient
        )
        cleared = bool(
            supplied
            and prior_matches
            and next_attention
            and not next_attention.get("required")
        )
        if terminal and (prior_matches or supplied_matches):
            resolution_kind, resolution_label = "completed", "Completed"
        elif cleared:
            resolution_kind, resolution_label = "attention_cleared", "Attention cleared"
        else:
            resolution_kind = resolution_label = ""
        if resolution_kind:
            row = current_rows.get(item_id)
            candidates[item_id] = {
                "record_id": item_id,
                "title": str(
                    payload.get("title")
                    or (row["title"] if row is not None else "")
                    or item_id
                ),
                "summary": (
                    "Backlog work completed"
                    if terminal
                    else str(next_attention.get("reason") or "Human Attention cleared")
                ),
                "status": status or (str(row["status"]) if row is not None else "open"),
                "resolution_kind": resolution_kind,
                "resolution_label": resolution_label,
                "resolved_utc": str(record.get("occurred_utc") or ""),
                "event_seq": int(record.get("event_seq") or sequence),
            }
        if terminal:
            states.pop(item_id, None)
        elif supplied:
            if next_attention is None:
                states.pop(item_id, None)
            else:
                states[item_id] = next_attention

    for item_id, candidate in candidates.items():
        if item_id in current_active or item_id in mirrored_backlog_ids:
            continue
        add(
            source="backlog",
            record_type="backlog",
            **candidate,
        )


def _add_recent_dispatch_resolutions(
    conn,
    *,
    recipient: str,
    add: Any,
) -> None:
    rows = conn.execute(
        "SELECT runs.*, messages.title AS request_title, messages.sender AS request_sender, "
        "lifecycle.lifecycle_state AS request_state, "
        "lifecycle.latest_response_event_seq, lifecycle.latest_response_utc, "
        "lifecycle.closed_event_seq, lifecycle.closed_utc, "
        "lifecycle.activity_event_seq, lifecycle.activity_utc "
        "FROM dispatch_runs AS runs JOIN messages "
        "ON messages.id=runs.input_message_id AND messages.kind='request' "
        "JOIN request_lifecycle AS lifecycle ON lifecycle.request_id=runs.input_message_id "
        "WHERE messages.sender=? ORDER BY runs.event_seq, runs.run_id",
        (recipient,),
    ).fetchall()
    groups: dict[tuple[str, str], list[Any]] = {}
    for row in rows:
        policy_id = str(row["policy_id"] or "")
        key = ("policy", policy_id) if policy_id else (
            "request",
            str(row["input_message_id"]),
        )
        groups.setdefault(key, []).append(row)

    for (_kind, stable_id), attempts in groups.items():
        latest = max(attempts, key=lambda row: int(row["event_seq"]))
        failures = [
            row for row in attempts if str(row["status"]) in FAILED_DISPATCH_STATUSES
        ]
        if not failures:
            continue
        latest_failure = max(failures, key=lambda row: int(row["event_seq"]))
        failed_seq = int(latest_failure["event_seq"])
        request_state = str(latest["request_state"] or "")
        resolution_kind = resolution_label = resolved_utc = ""
        resolution_event_seq = 0
        if request_state == "closed" and int(latest["closed_event_seq"] or 0) > failed_seq:
            resolution_kind, resolution_label = "closed", "Closed"
            resolved_utc = str(latest["closed_utc"] or "")
            resolution_event_seq = int(latest["closed_event_seq"] or 0)
        elif (
            request_state == "response_recorded"
            and int(latest["latest_response_event_seq"] or 0) > failed_seq
        ):
            resolution_kind, resolution_label = "replied", "Replied"
            resolved_utc = str(latest["latest_response_utc"] or "")
            resolution_event_seq = int(latest["latest_response_event_seq"] or 0)
        elif (
            int(latest["event_seq"]) > failed_seq
            and str(latest["status"]) not in FAILED_DISPATCH_STATUSES
        ):
            latest_status = str(latest["status"] or "")
            resolution_kind = f"retry_{latest_status or 'advanced'}"
            resolution_label = {
                "completed": "Retry completed",
                "started": "Retry started",
                "planned": "Retry planned",
                "blocked": "Retry blocked",
            }.get(latest_status, "Retry advanced")
            resolved_utc = str(
                latest["completed_utc"]
                or latest["started_utc"]
                or latest["failed_utc"]
                or latest["planned_utc"]
                or ""
            )
            resolution_event_seq = int(latest["event_seq"])
        if not resolution_kind:
            continue
        add(
            source="dispatch",
            record_type="dispatch",
            record_id=(stable_id if _kind == "policy" else str(latest_failure["run_id"])),
            title=str(latest["request_title"] or latest["input_message_id"]),
            summary="Failed dispatch no longer needs human follow-up",
            status=request_state or str(latest["status"]),
            resolution_kind=resolution_kind,
            resolution_label=resolution_label,
            resolved_utc=resolved_utc,
            event_seq=resolution_event_seq,
        )


def _resolved_item(
    *,
    source: str,
    record_type: str,
    record_id: str,
    title: str,
    summary: str,
    recipient: str,
    project: Mapping[str, str],
    status: str,
    resolution_kind: str,
    resolution_label: str,
    resolved_utc: str,
    event_seq: int,
    requesting_agent_notification: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    item = {
        "key": f"{source}:{record_id}",
        "source": source,
        "record_type": record_type,
        "record_id": record_id,
        "title": title,
        "summary": summary,
        "recipient": recipient,
        "project": dict(project),
        "status": status,
        "resolution_kind": resolution_kind,
        "resolution_label": resolution_label,
        "resolved_utc": resolved_utc,
        "event_seq": event_seq,
    }
    if requesting_agent_notification is not None:
        item["requesting_agent_notification"] = dict(
            requesting_agent_notification
        )
    return item


def _item(
    *,
    source: str,
    record_type: str,
    record_id: str,
    title: str,
    summary: str,
    attention_code: str,
    attention_label: str | None = None,
    attention_basis: str,
    recipient: str,
    project: Mapping[str, str],
    status: str,
    blocker: bool,
    blocker_reason: str,
    blockers: list[dict[str, Any]] | None = None,
    blockers_omitted: int = 0,
    source_context: Mapping[str, Any] | None = None,
    created_utc: str,
    updated_utc: str,
    event_seq: int,
    relative_order: int = 0,
    human_pinned: bool = False,
    revision_sha256: str = "",
    revision_number: int | None = None,
    urgency: Mapping[str, str] | None = None,
    urgency_sort_value: str | None = None,
    queue_updated_utc: str | None = None,
    curation_revision_sha256: str = "",
    configuration_revision_sha256: str = "",
    stale: bool = False,
    author: str = "",
    author_instance: str = "",
    readiness: str = "ready",
    actionable: bool = True,
) -> dict[str, Any]:
    item = {
        "key": f"{source}:{record_id}",
        "source": source,
        "record_type": record_type,
        "record_id": record_id,
        "title": title,
        "summary": summary,
        "attention_code": attention_code,
        "attention_label": (
            attention_label
            if attention_label is not None
            else ATTENTION_LABELS[attention_code]
        ),
        "attention_basis": attention_basis,
        "recipient": recipient,
        "project": dict(project),
        "status": status,
        "blocker": blocker,
        "blocker_reason": blocker_reason,
        "created_utc": created_utc,
        "updated_utc": updated_utc,
        "event_seq": event_seq,
        "relative_order": relative_order,
        "human_pinned": human_pinned,
        "revision_sha256": revision_sha256,
        "curation_revision_sha256": curation_revision_sha256,
        "configuration_revision_sha256": configuration_revision_sha256,
        "stale": stale,
        "author": author,
        "author_instance": author_instance,
        "readiness": readiness,
        "actionable": actionable,
    }
    if revision_number is not None:
        item["revision_number"] = revision_number
    if urgency is not None:
        item["urgency"] = dict(urgency)
    if urgency_sort_value is not None:
        item["urgency_sort_value"] = urgency_sort_value
    if queue_updated_utc is not None:
        item["queue_updated_utc"] = queue_updated_utc
    if blockers is not None:
        item["blockers"] = blockers
        item["blockers_omitted"] = blockers_omitted
        item["blockers_complete"] = blockers_omitted == 0
    if source_context is not None:
        item["source_context"] = dict(source_context)
    return item


def _project_human_action_blockers(
    conn: Any, blockers: Any
) -> tuple[list[dict[str, Any]], int]:
    """Preserve bounded typed blocker relationships without inferring new ones."""

    if not isinstance(blockers, list):
        return [], int(bool(blockers))
    projected: list[dict[str, Any]] = []
    omitted = max(0, len(blockers) - MAX_BLOCKERS)
    for blocker in blockers[:MAX_BLOCKERS]:
        if not isinstance(blocker, Mapping) or not isinstance(
            blocker.get("blocked_ref"), Mapping
        ):
            omitted += 1
            continue
        blocked_ref = dict(blocker["blocked_ref"])
        resolution, record, _fields = _resolve_attention_reference(conn, blocked_ref)
        projected.append(
            {
                "blocked_ref": blocked_ref,
                "reason": str(blocker.get("reason") or ""),
                "resolution": {
                    **resolution,
                    "record": record,
                },
            }
        )
    return projected, omitted


def _project_human_action_source_context(
    conn: Any, source_ref: Any
) -> dict[str, Any]:
    reference = dict(source_ref) if isinstance(source_ref, Mapping) else {}
    resolution, record, fields = _resolve_attention_reference(conn, reference)
    return {
        "reference": reference,
        "resolution": resolution,
        "record": record,
        "fields": fields,
    }


def _resolve_attention_reference(
    conn: Any, reference: Mapping[str, Any]
) -> tuple[dict[str, str], dict[str, str] | None, dict[str, Any]]:
    """Resolve display facts for one exact reference in the caller's snapshot."""

    freshness = human_action_reference_freshness(conn, reference)
    detail_status = str(freshness.get("status") or "invalid")
    status = detail_status if detail_status in {"current", "changed", "missing"} else "unavailable"
    resolution = {
        "status": status,
        "detail_status": detail_status,
        "current_revision_sha256": str(
            freshness.get("current_revision_sha256") or ""
        ),
    }
    unavailable_fields = {
        "lane_status": "unavailable",
        "lane": None,
        "record_status_status": "unavailable",
        "record_status": None,
    }
    if reference.get("kind") == "external_reference":
        return (
            resolution,
            None,
            {
                "lane_status": "not_applicable",
                "lane": None,
                "record_status_status": "not_applicable",
                "record_status": None,
            },
        )
    if reference.get("kind") != "canonical_reference":
        return resolution, None, unavailable_fields

    domain = str(reference.get("domain") or "")
    public_id = str(reference.get("public_id") or "")
    row = None
    title = ""
    lane_status = "not_applicable"
    lane = None
    record_status_status = "not_applicable"
    record_status = None

    if domain == "backlog":
        row = conn.execute(
            "SELECT title, lane, status FROM backlog_items WHERE id=?", (public_id,)
        ).fetchone()
        if row is not None:
            title = str(row["title"] or "")
            lane_status, lane = "available", str(row["lane"] or "")
            record_status_status, record_status = "available", str(row["status"] or "")
    elif domain == "decision":
        from agent_mesh.store.sqlite import resolve_decision

        dec_ulid = resolve_decision(conn, public_id)
        row = (
            conn.execute(
                "SELECT human_id, title, status FROM decisions WHERE dec_ulid=?",
                (dec_ulid,),
            ).fetchone()
            if dec_ulid
            else None
        )
        if row is not None:
            public_id = str(row["human_id"] or public_id)
            title = str(row["title"] or "")
            record_status_status, record_status = "available", str(row["status"] or "")
    elif domain in {"request", "response"}:
        row = conn.execute(
            "SELECT title, status FROM messages WHERE id=? AND kind=?",
            (public_id, domain),
        ).fetchone()
        if row is not None:
            title = str(row["title"] or "")
            record_status = str(row["status"] or "")
            if domain == "request":
                lifecycle = conn.execute(
                    "SELECT lifecycle_state FROM request_lifecycle WHERE request_id=?",
                    (public_id,),
                ).fetchone()
                if lifecycle is not None:
                    record_status = str(lifecycle["lifecycle_state"] or "")
            record_status_status = "available"
    elif domain == "human_action":
        row = conn.execute(
            "SELECT ask, state FROM human_actions WHERE action_id=?", (public_id,)
        ).fetchone()
        if row is not None:
            title = str(row["ask"] or "")
            record_status_status, record_status = "available", str(row["state"] or "")
    elif domain == "agent_ruling":
        row = conn.execute(
            "SELECT question, lifecycle_state FROM agent_rulings WHERE ruling_id=?",
            (public_id,),
        ).fetchone()
        if row is not None:
            title = str(row["question"] or "")
            record_status_status, record_status = (
                "available",
                str(row["lifecycle_state"] or ""),
            )
    elif domain == "handoff":
        row = conn.execute(
            "SELECT objective, lane FROM handoffs WHERE handoff_id=?", (public_id,)
        ).fetchone()
        if row is not None:
            title = str(row["objective"] or "")
            lane_status, lane = "available", str(row["lane"] or "")
    elif domain == "review_assurance":
        row = conn.execute(
            "SELECT assurance_id FROM review_assurances WHERE assurance_id=?", (public_id,)
        ).fetchone()
        if row is not None:
            title = public_id
            lifecycle = conn.execute(
                "SELECT state FROM review_assurance_lifecycle WHERE assurance_id=? "
                "ORDER BY lifecycle_version DESC LIMIT 1",
                (public_id,),
            ).fetchone()
            if lifecycle is not None:
                record_status_status, record_status = (
                    "available",
                    str(lifecycle["state"] or ""),
                )
            else:
                record_status_status = "unavailable"
    else:
        return resolution, None, unavailable_fields

    if row is None:
        return resolution, None, unavailable_fields
    return (
        resolution,
        {"domain": domain, "public_id": public_id, "title": title},
        {
            "lane_status": lane_status,
            "lane": lane,
            "record_status_status": record_status_status,
            "record_status": record_status,
        },
    )


def _dispatch_failure_summary(terminal_code: str, *, status: str) -> str:
    normalized = terminal_code.strip().casefold()
    if normalized == "agentfailed":
        return "The agent process ended before completing the request."
    if normalized == "outputrejected":
        return "The agent returned output that Agent Mesh could not accept."
    if normalized in {"timeout", "timedout", "timed_out"} or status == "timed_out":
        return "The agent did not complete before the time limit."
    if normalized in {"parentlost", "parent_lost"} or status == "parent_lost":
        return "The coordinating process ended before the request completed."
    return "The dispatch ended without completing the request."


def _age_bucket(age_seconds: int) -> str:
    if age_seconds < 86_400:
        return "today"
    if age_seconds < 7 * 86_400:
        return "1_to_6_days"
    if age_seconds < 30 * 86_400:
        return "7_to_29_days"
    return "30_plus_days"


def _sha256(value: str) -> bool:
    return len(value) == 64 and all(character in "0123456789abcdef" for character in value)
