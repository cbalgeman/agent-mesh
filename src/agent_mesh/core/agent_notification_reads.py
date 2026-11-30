"""From-zero, exact-instance outcome-notification reads from a verified snapshot.

This is an inventory read, not a delivery receipt, transport, or high-water feed.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator, Mapping

from agent_mesh.core.agent_instances import (
    INSTANCE_ID_RE, INSTANCE_LABEL_RE, instance_full_record_revision,
)
from agent_mesh.core.agent_notifications import (
    AGENT_OUTCOME_NOTIFICATION_ID_RE, AGENT_OUTCOME_NOTIFICATION_SCHEMA,
    AgentNotificationError, public_agent_outcome_notification,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.store.sqlite import resolve_agent_instance


CURSOR_SCHEMA = "agent-mesh.agent-notification-drain-cursor.v1"
SNAPSHOT_SCHEMA = "agent-mesh.agent-notification-read-snapshot.v1"
READ_POLICY_VERSION = "agent-mesh.agent-notification-read.v1"
MIN_BYTES = 4096
DRAIN_MAX_BYTES = 131072
SHOW_MAX_BYTES = 1048576
MAX_LIMIT = 200
_SHA = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class NotificationReadResult:
    exit_code: int
    payload: dict[str, Any]
    encoded: bytes


def _encode(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8") + b"\n")


def _result(value: dict[str, Any], code: int, max_bytes: int) -> NotificationReadResult:
    encoded = _encode(value)
    if len(encoded) > max_bytes:
        value = {"ok": False, "error": {"code": "envelope_too_large"}}
        encoded = _encode(value)
        return NotificationReadResult(2, value, encoded if len(encoded) <= max_bytes else b"")
    return NotificationReadResult(code, value, encoded)


def _error(code: str, max_bytes: int, exit_code: int = 2) -> NotificationReadResult:
    # An invalid caller-supplied byte cap cannot suppress the refusal itself.
    return _result({"ok": False, "error": {"code": code}}, exit_code,
                   max(MIN_BYTES, max_bytes))


def _strict_json(raw: str, *, maximum: int = 16384) -> dict[str, Any]:
    if type(raw) is not str or len(raw.encode("utf-8")) > maximum:
        raise ValueError("invalid_cursor")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("invalid_cursor")
            result[key] = value
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("invalid_cursor")))
    except (json.JSONDecodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid_cursor") from exc
    if type(value) is not dict:
        raise ValueError("invalid_cursor")
    return value


def _binding(config: Any, snapshot: Any, identifier: str) -> tuple[Any, str, dict[str, Any]]:
    if (type(identifier) is not str or not INSTANCE_LABEL_RE.fullmatch(identifier)
            or INSTANCE_ID_RE.fullmatch(identifier)):
        raise ValueError("binding_required")
    if (snapshot.read_model != "in_memory" or snapshot.freshness != "current"
            or type(snapshot.event_seq) is not int or snapshot.event_seq < 0
            or type(snapshot.projection_version) is not str
            or not snapshot.projection_version
            or type(snapshot.source_log_sha256) is not str
            or not _SHA.fullmatch(snapshot.source_log_sha256)
            or type(snapshot.tail_event_sha256) is not str
            or not _SHA.fullmatch(snapshot.tail_event_sha256)
            or type(snapshot.source_log_bytes) is not int or snapshot.source_log_bytes < 0):
        raise ValueError("snapshot_unavailable")
    conn = snapshot.conn
    row = resolve_agent_instance(conn, identifier)
    if row is None or str(row["status"]) != "active":
        raise ValueError("target_unavailable")
    root = Path(config.project_root).resolve(strict=True)
    identity = root.stat(follow_symlinks=False)
    config_digest = hashlib.sha256(Path(config.config_path).read_bytes()).hexdigest()
    revision = instance_full_record_revision(conn, row)
    authz_digest = hashlib.sha256(canonical_json({
        "policy": READ_POLICY_VERSION, "config_sha256": config_digest,
        "store_id": config.store_id, "project_root": str(root),
        "project_key": str(getattr(config, "project_key", "")),
        "participants": list(getattr(config, "participants", [])),
        "instance_full_record_revision": revision,
    })).hexdigest()
    subject = {
        "schema": SNAPSHOT_SCHEMA, "store_id": config.store_id,
        "project_root": str(root), "root_device": identity.st_dev,
        "root_inode": identity.st_ino, "event_seq": snapshot.event_seq,
        "source_log_sha256": snapshot.source_log_sha256,
        "source_log_bytes": snapshot.source_log_bytes,
        "tail_event_sha256": snapshot.tail_event_sha256,
        "projection_version": snapshot.projection_version,
        "target_identity_sha256": hashlib.sha256(str(row["id"]).encode()).hexdigest(),
        "target_handle": str(row["label"]),
        "instance_full_record_revision": revision,
        "authorization_sha256": authz_digest,
        "read_policy_version": READ_POLICY_VERSION,
    }
    return conn, str(row["id"]), subject


def _rows(conn: Any, target_id: str) -> Iterator[Any]:
    yield from conn.execute(
        "SELECT * FROM agent_outcome_notifications WHERE target_instance_id=? "
        "ORDER BY projected_event_seq ASC,notification_id ASC", (target_id,),
    )


def _key(row: Any, event_seq: int) -> list[Any]:
    seq, notification_id = row["projected_event_seq"], row["notification_id"]
    if (type(seq) is not int or not 1 <= seq <= event_seq
            or type(notification_id) is not str
            or not AGENT_OUTCOME_NOTIFICATION_ID_RE.fullmatch(notification_id)):
        raise ValueError("projection_unavailable")
    return [seq, notification_id]


def _full_item(row: Any, event_seq: int) -> dict[str, Any] | None:
    if row["schema"] != AGENT_OUTCOME_NOTIFICATION_SCHEMA:
        return None
    item = public_agent_outcome_notification(row)
    item["event_seq"] = _key(row, event_seq)[0]
    item["content_status"] = "full"
    return item


def _hint(row: Any, subject: dict[str, Any]) -> dict[str, Any]:
    return {
        "cwd": subject["project_root"],
        "argv": ["agent-q", "--instance", subject["target_handle"], "notifications",
                 "show", str(row["notification_id"]), "--expected-event-seq",
                 str(row["projected_event_seq"]), "--snapshot-json",
                 json.dumps(subject, sort_keys=True, separators=(",", ":")),
                 "--max-bytes", str(SHOW_MAX_BYTES), "--json"],
    }


def _metadata(row: Any, subject: dict[str, Any], status: str,
              required: int | None = None) -> dict[str, Any]:
    item = {"notification_id": str(row["notification_id"]),
            "event_seq": _key(row, subject["event_seq"])[0],
            "content_status": status, "exact_read": _hint(row, subject)}
    if required is not None:
        item["required_full_bytes"] = required
    return item


def _cursor(subject: dict[str, Any], request: dict[str, Any], key: list[Any],
            position: int, omissions: dict[str, int]) -> str:
    value = {"schema": CURSOR_SCHEMA, "snapshot": subject, "request": request,
             "last_key": key, "position": position, "content_unavailable": omissions}
    value["checksum_sha256"] = hashlib.sha256(
        b"agent-mesh.notification-drain-cursor.v1\0" + canonical_json(value)
    ).hexdigest()
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _envelope(subject: dict[str, Any], request: dict[str, Any], items: list[dict[str, Any]],
              total: int, before: int, after: int, omissions: dict[str, int],
              cursor: str | None, reason: str = "") -> dict[str, Any]:
    remaining = total - after
    diagnostics = ([reason] if reason else [])
    if sum(omissions.values()):
        diagnostics.append("content_unavailable")
    content_complete = sum(omissions.values()) == 0
    return {
        "ok": True, "schema": "agent-mesh.agent-notification-drain.v1",
        "items": items, "total_visible": total, "returned": len(items),
        "position_before": before, "position_after": after, "remaining": remaining,
        "inventory_complete": remaining == 0, "content_complete": content_complete,
        "complete": remaining == 0 and content_complete,
        "next_cursor": cursor, "repository": {
            "root": subject["project_root"], "store_id": subject["store_id"]},
        "snapshot": subject, "request": request,
        "content_unavailable": omissions, "diagnostics": diagnostics,
    }


def _single_full_size(row: Any, subject: dict[str, Any], request: dict[str, Any],
                      total: int, before: int, omissions: dict[str, int]) -> int:
    item = _full_item(row, subject["event_seq"])
    if item is None:
        return 0
    after = before + 1
    cursor = _cursor(subject, request, _key(row, subject["event_seq"]), after, omissions) if after < total else None
    reason = "byte_limit" if after < total else ""
    return len(_encode(_envelope(subject, request, [item], total, before, after,
                                 omissions, cursor, reason)))


def _checked_cursor(raw: str, subject: dict[str, Any], request: dict[str, Any],
                    conn: Any, target_id: str, total: int, max_bytes: int
                    ) -> tuple[int, list[Any], dict[str, int]]:
    cursor = _strict_json(raw)
    if (set(cursor) != {"schema", "snapshot", "request", "last_key", "position",
                        "content_unavailable", "checksum_sha256"}
            or cursor["schema"] != CURSOR_SCHEMA
            or type(cursor["snapshot"]) is not dict
            or type(cursor["request"]) is not dict):
        raise ValueError("invalid_cursor")
    checksum = cursor.pop("checksum_sha256")
    try:
        calculated = hashlib.sha256(
            b"agent-mesh.notification-drain-cursor.v1\0" + canonical_json(cursor)
        ).hexdigest()
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("invalid_cursor") from exc
    if type(checksum) is not str or not _SHA.fullmatch(checksum) or calculated != checksum:
        raise ValueError("invalid_cursor")
    if (set(cursor["snapshot"]) != set(subject)
            or set(cursor["request"]) != set(request)
            or any(type(cursor["snapshot"][key]) is not type(value)
                   for key, value in subject.items())
            or any(type(cursor["request"][key]) is not type(value)
                   for key, value in request.items())):
        raise ValueError("invalid_cursor")
    if _encode(cursor["snapshot"]) != _encode(subject):
        raise ValueError("stale_cursor")
    if _encode(cursor["request"]) != _encode(request):
        raise ValueError("invalid_cursor")
    position, key, omissions = cursor["position"], cursor["last_key"], cursor["content_unavailable"]
    if (type(position) is not int or not 1 <= position < total
            or type(key) is not list or len(key) != 2
            or type(key[0]) is not int or type(key[1]) is not str
            or not AGENT_OUTCOME_NOTIFICATION_ID_RE.fullmatch(key[1])
            or type(omissions) is not dict
            or set(omissions) != {"oversize", "unsupported_schema"}
            or any(type(count) is not int or count < 0 for count in omissions.values())):
        raise ValueError("invalid_cursor")
    observed_position = 0
    observed_omissions = {"oversize": 0, "unsupported_schema": 0}
    last = None
    for row in _rows(conn, target_id):
        current = _key(row, subject["event_seq"])
        if current > key:
            break
        observed_position += 1
        last = current
        if _full_item(row, subject["event_seq"]) is None:
            observed_omissions["unsupported_schema"] += 1
        elif _single_full_size(row, subject, request, total, observed_position - 1,
                               observed_omissions) > max_bytes:
            observed_omissions["oversize"] += 1
    if observed_position != position or last != key or observed_omissions != omissions:
        raise ValueError("invalid_cursor")
    return position, key, omissions


def build_notification_drain(
    config: Any, snapshot: Any, instance_identifier: str, limit: int = 50,
    max_bytes: int = 32768, cursor_json: str | None = None,
) -> NotificationReadResult:
    """Enumerate every visible exact-target outcome row, regardless of receipt state."""
    if (type(limit) is not int or not 1 <= limit <= MAX_LIMIT
            or type(max_bytes) is not int or not MIN_BYTES <= max_bytes <= DRAIN_MAX_BYTES):
        return _error("invalid_request", max_bytes if type(max_bytes) is int else 0)
    try:
        conn, target_id, subject = _binding(config, snapshot, instance_identifier)
        request = {"lower_event_seq": 0, "order": ["projected_event_seq", "notification_id"],
                   "limit": limit, "max_bytes": max_bytes, "format": "json",
                   "scope": "all_outcome_states"}
        total = int(conn.execute("SELECT COUNT(*) FROM agent_outcome_notifications "
                                 "WHERE target_instance_id=?", (target_id,)).fetchone()[0])
        before, last_key, omissions = 0, None, {"oversize": 0, "unsupported_schema": 0}
        if cursor_json is not None:
            before, last_key, omissions = _checked_cursor(
                cursor_json, subject, request, conn, target_id, total, max_bytes,
            )
        items: list[dict[str, Any]] = []
        after, emitted_key = before, last_key
        reason = ""
        for row in _rows(conn, target_id):
            key = _key(row, subject["event_seq"])
            if last_key is not None and key <= last_key:
                continue
            if len(items) >= limit:
                reason = "row_limit"
                break
            full = _full_item(row, subject["event_seq"])
            next_omissions = dict(omissions)
            if full is None:
                item = _metadata(row, subject, "unsupported_schema")
                next_omissions["unsupported_schema"] += 1
            else:
                full_size = _single_full_size(row, subject, request, total, after, omissions)
                if full_size > max_bytes:
                    item = _metadata(row, subject, "oversize", full_size)
                    next_omissions["oversize"] += 1
                else:
                    item = full
            candidate_after = after + 1
            candidate_cursor = (_cursor(subject, request, key, candidate_after, next_omissions)
                                if candidate_after < total else None)
            candidate_reason = "row_limit" if candidate_after < total and len(items) + 1 >= limit else (
                "byte_limit" if candidate_after < total else "")
            candidate = _envelope(subject, request, [*items, item], total, before,
                                  candidate_after, next_omissions, candidate_cursor,
                                  candidate_reason)
            if len(_encode(candidate)) > max_bytes:
                if not items:
                    return _error("envelope_too_large", max_bytes)
                reason = "byte_limit"
                break
            items.append(item)
            after, emitted_key, omissions = candidate_after, key, next_omissions
        remaining = total - after
        if remaining and not reason:
            reason = "row_limit" if len(items) == limit else "byte_limit"
        cursor = _cursor(subject, request, emitted_key, after, omissions) if remaining else None
        payload = _envelope(subject, request, items, total, before, after, omissions, cursor, reason)
        result = _result(payload, 0 if payload["complete"] else 3, max_bytes)
        if result.exit_code == 2 or (remaining and after == before):
            return _error("envelope_too_large", max_bytes)
        return result
    except ValueError as exc:
        code = str(exc) if str(exc) in {"binding_required", "target_unavailable",
                                         "snapshot_unavailable", "stale_cursor",
                                         "invalid_cursor"} else "read_unavailable"
        return _error(code, max_bytes)
    except (AgentNotificationError, OSError, KeyError, TypeError, RuntimeError, sqlite3.Error):
        return _error("read_unavailable", max_bytes)


def build_notification_show(
    config: Any, snapshot: Any, instance_identifier: str, notification_id: str,
    expected_event_seq: int | None = None, snapshot_json: str | None = None,
    max_bytes: int = 32768,
) -> NotificationReadResult:
    """Read one body-free exact-target projection row, including terminal states."""
    if type(max_bytes) is not int or not MIN_BYTES <= max_bytes <= SHOW_MAX_BYTES:
        return _error("invalid_request", max_bytes if type(max_bytes) is int else 0)
    if type(notification_id) is not str or not AGENT_OUTCOME_NOTIFICATION_ID_RE.fullmatch(notification_id):
        return _error("not_found", max_bytes, 1)
    try:
        conn, target_id, subject = _binding(config, snapshot, instance_identifier)
        row = conn.execute("SELECT * FROM agent_outcome_notifications "
                           "WHERE notification_id=? AND target_instance_id=?",
                           (notification_id, target_id)).fetchone()
        if row is None:
            return _error("not_found", max_bytes, 1)
        if snapshot_json is not None:
            expected = _strict_json(snapshot_json)
            if set(expected) != set(subject) or _encode(expected) != _encode(subject):
                return _error("snapshot_mismatch", max_bytes)
        if expected_event_seq is not None:
            if type(expected_event_seq) is not int or expected_event_seq < 1:
                return _error("invalid_request", max_bytes)
            if expected_event_seq != row["projected_event_seq"]:
                return _error("stale_row", max_bytes)
        full = _full_item(row, subject["event_seq"])
        item = full if full is not None else _metadata(row, subject, "unsupported_schema")
        payload = {"ok": True, "schema": "agent-mesh.agent-notification-show.v1",
                   "item": item,
                   "repository": {"root": subject["project_root"], "store_id": subject["store_id"]},
                   "snapshot": subject,
                   "request": {"notification_id": notification_id, "max_bytes": max_bytes,
                               "format": "json"},
                   "content_complete": full is not None, "complete": full is not None,
                   "diagnostics": [] if full is not None else ["unsupported_schema"]}
        if full is not None and len(_encode(payload)) > max_bytes:
            payload["item"] = _metadata(row, subject, "oversize", len(_encode(payload)))
            payload["content_complete"] = payload["complete"] = False
            payload["diagnostics"] = ["oversize"]
        return _result(payload, 0 if payload["complete"] else 3, max_bytes)
    except ValueError as exc:
        code = str(exc) if str(exc) in {"binding_required", "target_unavailable",
                                         "snapshot_unavailable"} else "invalid_request"
        return _error(code, max_bytes)
    except (AgentNotificationError, OSError, KeyError, TypeError, RuntimeError, sqlite3.Error):
        return _error("read_unavailable", max_bytes)
