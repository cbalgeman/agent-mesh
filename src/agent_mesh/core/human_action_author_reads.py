"""R6 bounded exact-author Human Action reads from one verified snapshot.

This module never opens a canonical log or projects referenced records. The
caller supplies the verified read-model snapshot and current public binding.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace
from typing import Any, Iterator, Mapping

from agent_mesh.core.agent_instances import (
    INSTANCE_ID_RE, INSTANCE_LABEL_RE, instance_full_record_revision,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.mcp_context_records import human_action_visible


CURSOR_SCHEMA = "agent-mesh.human-action-authored-pending-cursor.v1"
SNAPSHOT_SCHEMA = "agent-mesh.human-action-author-snapshot.v1"
READ_POLICY_VERSION = "agent-mesh.human-action-author-read.v1"
PENDING_MAX_BYTES = 131072
SHOW_MAX_BYTES = 1048576
MIN_BYTES = 4096
MAX_LIMIT = 32
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ACTION = re.compile(r"HAC-[A-Za-z0-9_-]{1,96}\Z")


@dataclass(frozen=True)
class AuthorReadResult:
    exit_code: int
    payload: dict[str, Any]
    encoded: bytes


def _encode(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def _result(payload: dict[str, Any], exit_code: int, max_bytes: int) -> AuthorReadResult:
    encoded = _encode(payload)
    if len(encoded) > max_bytes:
        minimal = {"ok": False, "error": {"code": "envelope_too_large"}}
        encoded = _encode(minimal)
        return AuthorReadResult(2, minimal, encoded if len(encoded) <= max_bytes else b"")
    return AuthorReadResult(exit_code, payload, encoded)


def _error(code: str, max_bytes: int, exit_code: int = 2) -> AuthorReadResult:
    return _result({"ok": False, "error": {"code": code}}, exit_code, max(0, max_bytes))


def _strict_json(raw: str, *, maximum: int) -> dict[str, Any]:
    if type(raw) is not str or len(raw.encode("utf-8")) > maximum:
        raise ValueError("invalid_json")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate_key")
            value[key] = item
        return value

    try:
        result = json.loads(raw, object_pairs_hook=unique,
                            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("non_finite")))
    except (json.JSONDecodeError, RecursionError, OverflowError) as exc:
        raise ValueError("invalid_json") from exc
    if type(result) is not dict:
        raise ValueError("invalid_json")
    return result


def _binding(config: Any, snapshot: Any, identifier: str) -> tuple[Any, Any, dict[str, Any]]:
    if (type(identifier) is not str or not identifier or INSTANCE_ID_RE.fullmatch(identifier)
            or not INSTANCE_LABEL_RE.fullmatch(identifier)):
        raise ValueError("binding_required")
    conn = snapshot.conn
    rows = conn.execute(
        "SELECT DISTINCT i.* FROM agent_instances i "
        "LEFT JOIN agent_instance_aliases a ON a.instance_id=i.id "
        "WHERE i.label=? OR a.label=?", (identifier, identifier),
    ).fetchall()
    if len(rows) != 1 or rows[0]["status"] != "active":
        raise ValueError("author_unavailable")
    row = rows[0]
    binding = SimpleNamespace(instance_id=str(row["id"]), participant=str(row["participant"]),
                              public_instance_handle=str(row["label"]))
    root = Path(config.project_root).resolve(strict=True)
    identity = root.stat(follow_symlinks=False)
    config_bytes = Path(config.config_path).read_bytes()
    revision = instance_full_record_revision(conn, row)
    authz = hashlib.sha256(canonical_json({
        "policy": READ_POLICY_VERSION,
        "config_sha256": hashlib.sha256(config_bytes).hexdigest(),
        "store_id": config.store_id, "project_root": str(root),
        "project_key": str(getattr(config, "project_key", "")),
        "participants": list(getattr(config, "participants", [])),
        "instance_full_record_revision": revision,
    })).hexdigest()
    subject = {
        "schema": SNAPSHOT_SCHEMA, "store_id": config.store_id,
        "project_root": str(root), "root_device": identity.st_dev, "root_inode": identity.st_ino,
        "event_seq": snapshot.event_seq, "source_log_sha256": snapshot.source_log_sha256,
        "source_log_bytes": snapshot.source_log_bytes,
        "tail_event_sha256": snapshot.tail_event_sha256,
        "projection_version": snapshot.projection_version,
        "author_identity_sha256": hashlib.sha256(binding.instance_id.encode()).hexdigest(),
        "author_handle": binding.public_instance_handle,
        "instance_full_record_revision": revision,
        "authorization_sha256": authz, "read_policy_version": READ_POLICY_VERSION,
    }
    if (snapshot.read_model != "in_memory" or snapshot.freshness != "current"
            or type(snapshot.event_seq) is not int or type(snapshot.source_log_sha256) is not str
            or not _SHA.fullmatch(snapshot.source_log_sha256)
            or type(snapshot.tail_event_sha256) is not str
            or not _SHA.fullmatch(snapshot.tail_event_sha256)):
        raise ValueError("snapshot_unavailable")
    return conn, binding, subject


def _visible(conn: Any, row: Any, binding: Any) -> bool:
    return (row["author_instance_id"] == binding.instance_id
            and human_action_visible(conn, row, binding))


def _pending_rows(conn: Any, binding: Any) -> Iterator[Any]:
    rows = conn.execute(
        "SELECT * FROM human_actions WHERE author_instance_id=? AND state='pending' "
        "ORDER BY created_utc ASC,action_id ASC", (binding.instance_id,),
    )
    for row in rows:
        if _visible(conn, row, binding):
            yield row


def _key(row: Any) -> list[str]:
    return [str(row["created_utc"]), str(row["action_id"])]


def _direct_item(row: Any, handle: str) -> dict[str, Any] | None:
    schema = str(row["contract_version"])
    if schema not in {"agent-mesh.human-action.v1", "agent-mesh.human-action.v2",
                      "agent-mesh.human-action.v3"}:
        return None
    value = {
        "id": str(row["action_id"]), "schema": schema,
        "revision_number": int(row["revision_number"]),
        "revision_sha256": str(row["revision_sha256"]),
        "state": str(row["state"]), "kind": str(row["kind"]),
        "recipient": str(row["recipient"]), "author_handle": handle,
        "content_status": "full",
        "created_utc": str(row["created_utc"]),
        "reason": str(row["reason"]), "ask": str(row["ask"]),
        "consequence": str(row["consequence"]),
        "recommendation": str(row["recommendation"] or ""),
    }
    if schema == "agent-mesh.human-action.v1":
        value["choice_options"] = json.loads(str(row["choice_options_json"]))
        value["recommended_choice_id"] = str(row["recommended_choice_id"] or "")
    else:
        value["questions"] = json.loads(str(row["questions_json"]))
        value["recommended_choice_id"] = str(row["recommended_choice_id"] or "")
    if schema == "agent-mesh.human-action.v3":
        from agent_mesh.core.human_action_evidence import projected_evidence_metadata
        value["choice_options"] = json.loads(str(row["choice_options_json"]))
        value.update(projected_evidence_metadata(row))
    return value


def _hint(row: Any, subject: dict[str, Any]) -> dict[str, Any]:
    return {
        "cwd": subject["project_root"],
        "argv": ["agent-q", "--instance", subject["author_handle"], "human-actions",
                 "authored-show", str(row["action_id"]), "--expected-revision-sha256",
                 str(row["revision_sha256"]), "--snapshot-json", json.dumps(subject, sort_keys=True,
                 separators=(",", ":")), "--max-bytes", str(SHOW_MAX_BYTES), "--json"],
    }


def _metadata(row: Any, subject: dict[str, Any], status: str, required: int | None = None) -> dict[str, Any]:
    value = {
        "id": str(row["action_id"]), "schema": str(row["contract_version"]),
        "revision_number": int(row["revision_number"]),
        "revision_sha256": str(row["revision_sha256"]),
        "state": str(row["state"]), "content_status": status,
        "exact_read": _hint(row, subject),
    }
    if required is not None:
        value["required_full_bytes"] = required
    return value


def _cursor(subject: dict[str, Any], request: dict[str, Any], key: list[str] | None,
            position: int, omissions: dict[str, int]) -> str:
    value = {"schema": CURSOR_SCHEMA, "snapshot": subject, "request": request,
             "last_key": key, "position": position, "content_unavailable": omissions}
    value["checksum_sha256"] = hashlib.sha256(b"agent-mesh.authored-cursor.v1\0"
                                              + canonical_json(value)).hexdigest()
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _envelope(subject: dict[str, Any], request: dict[str, Any], items: list[dict[str, Any]],
              total: int, before: int, after: int, omissions: dict[str, int],
              next_cursor: str | None, diagnostics: list[str]) -> dict[str, Any]:
    remaining = total - after
    content_complete = sum(omissions.values()) == 0
    return {
        "ok": True, "items": items, "total_visible": total, "returned": len(items),
        "position_before": before, "position_after": after, "remaining": remaining,
        "inventory_complete": remaining == 0, "content_complete": content_complete,
        "complete": remaining == 0 and content_complete,
        "next_cursor": next_cursor, "repository": {
            "root": subject["project_root"], "store_id": subject["store_id"]},
        "snapshot": subject, "request": request, "content_unavailable": omissions,
        "diagnostics": diagnostics,
    }


def _page_diagnostics(after: int, total: int, item_count: int, limit: int,
                      omissions: dict[str, int]) -> list[str]:
    result: list[str] = []
    if after < total:
        result.append("row_limit" if item_count >= limit else "byte_limit")
    if sum(omissions.values()):
        result.append("content_unavailable")
    return result


def _single_full_size(row: Any, *, subject: dict[str, Any], request: dict[str, Any],
                      total: int, position: int, omissions: dict[str, int]) -> int:
    full = _direct_item(row, subject["author_handle"])
    if full is None:
        return 0
    after = position + 1
    cursor = (_cursor(subject, request, _key(row), after, omissions) if after < total else None)
    envelope = _envelope(subject, request, [full], total, position, after, omissions,
                         cursor, _page_diagnostics(after, total, 1, request["limit"], omissions))
    return len(_encode(envelope))


def _checked_cursor(raw: str, subject: dict[str, Any], request: dict[str, Any],
                    conn: Any, binding: Any, total: int, max_bytes: int) -> tuple[int, list[str] | None, dict[str, int]]:
    try:
        cursor = _strict_json(raw, maximum=16384)
    except ValueError as exc:
        raise ValueError("invalid_cursor") from exc
    required = {"schema", "snapshot", "request", "last_key", "position", "content_unavailable",
                "checksum_sha256"}
    if set(cursor) != required or cursor["schema"] != CURSOR_SCHEMA:
        raise ValueError("invalid_cursor")
    checksum = cursor.pop("checksum_sha256")
    if (type(checksum) is not str or not _SHA.fullmatch(checksum)
            or hashlib.sha256(b"agent-mesh.authored-cursor.v1\0" + canonical_json(cursor)).hexdigest()
            != checksum):
        raise ValueError("invalid_cursor")
    if _encode(cursor["snapshot"]) != _encode(subject):
        raise ValueError("stale_cursor")
    if _encode(cursor["request"]) != _encode(request):
        raise ValueError("invalid_cursor")
    position = cursor["position"]
    key = cursor["last_key"]
    omissions = cursor["content_unavailable"]
    if (type(position) is not int or not 1 <= position < total
            or type(key) is not list or len(key) != 2 or not all(type(x) is str for x in key)
            or type(omissions) is not dict or set(omissions) != {"oversize", "unsupported_schema"}
            or any(type(x) is not int or x < 0 for x in omissions.values())):
        raise ValueError("invalid_cursor")
    observed_position = 0
    observed_omissions = {"oversize": 0, "unsupported_schema": 0}
    last = None
    for row in _pending_rows(conn, binding):
        current = _key(row)
        if current > key:
            break
        observed_position += 1
        last = current
        if _direct_item(row, subject["author_handle"]) is None:
            observed_omissions["unsupported_schema"] += 1
        elif _single_full_size(row, subject=subject, request=request, total=total,
                               position=observed_position - 1,
                               omissions=observed_omissions) > max_bytes:
            observed_omissions["oversize"] += 1
    if observed_position != position or last != key or observed_omissions != omissions:
        raise ValueError("invalid_cursor")
    return position, key, omissions


def build_authored_pending(
    config: Any, snapshot: Any, instance_identifier: str, limit: int = 20,
    max_bytes: int = 32768, cursor_json: str | None = None,
) -> AuthorReadResult:
    """One exact-snapshot keyset page of visible actions by this active author."""
    if (type(limit) is not int or not 1 <= limit <= MAX_LIMIT
            or type(max_bytes) is not int or not MIN_BYTES <= max_bytes <= PENDING_MAX_BYTES):
        return _error("invalid_request", max_bytes if type(max_bytes) is int else 0)
    try:
        conn, binding, subject = _binding(config, snapshot, instance_identifier)
        request = {"filter": "pending", "order": ["created_utc", "action_id"],
                   "limit": limit, "max_bytes": max_bytes, "format": "json"}
        total = sum(1 for _ in _pending_rows(conn, binding))
        before, last_key, omissions = (0, None, {"oversize": 0, "unsupported_schema": 0})
        if cursor_json is not None:
            before, last_key, omissions = _checked_cursor(
                cursor_json, subject, request, conn, binding, total, max_bytes,
            )
        items: list[dict[str, Any]] = []
        after = before
        emitted_key = last_key
        reason = ""
        for row in _pending_rows(conn, binding):
            key = _key(row)
            if last_key is not None and key <= last_key:
                continue
            if len(items) >= limit:
                reason = "row_limit"
                break
            full = _direct_item(row, binding.public_instance_handle)
            item = full
            next_omissions = dict(omissions)
            if full is None:
                item = _metadata(row, subject, "unsupported_schema")
                next_omissions["unsupported_schema"] += 1
            else:
                full_bytes = _single_full_size(row, subject=subject, request=request,
                                               total=total, position=after, omissions=omissions)
                if full_bytes > max_bytes:
                    item = _metadata(row, subject, "oversize", required=full_bytes)
                    next_omissions["oversize"] += 1
            candidate_after = after + 1
            candidate_cursor = (_cursor(subject, request, key, candidate_after, next_omissions)
                                if candidate_after < total else None)
            candidate = _envelope(subject, request, [*items, item], total, before,
                                  candidate_after, next_omissions, candidate_cursor,
                                  _page_diagnostics(candidate_after, total, len(items) + 1,
                                                    limit, next_omissions))
            if len(_encode(candidate)) > max_bytes:
                if not items:
                    return _error("envelope_too_large", max_bytes)
                reason = "byte_limit"
                break
            items.append(item)
            after = candidate_after
            emitted_key = key
            omissions = next_omissions
        remaining = total - after
        if remaining and not reason:
            reason = "row_limit" if len(items) == limit else "byte_limit"
        cursor = (_cursor(subject, request, emitted_key, after, omissions) if remaining else None)
        diagnostics = [reason] if reason else []
        if sum(omissions.values()):
            diagnostics.append("content_unavailable")
        payload = _envelope(subject, request, items, total, before, after,
                            omissions, cursor, diagnostics)
        result = _result(payload, 0 if payload["complete"] else 3, max_bytes)
        if result.exit_code == 2 or (remaining and after == before):
            return _error("envelope_too_large", max_bytes)
        return result
    except ValueError as exc:
        code = str(exc) if str(exc) in {
            "binding_required", "author_unavailable", "snapshot_unavailable",
            "invalid_cursor", "stale_cursor",
        } else "read_unavailable"
        return _error(code, max_bytes)
    except (OSError, KeyError, TypeError, RuntimeError, sqlite3.Error):
        return _error("read_unavailable", max_bytes)


def build_authored_show(
    config: Any, snapshot: Any, instance_identifier: str, action_id: str,
    expected_revision_sha256: str | None = None, snapshot_json: str | None = None,
    max_bytes: int = 131072,
) -> AuthorReadResult:
    """Exact owned action read, including resolved/withdrawn lifecycle states."""
    if type(max_bytes) is not int or not MIN_BYTES <= max_bytes <= SHOW_MAX_BYTES:
        return _error("invalid_request", max_bytes if type(max_bytes) is int else 0)
    if type(action_id) is not str or not _ACTION.fullmatch(action_id):
        return _error("not_found", max_bytes, 1)
    try:
        conn, binding, subject = _binding(config, snapshot, instance_identifier)
        row = conn.execute("SELECT * FROM human_actions WHERE action_id=? AND author_instance_id=?",
                           (action_id, binding.instance_id)).fetchone()
        if row is None or not _visible(conn, row, binding):
            return _error("not_found", max_bytes, 1)
        if snapshot_json is not None:
            expected = _strict_json(snapshot_json, maximum=16384)
            if set(expected) != set(subject) or _encode(expected) != _encode(subject):
                return _error("snapshot_mismatch", max_bytes)
        if expected_revision_sha256 is not None:
            if (type(expected_revision_sha256) is not str
                    or not _SHA.fullmatch(expected_revision_sha256)):
                return _error("invalid_request", max_bytes)
            if expected_revision_sha256 != row["revision_sha256"]:
                return _error("stale_revision", max_bytes)
        full = _direct_item(row, binding.public_instance_handle)
        item = full if full is not None else _metadata(row, subject, "unsupported_schema")
        request = {"action_id": action_id, "max_bytes": max_bytes, "format": "json"}
        payload = {"ok": True, "item": item,
                   "repository": {"root": subject["project_root"], "store_id": subject["store_id"]},
                   "snapshot": subject, "request": request,
                   "content_complete": full is not None, "complete": full is not None,
                   "diagnostics": [] if full is not None else ["unsupported_schema"]}
        if full is not None and len(_encode(payload)) > max_bytes:
            item = _metadata(row, subject, "oversize", required=len(_encode(payload)))
            payload.update(item=item, content_complete=False, complete=False,
                           diagnostics=["oversize"])
        return _result(payload, 0 if payload["complete"] else 3, max_bytes)
    except ValueError as exc:
        code = str(exc) if str(exc) in {
            "binding_required", "author_unavailable", "snapshot_unavailable",
        } else "invalid_request"
        return _error(code, max_bytes)
    except (OSError, KeyError, TypeError, RuntimeError, sqlite3.Error):
        return _error("read_unavailable", max_bytes)
