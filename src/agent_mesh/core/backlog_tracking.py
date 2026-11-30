"""Direct-human backlog tracking controls and replay-safe event state."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from agent_mesh.core.backlog_attention import (
    backlog_status_is_terminal,
    normalize_backlog_human_attention,
    normalize_backlog_human_attention_provenance,
)
from agent_mesh.core.hashing import canonical_json


BACKLOG_TRACKING_EVENT_KIND = "backlog_human_tracking_changed"
BACKLOG_TRACKING_SCHEMA = "agent-mesh.backlog-human-tracking.v2"
BACKLOG_TRACKING_MAIL_SCHEMA_VERSION = 5
BACKLOG_TRACKING_READER_READY = True
BACKLOG_TRACKING_WRITER_ENABLED = False
BACKLOG_TRACKING_V2_WRITER_DISABLED = "BACKLOG_TRACKING_V2_WRITER_DISABLED"
BACKLOG_TRACKING_OPERATIONS = frozenset(
    {"track", "withdraw_tracking", "withdraw_legacy"}
)
EMPTY_REVISION_SHA256 = "0" * 64
_RECEIPT_LIMIT = 64


class BacklogTrackingError(ValueError):
    """Raised when direct-human tracking cannot be admitted or replayed."""


@dataclass(frozen=True)
class BacklogTrackingState:
    item_id: str
    recipient: str
    reason: str
    actor: str
    human_source: str
    revision_sha256: str
    event_id: str
    event_seq: int
    occurred_utc: str


@dataclass(frozen=True)
class BacklogTrackingProjection:
    active: dict[str, BacklogTrackingState]
    active_legacy: dict[str, dict[str, str]]
    active_legacy_revisions: dict[str, str]
    withdrawn_legacy_revisions: dict[str, str]


@dataclass(frozen=True)
class BacklogTrackingAppendReceipt:
    """Opaque one-use capability for one verified human-intended surface append."""

    token: str


@dataclass(frozen=True)
class BacklogTrackingWriteResult:
    event_id: str
    event_seq: int
    item_id: str
    operation: str
    revision_sha256: str
    operation_key: str
    replayed: bool


@dataclass(frozen=True)
class _BacklogTrackingAppendState:
    pid: int
    thread_id: int
    events_path: str
    lock_handle: Any
    actor: str
    payload_json: str


_RECEIPTS: dict[str, _BacklogTrackingAppendState] = {}
_RECEIPTS_LOCK = threading.Lock()


def normalize_backlog_tracking_payload(value: Any) -> dict[str, Any]:
    """Validate the closed immutable receipt stored in a tracking event."""

    fields = {
        "schema",
        "mail_schema_version",
        "item_id",
        "operation",
        "recipient",
        "reason",
        "expected_backlog_revision_sha256",
        "expected_tracking_revision_sha256",
        "configuration_revision_sha256",
        "operation_key",
        "human_source",
        "human_authority_mode",
        "human_authority_revision",
        "revision_sha256",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        raise BacklogTrackingError(
            "backlog tracking payload must contain exactly: " + ", ".join(sorted(fields))
        )
    if value.get("schema") != BACKLOG_TRACKING_SCHEMA:
        raise BacklogTrackingError(f"backlog tracking schema must be {BACKLOG_TRACKING_SCHEMA}")
    if value.get("mail_schema_version") != BACKLOG_TRACKING_MAIL_SCHEMA_VERSION:
        raise BacklogTrackingError(
            f"backlog tracking mail_schema_version must be {BACKLOG_TRACKING_MAIL_SCHEMA_VERSION}"
        )
    operation = _one_line(value.get("operation"), "operation", 64)
    if operation not in BACKLOG_TRACKING_OPERATIONS:
        raise BacklogTrackingError(
            "backlog tracking operation must be track, withdraw_tracking, or withdraw_legacy"
        )
    result = {
        "schema": BACKLOG_TRACKING_SCHEMA,
        "mail_schema_version": BACKLOG_TRACKING_MAIL_SCHEMA_VERSION,
        "item_id": _one_line(value.get("item_id"), "item_id", 128),
        "operation": operation,
        "recipient": _one_line(value.get("recipient"), "recipient", 128),
        "reason": _one_line(value.get("reason"), "reason", 512),
        "expected_backlog_revision_sha256": _sha256(
            value.get("expected_backlog_revision_sha256"),
            "expected_backlog_revision_sha256",
        ),
        "expected_tracking_revision_sha256": _sha256(
            value.get("expected_tracking_revision_sha256"),
            "expected_tracking_revision_sha256",
        ),
        "configuration_revision_sha256": _sha256(
            value.get("configuration_revision_sha256"),
            "configuration_revision_sha256",
        ),
        "operation_key": _one_line(value.get("operation_key"), "operation_key", 256),
        "human_source": _one_line(value.get("human_source"), "human_source", 32),
        "human_authority_mode": _one_line(
            value.get("human_authority_mode"), "human_authority_mode", 64
        ),
        "human_authority_revision": _sha256(
            value.get("human_authority_revision"), "human_authority_revision"
        ),
        "revision_sha256": _sha256(value.get("revision_sha256"), "revision_sha256"),
    }
    if result["human_source"] not in {"workbench", "interactive_cli"}:
        raise BacklogTrackingError(
            "backlog tracking human_source must be workbench or interactive_cli"
        )
    if result["human_authority_mode"] != "human_action_recipients":
        raise BacklogTrackingError(
            "backlog tracking human_authority_mode must be human_action_recipients"
        )
    expected_revision = backlog_tracking_revision_sha256(result)
    if not secrets.compare_digest(result["revision_sha256"], expected_revision):
        raise BacklogTrackingError("backlog tracking revision_sha256 is invalid")
    if operation == "track" and result["expected_tracking_revision_sha256"] != EMPTY_REVISION_SHA256:
        raise BacklogTrackingError(
            "new backlog tracking must use the empty expected tracking revision"
        )
    if operation != "track" and result["expected_tracking_revision_sha256"] == EMPTY_REVISION_SHA256:
        raise BacklogTrackingError(
            "backlog tracking withdrawal requires the exact current tracking revision"
        )
    return result


def backlog_tracking_revision_sha256(payload: Mapping[str, Any]) -> str:
    """Bind every authored field except the self-referential revision digest."""

    material = {key: value for key, value in payload.items() if key != "revision_sha256"}
    return hashlib.sha256(canonical_json(material)).hexdigest()


def backlog_projection_revision_sha256(row: Mapping[str, Any]) -> str:
    """Return the canonical version binding used for backlog references."""

    material = {
        key: row[key]
        for key in row.keys()
        if key not in {"event_seq", "updated_utc"}
    }
    digest = hashlib.sha256()
    digest.update(b"agent-mesh.backlog-projection-ref.v1")
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return digest.hexdigest()


def legacy_attention_revision_sha256(
    attention: Mapping[str, Any], provenance: Mapping[str, Any]
) -> str:
    """Bind one exact active legacy flag for a direct-human withdrawal."""

    material = {
        "schema": "agent-mesh.legacy-backlog-attention-binding.v1",
        "attention": normalize_backlog_human_attention(attention),
        "provenance": normalize_backlog_human_attention_provenance(provenance),
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def reduce_backlog_tracking(
    records: Iterable[Mapping[str, Any]],
) -> BacklogTrackingProjection:
    """Replay tracking receipts and exact legacy withdrawals without mutable authority."""

    active: dict[str, BacklogTrackingState] = {}
    withdrawn_legacy: dict[str, str] = {}
    legacy_attention: dict[str, dict[str, Any]] = {}
    legacy_provenance: dict[str, dict[str, Any]] = {}
    backlog_statuses: dict[str, str] = {}
    seen_operation_keys: dict[str, str] = {}
    for record in records:
        kind = str(record.get("kind") or "")
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            continue
        if kind == "backlog_item_upserted":
            _advance_legacy_state(
                record,
                payload,
                legacy_attention=legacy_attention,
                legacy_provenance=legacy_provenance,
                backlog_statuses=backlog_statuses,
            )
            continue
        if kind != BACKLOG_TRACKING_EVENT_KIND:
            continue
        normalized = normalize_backlog_tracking_payload(payload)
        item_id = normalized["item_id"]
        if str(record.get("entity_id") or "") != item_id or str(
            record.get("thread_id") or ""
        ) != item_id:
            raise BacklogTrackingError(
                "backlog tracking item_id, entity_id, and thread_id must match"
            )
        if str(record.get("actor_instance_id") or ""):
            raise BacklogTrackingError(
                "backlog tracking direct-human events must not use an agent instance"
            )
        actor = str(record.get("actor") or "")
        if actor != normalized["recipient"]:
            raise BacklogTrackingError("backlog tracking actor must equal recipient")
        operation_key = normalized["operation_key"]
        prior_key_revision = seen_operation_keys.get(operation_key)
        if prior_key_revision is not None:
            if prior_key_revision != normalized["revision_sha256"]:
                raise BacklogTrackingError(
                    "backlog tracking operation_key was reused for different content"
                )
            continue
        seen_operation_keys[operation_key] = normalized["revision_sha256"]
        operation = normalized["operation"]
        if operation == "track":
            if item_id in active:
                raise BacklogTrackingError("backlog tracking is already active")
            if item_id in legacy_attention:
                legacy_revision = legacy_attention_revision_sha256(
                    legacy_attention[item_id], legacy_provenance[item_id]
                )
                if withdrawn_legacy.get(item_id) != legacy_revision:
                    raise BacklogTrackingError(
                        "withdraw the exact active legacy escalation before adding tracking"
                    )
            active[item_id] = BacklogTrackingState(
                item_id=item_id,
                recipient=normalized["recipient"],
                reason=normalized["reason"],
                actor=actor,
                human_source=normalized["human_source"],
                revision_sha256=normalized["revision_sha256"],
                event_id=str(record.get("event_id") or ""),
                event_seq=int(record.get("event_seq") or 0),
                occurred_utc=str(record.get("occurred_utc") or ""),
            )
        elif operation == "withdraw_tracking":
            current = active.get(item_id)
            if current is None:
                raise BacklogTrackingError("backlog tracking is not active")
            if current.recipient != normalized["recipient"]:
                raise BacklogTrackingError(
                    "only the human who requested tracking may withdraw it"
                )
            if current.revision_sha256 != normalized["expected_tracking_revision_sha256"]:
                raise BacklogTrackingError("backlog tracking revision is stale")
            active.pop(item_id)
        else:
            attention = legacy_attention.get(item_id)
            provenance = legacy_provenance.get(item_id)
            if attention is None or provenance is None:
                raise BacklogTrackingError("active legacy backlog attention is unavailable")
            if normalized["recipient"] != attention["recipient"]:
                raise BacklogTrackingError(
                    "only the human named by legacy backlog attention may withdraw it"
                )
            legacy_revision = legacy_attention_revision_sha256(attention, provenance)
            if legacy_revision != normalized["expected_tracking_revision_sha256"]:
                raise BacklogTrackingError("legacy backlog attention revision is stale")
            withdrawn_legacy[item_id] = legacy_revision
    active_legacy_revisions = {
        item_id: legacy_attention_revision_sha256(attention, legacy_provenance[item_id])
        for item_id, attention in legacy_attention.items()
        if item_id in legacy_provenance
    }
    active_legacy = {
        item_id: {
            "recipient": str(attention["recipient"]),
            "reason": str(attention["reason"]),
            "revision_sha256": active_legacy_revisions[item_id],
        }
        for item_id, attention in legacy_attention.items()
        if item_id in active_legacy_revisions
    }
    return BacklogTrackingProjection(
        active=dict(active),
        active_legacy=active_legacy,
        active_legacy_revisions=active_legacy_revisions,
        withdrawn_legacy_revisions=dict(withdrawn_legacy),
    )


def prepare_backlog_tracking_append(
    config: Any,
    lock_handle: Any,
    *,
    actor: str,
    payload: Mapping[str, Any],
) -> BacklogTrackingAppendReceipt:
    """Verify current recipient authority and mint one exact append receipt.

    The caller must establish the Workbench or interactive-CLI product surface
    before calling this function. This function then closes every mutable-state
    race under the continuously held mesh lock. It does not prove physical human
    presence or a second factor.
    """

    from agent_mesh.core.lock import is_active_lock_handle
    from agent_mesh.core.recovery import recover
    from agent_mesh.store.rebuild import read_event_records, rebuild_all
    from agent_mesh.store.sqlite import connect, initialize_schema, json_loads

    events_path = Path(config.events_path).resolve()
    expected_lock_dir = (config.agent_dir / ".mail-lock").resolve()
    if lock_handle is None or not is_active_lock_handle(lock_handle, expected_lock_dir):
        raise BacklogTrackingError(
            "backlog tracking append preparation requires the acquired mesh lock"
        )
    normalized = normalize_backlog_tracking_payload(payload)
    normalized_actor = str(actor or "").strip()
    if normalized_actor != normalized["recipient"]:
        raise BacklogTrackingError("backlog tracking actor must equal recipient")

    recover(events_path, config.agent_dir)
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        backlog_row = conn.execute(
            "SELECT * FROM backlog_items WHERE id=?", (normalized["item_id"],)
        ).fetchone()
        if backlog_row is None:
            raise BacklogTrackingError("backlog tracking target does not exist")
        current_backlog_revision = backlog_projection_revision_sha256(backlog_row)
        if not secrets.compare_digest(
            current_backlog_revision, normalized["expected_backlog_revision_sha256"]
        ):
            raise BacklogTrackingError("backlog tracking target revision is stale")
        configuration = conn.execute(
            "SELECT enabled, recipients_json, revision_sha256 "
            "FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        if configuration is None or not bool(configuration["enabled"]):
            raise BacklogTrackingError("backlog tracking human-action authority is disabled")
        recipients = json_loads(configuration["recipients_json"], [])
        if normalized_actor not in recipients:
            raise BacklogTrackingError(
                "backlog tracking actor is not a configured human-action recipient"
            )
        current_configuration_revision = str(configuration["revision_sha256"] or "")
        if (
            normalized["configuration_revision_sha256"]
            != current_configuration_revision
            or normalized["human_authority_revision"]
            != current_configuration_revision
        ):
            raise BacklogTrackingError("backlog tracking human authority revision is stale")
    finally:
        conn.close()

    records = read_event_records(events_path)
    candidate = {
        "kind": BACKLOG_TRACKING_EVENT_KIND,
        "entity_id": normalized["item_id"],
        "thread_id": normalized["item_id"],
        "event_id": "[prepared-backlog-tracking-event]",
        "event_seq": (int(records[-1]["event_seq"]) + 1) if records else 1,
        "occurred_utc": "[append-time]",
        "actor": normalized_actor,
        "payload": normalized,
    }
    reduce_backlog_tracking([*records, candidate])
    return mint_backlog_tracking_append_receipt(
        events_path=events_path,
        lock_handle=lock_handle,
        actor=normalized_actor,
        payload=normalized,
    )


def append_backlog_tracking_control(
    config: Any,
    *,
    actor: str,
    payload: Mapping[str, Any],
) -> BacklogTrackingWriteResult:
    """Append one human-intended tracking control with durable idempotency.

    Callers must establish a Workbench authorized-handler lease or explicit
    interactive-CLI confirmation before invoking this backend operation. Those
    local surfaces establish product authority, not physical human presence or
    a second factor; same-UID automation remains a documented residual.
    """

    from agent_mesh.core.events import Event, append_event, generate_event_id
    from agent_mesh.core.lock import acquire
    from agent_mesh.core.recovery import recover
    from agent_mesh.store.rebuild import read_event_records

    normalized = normalize_backlog_tracking_payload(payload)
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    result = None
    try:
        recover(config.events_path, config.agent_dir)
        records = read_event_records(config.events_path)
        prior = _operation_key_record(records, normalized["operation_key"])
        if prior is not None:
            prior_payload = normalize_backlog_tracking_payload(prior.get("payload"))
            if (
                str(prior.get("actor") or "") != str(actor or "").strip()
                or prior_payload != normalized
            ):
                raise BacklogTrackingError(
                    "backlog tracking operation_key was reused for different content"
                )
            return BacklogTrackingWriteResult(
                event_id=str(prior.get("event_id") or ""),
                event_seq=int(prior.get("event_seq") or 0),
                item_id=normalized["item_id"],
                operation=normalized["operation"],
                revision_sha256=normalized["revision_sha256"],
                operation_key=normalized["operation_key"],
                replayed=True,
            )
        receipt = prepare_backlog_tracking_append(
            config,
            lock_handle,
            actor=actor,
            payload=normalized,
        )
        result = append_event(
            config.events_path,
            Event(
                event_id=generate_event_id(),
                actor=str(actor or "").strip(),
                kind=BACKLOG_TRACKING_EVENT_KIND,
                entity_id=normalized["item_id"],
                thread_id=normalized["item_id"],
                payload=normalized,
            ),
            lock_acquired=True,
            _lock_handle=lock_handle,
            _backlog_tracking_receipt=receipt,
        )
        return BacklogTrackingWriteResult(
            event_id=result.event.event_id,
            event_seq=int(result.event.event_seq or 0),
            item_id=normalized["item_id"],
            operation=normalized["operation"],
            revision_sha256=normalized["revision_sha256"],
            operation_key=normalized["operation_key"],
            replayed=False,
        )
    finally:
        lock_handle.release(
            last_event_seq=(int(result.event.event_seq or 0) if result is not None else None)
        )


def backlog_tracking_context(
    records: Iterable[Mapping[str, Any]],
    item_id: str,
    *,
    backlog_revision_sha256: str = "",
    configuration_revision_sha256: str = "",
) -> dict[str, Any]:
    """Return bounded derived state for authoring and presentation."""

    projected = reduce_backlog_tracking(records)
    active = projected.active.get(item_id)
    return {
        "schema": "agent-mesh.backlog-human-tracking-context.v1",
        "item_id": item_id,
        "reader_ready": BACKLOG_TRACKING_READER_READY,
        "writer_enabled": BACKLOG_TRACKING_WRITER_ENABLED,
        "writer_disabled_code": (
            "" if BACKLOG_TRACKING_WRITER_ENABLED else BACKLOG_TRACKING_V2_WRITER_DISABLED
        ),
        "expected_backlog_revision_sha256": backlog_revision_sha256,
        "configuration_revision_sha256": configuration_revision_sha256,
        "active_tracking": (
            {
                "recipient": active.recipient,
                "reason": active.reason,
                "human_source": active.human_source,
                "revision_sha256": active.revision_sha256,
                "event_id": active.event_id,
                "event_seq": active.event_seq,
                "occurred_utc": active.occurred_utc,
            }
            if active is not None
            else None
        ),
        "active_legacy_revision_sha256": projected.active_legacy_revisions.get(
            item_id, ""
        ),
        "active_legacy": projected.active_legacy.get(item_id),
        "withdrawn_legacy_revision_sha256": projected.withdrawn_legacy_revisions.get(
            item_id, ""
        ),
    }


def mint_backlog_tracking_append_receipt(
    *,
    events_path: str | Path,
    lock_handle: Any,
    actor: str,
    payload: Mapping[str, Any],
) -> BacklogTrackingAppendReceipt:
    """Mint a one-use receipt after verified human-intended surface preflight."""

    from agent_mesh.core.lock import is_active_lock_handle

    path = Path(events_path).resolve()
    if lock_handle is None or not is_active_lock_handle(
        lock_handle, path.parent / ".mail-lock"
    ):
        raise BacklogTrackingError(
            "backlog tracking append preparation requires the acquired mesh lock"
        )
    normalized = normalize_backlog_tracking_payload(payload)
    if str(actor or "").strip() != normalized["recipient"]:
        raise BacklogTrackingError("backlog tracking actor must equal recipient")
    token = secrets.token_urlsafe(32)
    state = _BacklogTrackingAppendState(
        pid=os.getpid(),
        thread_id=threading.get_ident(),
        events_path=str(path),
        lock_handle=lock_handle,
        actor=str(actor).strip(),
        payload_json=json.dumps(normalized, sort_keys=True, separators=(",", ":")),
    )
    with _RECEIPTS_LOCK:
        if len(_RECEIPTS) >= _RECEIPT_LIMIT:
            raise BacklogTrackingError("backlog tracking append capacity is exhausted")
        _RECEIPTS[token] = state
    return BacklogTrackingAppendReceipt(token=token)


def consume_backlog_tracking_append_receipt(
    receipt: BacklogTrackingAppendReceipt | None,
    *,
    events_path: str | Path,
    lock_handle: Any,
    actor: str,
    actor_instance_id: str,
    payload: Mapping[str, Any],
) -> bool:
    """Consume one exact process/thread/lock/actor/payload-bound receipt."""

    from agent_mesh.core.lock import is_active_lock_handle

    if receipt is None:
        return False
    with _RECEIPTS_LOCK:
        state = _RECEIPTS.pop(receipt.token, None)
    if state is None:
        return False
    path = Path(events_path).resolve()
    normalized = normalize_backlog_tracking_payload(payload)
    return bool(
        state.pid == os.getpid()
        and state.thread_id == threading.get_ident()
        and state.events_path == str(path)
        and state.lock_handle is lock_handle
        and is_active_lock_handle(lock_handle, path.parent / ".mail-lock")
        and state.actor == str(actor or "").strip()
        and not str(actor_instance_id or "").strip()
        and secrets.compare_digest(
            state.payload_json,
            json.dumps(normalized, sort_keys=True, separators=(",", ":")),
        )
    )


def discard_backlog_tracking_append_receipt(
    receipt: BacklogTrackingAppendReceipt | None,
) -> None:
    if receipt is None:
        return
    with _RECEIPTS_LOCK:
        _RECEIPTS.pop(receipt.token, None)


def _advance_legacy_state(
    record: Mapping[str, Any],
    payload: Mapping[str, Any],
    *,
    legacy_attention: dict[str, dict[str, Any]],
    legacy_provenance: dict[str, dict[str, Any]],
    backlog_statuses: dict[str, str],
) -> None:
    item_id = str(payload.get("id") or record.get("entity_id") or "")
    if not item_id:
        return
    previous_status = backlog_statuses.get(item_id, "none")
    next_status = str(payload.get("status") or previous_status)
    backlog_statuses[item_id] = str(payload.get("status", "open"))
    if backlog_status_is_terminal(next_status) or "human_attention" not in payload:
        legacy_attention.pop(item_id, None)
        legacy_provenance.pop(item_id, None)
        return
    attention = normalize_backlog_human_attention(payload.get("human_attention"))
    if not attention["required"]:
        legacy_attention.pop(item_id, None)
        legacy_provenance.pop(item_id, None)
        return
    if legacy_attention.get(item_id) != attention:
        legacy_provenance[item_id] = normalize_backlog_human_attention_provenance(
            {
                "schema": "agent-mesh.backlog-human-attention-provenance.v1",
                "actor": str(record.get("actor") or ""),
                "actor_instance_id": str(record.get("actor_instance_id") or ""),
                "event_id": str(record.get("event_id") or ""),
                "event_seq": (
                    int(record["event_seq"])
                    if isinstance(record.get("event_seq"), int)
                    and not isinstance(record.get("event_seq"), bool)
                    else 0
                ),
                "occurred_utc": str(record.get("occurred_utc") or ""),
            }
        )
    legacy_attention[item_id] = attention


def _operation_key_record(
    records: Iterable[Mapping[str, Any]], operation_key: str
) -> Mapping[str, Any] | None:
    for record in records:
        if str(record.get("kind") or "") != BACKLOG_TRACKING_EVENT_KIND:
            continue
        payload = record.get("payload")
        if isinstance(payload, Mapping) and payload.get("operation_key") == operation_key:
            return record
    return None


def _one_line(value: Any, field: str, max_bytes: int) -> str:
    if not isinstance(value, str) or not value:
        raise BacklogTrackingError(f"backlog tracking {field} is required text")
    if value != value.strip() or unicodedata.normalize("NFC", value) != value:
        raise BacklogTrackingError(f"backlog tracking {field} must be trimmed NFC text")
    if any(character in value for character in ("\n", "\r", "\x00")):
        raise BacklogTrackingError(f"backlog tracking {field} must be one line")
    if len(value.encode("utf-8")) > max_bytes:
        raise BacklogTrackingError(
            f"backlog tracking {field} exceeds {max_bytes} UTF-8 bytes"
        )
    return value


def _sha256(value: Any, field: str) -> str:
    normalized = _one_line(value, field, 64)
    if len(normalized) != 64 or any(character not in "0123456789abcdef" for character in normalized):
        raise BacklogTrackingError(f"backlog tracking {field} must be a SHA-256 digest")
    return normalized
