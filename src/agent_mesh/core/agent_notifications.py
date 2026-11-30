"""Deterministic, project-private outcome notifications for agent instances."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from typing import Any, Mapping

from agent_mesh.core.agent_instances import INSTANCE_ID_RE, INSTANCE_LABEL_RE
from agent_mesh.core.hashing import canonical_json

AGENT_OUTCOME_NOTIFICATION_SCHEMA = "agent-mesh.agent-outcome-notification.v1"
AGENT_OUTCOME_NOTIFICATION_ID_DOMAIN = "agent-mesh.agent-outcome-notification-id.v1"
AGENT_OUTCOME_NOTIFICATION_ID_RE = re.compile(r"^NTF-[0-9a-f]{64}$")
AGENT_OUTCOME_NOTIFICATION_RECEIPT_SCHEMA = (
    "agent-mesh.agent-outcome-notification-receipt.v1"
)
AGENT_OUTCOME_NOTIFICATION_RECEIPT_EVENT_KIND = (
    "agent_outcome_notification_receipt_recorded"
)
AGENT_OUTCOME_NOTIFICATION_EVENT_KINDS = frozenset(
    {AGENT_OUTCOME_NOTIFICATION_RECEIPT_EVENT_KIND}
)
AGENT_OUTCOME_NOTIFICATION_RECEIPT_ID_DOMAIN = (
    "agent-mesh.agent-outcome-notification-receipt-id.v1"
)
AGENT_OUTCOME_NOTIFICATION_RECEIPT_ID_RE = re.compile(r"^NRC-[0-9a-f]{64}$")
AGENT_OUTCOME_NOTIFICATION_IDEMPOTENCY_DOMAIN = (
    "agent-mesh.agent-outcome-notification-idempotency.v1"
)
AGENT_OUTCOME_NOTIFICATION_IDEMPOTENCY_KEY_RE = re.compile(r"^NIK-[0-9a-f]{64}$")
AGENT_OUTCOME_NOTIFICATION_ATTEMPT_DOMAIN = (
    "agent-mesh.agent-outcome-notification-attempt.v1"
)
AGENT_OUTCOME_NOTIFICATION_ATTEMPT_ID_RE = re.compile(r"^NAT-[0-9a-f]{64}$")
AGENT_OUTCOME_NOTIFICATION_DELIVERY_DIGEST_SCHEMA = (
    "agent-mesh.agent-outcome-notification-digest.v1"
)

AGENT_OUTCOME_NOTIFICATION_OUTCOMES = frozenset({"answered", "resolved"})
AGENT_OUTCOME_NOTIFICATION_STATE_REASONS = frozenset(
    {
        ("queued", "adapter_accepted"),
        ("delivered", "adapter_delivered"),
        ("unavailable", "not_sent"),
        ("unavailable", "failed"),
        ("unavailable", "indeterminate"),
        ("unsupported", "instance_retired"),
        ("unsupported", "identity_invalid"),
    }
)
AGENT_OUTCOME_NOTIFICATION_LIST_SCHEMA = (
    "agent-mesh.agent-outcome-notification-list.v1"
)
AGENT_INSTANCE_WAIT_SCHEMA = "agent-mesh.instance-wait.v1"
DEFAULT_AGENT_NOTIFICATION_LIMIT = 50
MAX_AGENT_NOTIFICATION_LIMIT = 200
DEFAULT_AGENT_NOTIFICATION_BYTES = 32 * 1024
MIN_AGENT_NOTIFICATION_BYTES = 1024
MAX_AGENT_NOTIFICATION_BYTES = 128 * 1024
MAX_AGENT_NOTIFICATION_REPLY_REQUESTS = 20
MAX_AGENT_NOTIFICATION_DELIVERY_DIGEST_BYTES = 32 * 1024
AGENT_OUTCOME_NOTIFICATION_RECEIPT_OUTCOMES = frozenset(
    {"accepted", "delivered", "failed", "indeterminate"}
)
AGENT_OUTCOME_NOTIFICATION_RECEIPT_STATE = {
    "accepted": ("queued", "adapter_accepted"),
    "delivered": ("delivered", "adapter_delivered"),
    "failed": ("unavailable", "failed"),
    "indeterminate": ("unavailable", "indeterminate"),
}
_RECEIPT_ATTEMPT_FIELDS = (
    "notification_id",
    "source_terminal_event_id",
    "target_instance_id",
    "target_instance_handle",
    "runtime_profile",
    "adapter_revision",
    "adapter_configuration_revision",
    "attempt_id",
    "idempotency_key",
    "digest_sha256",
    "digest_bytes",
)
_RECEIPT_FIELDS = frozenset(
    {"schema", "receipt_id", "outcome", *_RECEIPT_ATTEMPT_FIELDS}
)


class AgentNotificationError(ValueError):
    """Raised when an outcome-notification projection violates its closed contract."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def agent_outcome_notification_id(
    *,
    store_id: str,
    action_id: str,
    terminal_event_id: str,
    creator_instance_id: str,
) -> str:
    """Return the stable identity for one exact Human Action terminal event."""

    material = {
        "store_id": _required_text(store_id, field="store_id"),
        "action_id": _required_text(action_id, field="action_id"),
        "terminal_event_id": _required_text(
            terminal_event_id, field="terminal_event_id"
        ),
        "creator_instance_id": _required_text(
            creator_instance_id, field="creator_instance_id"
        ),
    }
    digest = hashlib.sha256()
    digest.update(AGENT_OUTCOME_NOTIFICATION_ID_DOMAIN.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return "NTF-" + digest.hexdigest()


def agent_outcome_notification_idempotency_key(
    *,
    notification_id: str,
    target_instance_id: str,
    adapter_configuration_revision: str,
) -> str:
    """Bind one adapter configuration to at most one delivery attempt."""

    notification_id = _notification_id(notification_id)
    target_instance_id = _instance_id(target_instance_id)
    adapter_configuration_revision = _sha256_hex(
        adapter_configuration_revision, field="adapter_configuration_revision"
    )
    digest = hashlib.sha256()
    digest.update(AGENT_OUTCOME_NOTIFICATION_IDEMPOTENCY_DOMAIN.encode("utf-8"))
    digest.update(b"\0")
    digest.update(
        canonical_json(
            {
                "notification_id": notification_id,
                "target_instance_id": target_instance_id,
                "adapter_configuration_revision": adapter_configuration_revision,
            }
        )
    )
    return "NIK-" + digest.hexdigest()


def agent_outcome_notification_attempt_id(*, idempotency_key: str) -> str:
    idempotency_key = _idempotency_key(idempotency_key)
    digest = hashlib.sha256()
    digest.update(AGENT_OUTCOME_NOTIFICATION_ATTEMPT_DOMAIN.encode("utf-8"))
    digest.update(b"\0")
    digest.update(idempotency_key.encode("utf-8"))
    return "NAT-" + digest.hexdigest()


def agent_outcome_notification_receipt_id(
    *, notification_id: str, attempt_id: str, outcome: str
) -> str:
    notification_id = _notification_id(notification_id)
    attempt_id = _attempt_id(attempt_id)
    if outcome not in AGENT_OUTCOME_NOTIFICATION_RECEIPT_OUTCOMES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_OUTCOME_INVALID", outcome or "missing outcome"
        )
    digest = hashlib.sha256()
    digest.update(AGENT_OUTCOME_NOTIFICATION_RECEIPT_ID_DOMAIN.encode("utf-8"))
    digest.update(b"\0")
    digest.update(
        canonical_json(
            {
                "notification_id": notification_id,
                "attempt_id": attempt_id,
                "outcome": outcome,
            }
        )
    )
    return "NRC-" + digest.hexdigest()


def build_agent_outcome_notification_delivery_digest(
    row: Mapping[str, Any], *, project_key: str
) -> bytes:
    """Return the exact body-free digest an adapter may submit to a runtime."""

    public = public_agent_outcome_notification(row)
    source = public["source"]
    digest = canonical_json(
        {
            "schema": AGENT_OUTCOME_NOTIFICATION_DELIVERY_DIGEST_SCHEMA,
            "notification_id": public["notification_id"],
            "project": _bounded_text(project_key, field="project_key", max_length=256),
            "source": {
                "domain": "human_action",
                "public_id": source["public_id"],
                "terminal_event_id": source["terminal_event_id"],
                "outcome": source["outcome"],
                "occurred_utc": source["occurred_utc"],
            },
            "target_instance": public["target_instance"],
            "read_argv": [
                "agent-q",
                "human-actions",
                "show",
                source["public_id"],
                "--json",
            ],
        }
    )
    if len(digest) > MAX_AGENT_NOTIFICATION_DELIVERY_DIGEST_BYTES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_DIGEST_TOO_LARGE", str(len(digest))
        )
    return digest


def build_agent_outcome_notification_attempt(
    row: Mapping[str, Any],
    *,
    project_key: str,
    runtime_profile: str,
    adapter_revision: str,
    adapter_configuration_revision: str,
) -> dict[str, Any]:
    """Freeze one body-free, retry-safe adapter attempt contract."""

    notification_id = _notification_id(str(_row_value(row, "notification_id") or ""))
    target_instance_id = _instance_id(
        str(_row_value(row, "target_instance_id") or "")
    )
    target_instance_handle = _instance_handle(
        str(_row_value(row, "target_instance_handle") or "")
    )
    terminal_event_id = _bounded_text(
        _row_value(row, "terminal_event_id"),
        field="source_terminal_event_id",
        max_length=160,
    )
    runtime_profile = _bounded_text(
        runtime_profile, field="runtime_profile", max_length=128
    )
    adapter_revision = _sha256_hex(adapter_revision, field="adapter_revision")
    adapter_configuration_revision = _sha256_hex(
        adapter_configuration_revision, field="adapter_configuration_revision"
    )
    idempotency_key = agent_outcome_notification_idempotency_key(
        notification_id=notification_id,
        target_instance_id=target_instance_id,
        adapter_configuration_revision=adapter_configuration_revision,
    )
    digest = build_agent_outcome_notification_delivery_digest(
        row, project_key=project_key
    )
    return {
        "notification_id": notification_id,
        "source_terminal_event_id": terminal_event_id,
        "target_instance_id": target_instance_id,
        "target_instance_handle": target_instance_handle,
        "runtime_profile": runtime_profile,
        "adapter_revision": adapter_revision,
        "adapter_configuration_revision": adapter_configuration_revision,
        "attempt_id": agent_outcome_notification_attempt_id(
            idempotency_key=idempotency_key
        ),
        "idempotency_key": idempotency_key,
        "digest_sha256": hashlib.sha256(digest).hexdigest(),
        "digest_bytes": len(digest),
    }


def build_agent_outcome_notification_receipt(
    attempt: Mapping[str, Any], *, outcome: str
) -> dict[str, Any]:
    """Return one closed receipt payload for a synthetic or authorized adapter."""

    notification_id = str(attempt.get("notification_id") or "")
    attempt_id = str(attempt.get("attempt_id") or "")
    payload = {
        "schema": AGENT_OUTCOME_NOTIFICATION_RECEIPT_SCHEMA,
        **{key: attempt.get(key) for key in _RECEIPT_ATTEMPT_FIELDS},
        "outcome": outcome,
        "receipt_id": agent_outcome_notification_receipt_id(
            notification_id=notification_id,
            attempt_id=attempt_id,
            outcome=outcome,
        ),
    }
    normalized = validate_agent_outcome_notification_receipt_event(
        AGENT_OUTCOME_NOTIFICATION_RECEIPT_EVENT_KIND,
        payload,
        receipt_id=str(payload["receipt_id"]),
    )
    if normalized is None:  # pragma: no cover - the exact kind is supplied above.
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "receipt kind was not recognized"
        )
    return normalized


def validate_agent_outcome_notification_receipt_event(
    kind: str,
    payload: Mapping[str, Any],
    *,
    receipt_id: str,
) -> dict[str, Any] | None:
    """Validate and normalize one receipt event without reading project state."""

    if kind not in AGENT_OUTCOME_NOTIFICATION_EVENT_KINDS:
        return None
    if not isinstance(payload, Mapping):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "payload must be an object"
        )
    unknown = sorted(set(payload) - _RECEIPT_FIELDS)
    missing = sorted(_RECEIPT_FIELDS - set(payload))
    if unknown or missing:
        detail = []
        if unknown:
            detail.append("unknown fields: " + ", ".join(unknown))
        if missing:
            detail.append("missing fields: " + ", ".join(missing))
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "; ".join(detail)
        )
    if str(payload.get("schema") or "") != AGENT_OUTCOME_NOTIFICATION_RECEIPT_SCHEMA:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "schema is invalid"
        )
    normalized = {
        "schema": AGENT_OUTCOME_NOTIFICATION_RECEIPT_SCHEMA,
        "receipt_id": _receipt_id(str(payload.get("receipt_id") or "")),
        "notification_id": _notification_id(
            str(payload.get("notification_id") or "")
        ),
        "source_terminal_event_id": _bounded_text(
            payload.get("source_terminal_event_id"),
            field="source_terminal_event_id",
            max_length=160,
        ),
        "target_instance_id": _instance_id(
            str(payload.get("target_instance_id") or "")
        ),
        "target_instance_handle": _instance_handle(
            str(payload.get("target_instance_handle") or "")
        ),
        "runtime_profile": _bounded_text(
            payload.get("runtime_profile"), field="runtime_profile", max_length=128
        ),
        "adapter_revision": _sha256_hex(
            payload.get("adapter_revision"), field="adapter_revision"
        ),
        "adapter_configuration_revision": _sha256_hex(
            payload.get("adapter_configuration_revision"),
            field="adapter_configuration_revision",
        ),
        "attempt_id": _attempt_id(str(payload.get("attempt_id") or "")),
        "idempotency_key": _idempotency_key(
            str(payload.get("idempotency_key") or "")
        ),
        "digest_sha256": _sha256_hex(
            payload.get("digest_sha256"), field="digest_sha256"
        ),
        "digest_bytes": payload.get("digest_bytes"),
        "outcome": str(payload.get("outcome") or ""),
    }
    digest_bytes = normalized["digest_bytes"]
    if (
        isinstance(digest_bytes, bool)
        or not isinstance(digest_bytes, int)
        or not 1 <= digest_bytes <= MAX_AGENT_NOTIFICATION_DELIVERY_DIGEST_BYTES
    ):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "digest_bytes is outside its bound"
        )
    outcome = str(normalized["outcome"])
    if outcome not in AGENT_OUTCOME_NOTIFICATION_RECEIPT_OUTCOMES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_OUTCOME_INVALID", outcome or "missing outcome"
        )
    expected_idempotency_key = agent_outcome_notification_idempotency_key(
        notification_id=str(normalized["notification_id"]),
        target_instance_id=str(normalized["target_instance_id"]),
        adapter_configuration_revision=str(
            normalized["adapter_configuration_revision"]
        ),
    )
    if normalized["idempotency_key"] != expected_idempotency_key:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID", "idempotency key mismatch"
        )
    expected_attempt_id = agent_outcome_notification_attempt_id(
        idempotency_key=expected_idempotency_key
    )
    if normalized["attempt_id"] != expected_attempt_id:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID", "attempt ID mismatch"
        )
    expected_receipt_id = agent_outcome_notification_receipt_id(
        notification_id=str(normalized["notification_id"]),
        attempt_id=expected_attempt_id,
        outcome=outcome,
    )
    if normalized["receipt_id"] != expected_receipt_id or receipt_id != expected_receipt_id:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID", "receipt ID mismatch"
        )
    return normalized


def derive_agent_outcome_notification(
    *,
    store_id: str,
    action_id: str,
    terminal_event_id: str,
    terminal_event_seq: int,
    projected_event_seq: int,
    outcome: str,
    occurred_utc: str,
    creator_instance_id: str,
    target_instance: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Derive one receipt-free notification intent from exact projected facts.

    A Human Action without an original agent instance deliberately has no
    notification object. A recorded but unresolvable identity remains explicit
    as ``unsupported / identity_invalid``.
    """

    creator_instance_id = str(creator_instance_id or "").strip()
    if not creator_instance_id:
        return None
    if outcome not in AGENT_OUTCOME_NOTIFICATION_OUTCOMES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_OUTCOME_INVALID", outcome or "missing outcome"
        )
    if not isinstance(terminal_event_seq, int) or terminal_event_seq < 1:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_EVENT_INVALID", "terminal_event_seq must be positive"
        )
    if not isinstance(projected_event_seq, int) or projected_event_seq < terminal_event_seq:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_EVENT_INVALID",
            "projected_event_seq must be at least terminal_event_seq",
        )

    handle = ""
    participant = ""
    if target_instance is None or not INSTANCE_ID_RE.fullmatch(creator_instance_id):
        state, reason_code = "unsupported", "identity_invalid"
    else:
        target_id = str(target_instance.get("id") or "").strip()
        handle = str(target_instance.get("label") or "").strip()
        participant = str(target_instance.get("participant") or "").strip()
        status = str(target_instance.get("status") or "").strip()
        if (
            target_id != creator_instance_id
            or not INSTANCE_LABEL_RE.fullmatch(handle)
            or not participant
            or status not in {"active", "retired", "terminal"}
        ):
            state, reason_code = "unsupported", "identity_invalid"
            handle = ""
            participant = ""
        elif status != "active":
            state, reason_code = "unsupported", "instance_retired"
        else:
            state, reason_code = "unavailable", "not_sent"

    notification_id = agent_outcome_notification_id(
        store_id=store_id,
        action_id=action_id,
        terminal_event_id=terminal_event_id,
        creator_instance_id=creator_instance_id,
    )
    return {
        "schema": AGENT_OUTCOME_NOTIFICATION_SCHEMA,
        "notification_id": notification_id,
        "source_action_id": _required_text(action_id, field="action_id"),
        "terminal_event_id": _required_text(
            terminal_event_id, field="terminal_event_id"
        ),
        "terminal_event_seq": terminal_event_seq,
        "projected_event_seq": projected_event_seq,
        "outcome": outcome,
        "occurred_utc": _required_text(occurred_utc, field="occurred_utc"),
        "target_instance_id": creator_instance_id,
        "target_instance_handle": handle,
        "target_participant": participant,
        "state": state,
        "reason_code": reason_code,
        "delivery_receipt_id": None,
    }


def public_agent_outcome_notification(row: Mapping[str, Any]) -> dict[str, Any]:
    """Render one projection row without its hidden project-local instance ID."""

    state = str(_row_value(row, "state") or "")
    reason_code = str(_row_value(row, "reason_code") or "")
    if (state, reason_code) not in AGENT_OUTCOME_NOTIFICATION_STATE_REASONS:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_STATE_INVALID", f"{state}/{reason_code}"
        )
    notification_id = str(_row_value(row, "notification_id") or "")
    if not AGENT_OUTCOME_NOTIFICATION_ID_RE.fullmatch(notification_id):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_ID_INVALID", notification_id or "missing ID"
        )
    target_handle = str(_row_value(row, "target_instance_handle") or "")
    if target_handle and not INSTANCE_LABEL_RE.fullmatch(target_handle):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID", "invalid public instance handle"
        )
    if reason_code == "identity_invalid" and target_handle:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID",
            "an invalid identity must not expose an inferred target handle",
        )
    if reason_code != "identity_invalid" and not target_handle:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID", "target handle is missing"
        )
    outcome = str(_row_value(row, "outcome") or "")
    if outcome not in AGENT_OUTCOME_NOTIFICATION_OUTCOMES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_OUTCOME_INVALID", outcome or "missing outcome"
        )
    source_action_id = _required_text(
        _row_value(row, "source_action_id"), field="source_action_id"
    )
    terminal_event_id = _required_text(
        _row_value(row, "terminal_event_id"), field="terminal_event_id"
    )
    terminal_event_seq = _row_value(row, "terminal_event_seq")
    if (
        isinstance(terminal_event_seq, bool)
        or not isinstance(terminal_event_seq, int)
        or terminal_event_seq < 1
    ):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_EVENT_INVALID", "terminal_event_seq must be positive"
        )
    delivery_receipt_id = str(_row_value(row, "delivery_receipt_id") or "")
    receipt_required = reason_code in {
        "adapter_accepted",
        "adapter_delivered",
        "failed",
        "indeterminate",
    }
    if receipt_required and not AGENT_OUTCOME_NOTIFICATION_RECEIPT_ID_RE.fullmatch(
        delivery_receipt_id
    ):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "receipt-backed state lacks a receipt"
        )
    if not receipt_required and delivery_receipt_id:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "receipt-free state carries a receipt"
        )
    return {
        "schema": AGENT_OUTCOME_NOTIFICATION_SCHEMA,
        "notification_id": notification_id,
        "source": {
            "domain": "human_action",
            "public_id": source_action_id,
            "terminal_event_id": terminal_event_id,
            "terminal_event_seq": terminal_event_seq,
            "outcome": outcome,
            "occurred_utc": str(_row_value(row, "occurred_utc") or ""),
        },
        "target_instance": target_handle,
        "state": state,
        "reason_code": reason_code,
        "delivery_receipt_id": delivery_receipt_id or None,
    }


def build_agent_outcome_notification_list(
    conn: sqlite3.Connection,
    *,
    target_instance_id: str,
    target_instance_handle: str,
    after_event_seq: int,
    limit: int = DEFAULT_AGENT_NOTIFICATION_LIMIT,
    max_bytes: int = DEFAULT_AGENT_NOTIFICATION_BYTES,
    store_id: str,
    repository_event_seq: int,
    source_log_sha256: str,
) -> dict[str, Any]:
    """Build one bounded exact-instance notification page from a read snapshot."""

    _validate_query_bounds(
        after_event_seq=after_event_seq,
        limit=limit,
        max_bytes=max_bytes,
    )
    target_instance_id = _required_text(
        target_instance_id, field="target_instance_id"
    )
    target_instance_handle = _required_text(
        target_instance_handle, field="target_instance_handle"
    )
    total = int(
        conn.execute(
            "SELECT COUNT(*) FROM agent_outcome_notifications "
            "WHERE target_instance_id=? AND projected_event_seq>?",
            (target_instance_id, after_event_seq),
        ).fetchone()[0]
    )
    rows = conn.execute(
        "SELECT * FROM agent_outcome_notifications "
        "WHERE target_instance_id=? AND projected_event_seq>? "
        "ORDER BY projected_event_seq, notification_id LIMIT ?",
        (target_instance_id, after_event_seq, limit),
    ).fetchall()
    items = []
    for row in rows:
        item = public_agent_outcome_notification(row)
        item["event_seq"] = int(row["projected_event_seq"])
        items.append(item)
    report = _notification_report(
        schema=AGENT_OUTCOME_NOTIFICATION_LIST_SCHEMA,
        target_instance_handle=target_instance_handle,
        after_event_seq=after_event_seq,
        store_id=store_id,
        repository_event_seq=repository_event_seq,
        source_log_sha256=source_log_sha256,
        items=items,
        total=total,
    )
    return _fit_notification_report(report, max_bytes=max_bytes)


def build_agent_instance_wait_report(
    conn: sqlite3.Connection,
    *,
    target_instance_id: str,
    target_instance_handle: str,
    reply_request_ids: list[str],
    after_event_seq: int,
    limit: int = DEFAULT_AGENT_NOTIFICATION_LIMIT,
    max_bytes: int = DEFAULT_AGENT_NOTIFICATION_BYTES,
    store_id: str,
    repository_event_seq: int,
    source_log_sha256: str,
) -> dict[str, Any]:
    """Collect bounded instance-addressed changes without acknowledging them."""

    _validate_query_bounds(
        after_event_seq=after_event_seq,
        limit=limit,
        max_bytes=max_bytes,
    )
    if len(reply_request_ids) > MAX_AGENT_NOTIFICATION_REPLY_REQUESTS:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID",
            f"at most {MAX_AGENT_NOTIFICATION_REPLY_REQUESTS} reply requests are allowed",
        )
    if len(set(reply_request_ids)) != len(reply_request_ids):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID", "reply request IDs must be unique"
        )
    target_instance_id = _required_text(
        target_instance_id, field="target_instance_id"
    )
    target_instance_handle = _required_text(
        target_instance_handle, field="target_instance_handle"
    )
    changes: list[dict[str, Any]] = []
    request_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM messages WHERE kind='request' AND event_seq>? "
            "AND recipient_instance_ids_json LIKE ?",
            (after_event_seq, f'%"{target_instance_id}"%'),
        ).fetchone()[0]
    )
    request_rows = conn.execute(
        "SELECT id, title, sender, sender_instance_id, status, event_seq, created_utc "
        "FROM messages WHERE kind='request' AND event_seq>? "
        "AND recipient_instance_ids_json LIKE ? ORDER BY event_seq, id LIMIT ?",
        (after_event_seq, f'%"{target_instance_id}"%', limit),
    ).fetchall()
    for row in request_rows:
        changes.append(
            {
                "kind": "request",
                "id": str(row["id"]),
                "event_seq": int(row["event_seq"]),
                "created_utc": str(row["created_utc"]),
                "sender": _public_instance_or_participant(
                    conn,
                    participant=str(row["sender"] or ""),
                    instance_id=str(row["sender_instance_id"] or ""),
                ),
                "title": str(row["title"] or ""),
                "status": str(row["status"] or ""),
            }
        )
    response_total = 0
    if reply_request_ids:
        placeholders = ",".join("?" for _ in reply_request_ids)
        response_total = int(
            conn.execute(
                "SELECT COUNT(*) FROM messages WHERE kind='response' AND event_seq>? "
                f"AND request_id IN ({placeholders})",
                (after_event_seq, *reply_request_ids),
            ).fetchone()[0]
        )
        response_rows = conn.execute(
            "SELECT id, request_id, summary, sender, sender_instance_id, event_seq, "
            "created_utc FROM messages WHERE kind='response' AND event_seq>? "
            f"AND request_id IN ({placeholders}) ORDER BY event_seq, id LIMIT ?",
            (after_event_seq, *reply_request_ids, limit),
        ).fetchall()
        for row in response_rows:
            changes.append(
                {
                    "kind": "response",
                    "id": str(row["id"]),
                    "request_id": str(row["request_id"] or ""),
                    "event_seq": int(row["event_seq"]),
                    "created_utc": str(row["created_utc"]),
                    "sender": _public_instance_or_participant(
                        conn,
                        participant=str(row["sender"] or ""),
                        instance_id=str(row["sender_instance_id"] or ""),
                    ),
                    "summary": str(row["summary"] or ""),
                }
            )
    notification_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM agent_outcome_notifications "
            "WHERE target_instance_id=? AND projected_event_seq>?",
            (target_instance_id, after_event_seq),
        ).fetchone()[0]
    )
    notification_rows = conn.execute(
        "SELECT * FROM agent_outcome_notifications "
        "WHERE target_instance_id=? AND projected_event_seq>? "
        "ORDER BY projected_event_seq, notification_id LIMIT ?",
        (target_instance_id, after_event_seq, limit),
    ).fetchall()
    for row in notification_rows:
        changes.append(
            {
                "kind": "outcome_notification",
                "id": str(row["notification_id"]),
                "event_seq": int(row["projected_event_seq"]),
                "created_utc": str(row["occurred_utc"]),
                "notification": public_agent_outcome_notification(row),
            }
        )
    changes.sort(key=lambda item: (int(item["event_seq"]), str(item["id"])))
    total = request_total + response_total + notification_total
    report = _notification_report(
        schema=AGENT_INSTANCE_WAIT_SCHEMA,
        target_instance_handle=target_instance_handle,
        after_event_seq=after_event_seq,
        store_id=store_id,
        repository_event_seq=repository_event_seq,
        source_log_sha256=source_log_sha256,
        items=changes[:limit],
        total=total,
    )
    report["status"] = "changed" if total else "unchanged"
    report["reply_request_ids"] = list(reply_request_ids)
    return _fit_notification_report(report, max_bytes=max_bytes)


def validate_wait_reply_requests(
    conn: sqlite3.Connection, reply_request_ids: list[str]
) -> None:
    """Require every wait reply selector to name one exact canonical request."""

    if len(reply_request_ids) > MAX_AGENT_NOTIFICATION_REPLY_REQUESTS:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID",
            f"at most {MAX_AGENT_NOTIFICATION_REPLY_REQUESTS} reply requests are allowed",
        )
    if len(set(reply_request_ids)) != len(reply_request_ids):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID", "reply request IDs must be unique"
        )
    for request_id in reply_request_ids:
        row = conn.execute(
            "SELECT kind FROM messages WHERE id=?", (str(request_id),)
        ).fetchone()
        if row is None or str(row["kind"]) != "request":
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_REQUEST_UNKNOWN", str(request_id)
            )


def _notification_report(
    *,
    schema: str,
    target_instance_handle: str,
    after_event_seq: int,
    store_id: str,
    repository_event_seq: int,
    source_log_sha256: str,
    items: list[dict[str, Any]],
    total: int,
) -> dict[str, Any]:
    cursor_event_seq = (
        max(int(item["event_seq"]) for item in items) if items else after_event_seq
    )
    return {
        "schema": schema,
        "privacy_class": "project_private",
        "complete": len(items) == total,
        "request": {
            "target_instance": target_instance_handle,
            "after_event_seq": after_event_seq,
        },
        "repository": {
            "store_id": _required_text(store_id, field="store_id"),
            "event_seq": repository_event_seq,
            "source_log_sha256": _required_text(
                source_log_sha256, field="source_log_sha256"
            ),
        },
        "cursor": {"event_seq": cursor_event_seq},
        "total": total,
        "omitted": total - len(items),
        "items": items,
    }


def _fit_notification_report(
    report: dict[str, Any], *, max_bytes: int
) -> dict[str, Any]:
    while report["items"] and len(canonical_json(report)) > max_bytes:
        report["items"].pop()
        report["omitted"] += 1
        report["complete"] = False
        report["cursor"]["event_seq"] = (
            max(int(item["event_seq"]) for item in report["items"])
            if report["items"]
            else int(report["request"]["after_event_seq"])
        )
    if len(canonical_json(report)) > max_bytes:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_OUTPUT_TOO_LARGE",
            "the bounded envelope exceeds max_bytes",
        )
    return report


def _validate_query_bounds(*, after_event_seq: int, limit: int, max_bytes: int) -> None:
    if isinstance(after_event_seq, bool) or after_event_seq < 0:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID", "after_event_seq must be non-negative"
        )
    if not 1 <= limit <= MAX_AGENT_NOTIFICATION_LIMIT:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID",
            f"limit must be between 1 and {MAX_AGENT_NOTIFICATION_LIMIT}",
        )
    if not MIN_AGENT_NOTIFICATION_BYTES <= max_bytes <= MAX_AGENT_NOTIFICATION_BYTES:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID",
            f"max_bytes must be between {MIN_AGENT_NOTIFICATION_BYTES} "
            f"and {MAX_AGENT_NOTIFICATION_BYTES}",
        )


def _public_instance_or_participant(
    conn: sqlite3.Connection, *, participant: str, instance_id: str
) -> str:
    if not instance_id:
        return participant
    row = conn.execute(
        "SELECT label FROM agent_instances WHERE id=?", (instance_id,)
    ).fetchone()
    return str(row["label"]) if row is not None else "[unknown-instance]"


def _row_value(row: Mapping[str, Any], field: str) -> Any:
    try:
        return row[field]
    except (KeyError, IndexError):
        return None


def _required_text(value: Any, *, field: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_FIELD_INVALID", f"{field} must be non-empty"
        )
    return text


def _bounded_text(value: Any, *, field: str, max_length: int) -> str:
    text = _required_text(value, field=field)
    if "\n" in text or "\r" in text or len(text) > max_length:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_FIELD_INVALID",
            f"{field} must be one line with at most {max_length} characters",
        )
    return text


def _sha256_hex(value: Any, *, field: str) -> str:
    text = str(value or "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_FIELD_INVALID", f"{field} must be lowercase sha256"
        )
    return text


def _notification_id(value: str) -> str:
    if not AGENT_OUTCOME_NOTIFICATION_ID_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_ID_INVALID", value or "missing ID"
        )
    return value


def _receipt_id(value: str) -> str:
    if not AGENT_OUTCOME_NOTIFICATION_RECEIPT_ID_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", value or "missing receipt ID"
        )
    return value


def _idempotency_key(value: str) -> str:
    if not AGENT_OUTCOME_NOTIFICATION_IDEMPOTENCY_KEY_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "invalid idempotency key"
        )
    return value


def _attempt_id(value: str) -> str:
    if not AGENT_OUTCOME_NOTIFICATION_ATTEMPT_ID_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_INVALID", "invalid attempt ID"
        )
    return value


def _instance_id(value: str) -> str:
    if not INSTANCE_ID_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID", "invalid project-local instance ID"
        )
    return value


def _instance_handle(value: str) -> str:
    if not INSTANCE_LABEL_RE.fullmatch(value):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID", "invalid public instance handle"
        )
    return value
