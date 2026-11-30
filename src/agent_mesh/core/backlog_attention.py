"""Closed provenance contract for deliberate backlog-to-human Attention transitions."""

from __future__ import annotations

import json
import shlex
import unicodedata
from typing import Any, Iterable, Mapping


BACKLOG_HUMAN_ATTENTION_SCHEMA = "agent-mesh.backlog-human-attention.v1"
BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA = (
    "agent-mesh.backlog-human-attention-provenance.v1"
)
BACKLOG_HUMAN_ATTENTION_PROVENANCE_KEY = "human_attention_provenance"
# Short aliases are shared by replay and presentation code. The longer names
# remain explicit for external callers.
HUMAN_ATTENTION_PROVENANCE_SCHEMA = BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA
HUMAN_ATTENTION_PROVENANCE_KEY = BACKLOG_HUMAN_ATTENTION_PROVENANCE_KEY
MAX_BACKLOG_ATTENTION_RECIPIENT_BYTES = 128
MAX_BACKLOG_ATTENTION_REASON_BYTES = 512
TERMINAL_BACKLOG_STATUSES = frozenset(
    {
        "accepted",
        "canceled",
        "cancelled",
        "closed",
        "complete",
        "completed",
        "done",
        "duplicate",
        "rejected",
        "resolved",
        "wontfix",
    }
)


class BacklogAttentionError(ValueError):
    """Raised when explicit backlog Attention provenance is malformed."""


def backlog_attention_admission_guidance(
    item_id: str,
    owner: str,
    *,
    recipient: str = "human",
    source_revision_sha256: str = "<current backlog revision_sha256>",
    configuration_revision_sha256: str = "<current human-action configuration revision>",
) -> dict[str, Any]:
    """Return stable, complete guidance for replacing a reason-only escalation."""

    normalized_owner = str(owner or "").strip() or "unassigned agent"
    payload = {
        "recipient": recipient,
        "kind": "action",
        "reason": "[Explain why this specific human-only input is needed now.]",
        "ask": "[State the exact operation, information, or choice requested.]",
        "consequence": "[State what happens if the person acts, declines, or defers.]",
        "source_ref": {
            "kind": "canonical_reference",
            "domain": "backlog",
            "public_id": item_id,
            "revision_sha256": source_revision_sha256,
        },
    }
    command = (
        "agent-mesh --instance '<your-public-handle>' human-action create "
        f"--configuration-revision {shlex.quote(configuration_revision_sha256)} "
        f"--operation-key {shlex.quote('<unique-operation-key>')} "
        "--json "
        + shlex.quote(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
    )
    return {
        "schema": "agent-mesh.backlog-attention-admission-error.v1",
        "code": "BACKLOG_ATTENTION_HUMAN_ACTION_REQUIRED",
        "item_id": item_id,
        "preparation_owner": normalized_owner,
        "missing_requirements": [
            "a pending typed Human Action",
            "an exact version-bound backlog source_ref",
            "a concrete ask, reason, consequence, and recipient",
        ],
        "message": (
            "A new or changed reason-only backlog escalation is not actionable. "
            f"Preparation remains owned by {normalized_owner}. Create or select an exact "
            "pending typed Human Action; do not also set backlog human_attention."
        ),
        "read_argv": [
            ["agent-q", "backlog", "show", item_id, "--json"],
            ["agent-q", "human-actions", "config", "--json"],
            [
                "agent-q",
                "human-actions",
                "context",
                "--recipient",
                recipient,
                "--state",
                "pending",
                "--source",
                item_id,
                "--json",
            ],
        ],
        "command": command,
        "operation_key_rule": (
            "Choose a unique operation key for this ask; reuse it only for an identical retry."
        ),
        "payload_example": payload,
    }


def normalize_backlog_human_attention_provenance(value: Any) -> dict[str, Any]:
    """Validate provenance derived from the event that introduced an active flag."""

    fields = {
        "schema",
        "actor",
        "actor_instance_id",
        "event_id",
        "event_seq",
        "occurred_utc",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        raise BacklogAttentionError(
            "backlog human_attention provenance must contain schema, actor, "
            "actor_instance_id, event_id, event_seq, and occurred_utc"
        )
    if value.get("schema") != BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA:
        raise BacklogAttentionError(
            "backlog human_attention provenance schema must be "
            f"{BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA}"
        )
    event_seq = value.get("event_seq")
    if isinstance(event_seq, bool) or not isinstance(event_seq, int) or event_seq < 0:
        raise BacklogAttentionError(
            "backlog human_attention provenance event_seq must be a non-negative integer"
        )
    normalized = {"schema": BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA}
    for field in ("actor", "actor_instance_id", "event_id", "occurred_utc"):
        normalized[field] = _one_line(
            value.get(field),
            field=f"provenance {field}",
            max_bytes=256,
            required=False,
        )
    normalized["event_seq"] = event_seq
    return normalized


def derive_active_backlog_attention_provenance(
    records: Iterable[Mapping[str, Any]], item_id: str
) -> dict[str, Any] | None:
    """Derive the introducing event without changing replayed backlog row hashes."""

    return derive_active_backlog_attention_provenances(records, {item_id}).get(item_id)


def derive_active_backlog_attention_provenances(
    records: Iterable[Mapping[str, Any]], item_ids: Iterable[str] | None = None
) -> dict[str, dict[str, Any]]:
    """Derive active legacy-attention authors for many items in one history pass."""

    selected = {str(item_id) for item_id in item_ids} if item_ids is not None else None
    active: dict[str, dict[str, Any]] = {}
    provenances: dict[str, dict[str, Any]] = {}
    projected_statuses: dict[str, str] = {}
    for record in records:
        if str(record.get("kind") or "") != "backlog_item_upserted":
            continue
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            continue
        record_item_id = str(payload.get("id") or record.get("entity_id") or "")
        if not record_item_id or (selected is not None and record_item_id not in selected):
            continue
        previous_status = projected_statuses.get(record_item_id, "none")
        next_status = str(payload.get("status") or previous_status)
        # Replay evaluates the inherited status for attention clearing, then
        # stores the payload status with its historical "open" default.
        projected_statuses[record_item_id] = str(payload.get("status", "open"))
        if backlog_status_is_terminal(next_status):
            active.pop(record_item_id, None)
            provenances.pop(record_item_id, None)
            continue
        if "human_attention" not in payload:
            active.pop(record_item_id, None)
            provenances.pop(record_item_id, None)
            continue
        attention = normalize_backlog_human_attention(payload.get("human_attention"))
        if not attention["required"]:
            active.pop(record_item_id, None)
            provenances.pop(record_item_id, None)
            continue
        if active.get(record_item_id) != attention:
            provenances[record_item_id] = normalize_backlog_human_attention_provenance(
                {
                    "schema": BACKLOG_HUMAN_ATTENTION_PROVENANCE_SCHEMA,
                    "actor": str(record.get("actor") or ""),
                    "actor_instance_id": str(record.get("actor_instance_id") or ""),
                    "event_id": str(record.get("event_id") or ""),
                    "event_seq": (
                        record.get("event_seq")
                        if isinstance(record.get("event_seq"), int)
                        and not isinstance(record.get("event_seq"), bool)
                        else 0
                    ),
                    "occurred_utc": str(record.get("occurred_utc") or ""),
                }
            )
        active[record_item_id] = attention
    return provenances


def validate_backlog_attention_admission(
    *,
    item_id: str,
    actor: str,
    actor_instance_id: str,
    payload: Mapping[str, Any],
    previous_attention: Mapping[str, Any] | None,
    previous_provenance: Mapping[str, Any] | None,
    previous_owner_instance_id: str,
    previous_owner_label: str,
    previous_status: str,
) -> None:
    """Enforce D036 for one candidate append without changing historical replay."""

    prior = (
        normalize_backlog_human_attention(previous_attention)
        if previous_attention is not None
        else None
    )
    supplied = "human_attention" in payload
    candidate = (
        normalize_backlog_human_attention(payload.get("human_attention"))
        if supplied
        else None
    )
    prior_active = bool(prior and prior["required"])
    next_status = str(payload.get("status") or previous_status)
    terminal = backlog_status_is_terminal(next_status)

    if candidate is not None and candidate["required"]:
        if not prior_active or candidate != prior:
            guidance = backlog_attention_admission_guidance(
                item_id,
                previous_owner_label,
                recipient=str(candidate["recipient"]),
            )
            raise BacklogAttentionError(
                f"{guidance['code']}: "
                + json.dumps(guidance, sort_keys=True, separators=(",", ":"))
            )

    withdrawal = prior_active and (
        terminal or not supplied or candidate is None or not candidate["required"]
    )
    if not withdrawal:
        return

    explicit_withdrawal = bool(
        supplied and candidate is not None and not candidate["required"]
    )
    if not explicit_withdrawal:
        raise BacklogAttentionError(
            "BACKLOG_ATTENTION_EXPLICIT_WITHDRAWAL_REQUIRED: an active legacy "
            "escalation must be withdrawn with human_attention required=false and an "
            "attributed correction reason; omission or terminal status cannot clear it"
        )

    provenance = None
    if previous_provenance is not None:
        provenance = normalize_backlog_human_attention_provenance(previous_provenance)
    selected_instance = str(actor_instance_id or "").strip()
    author_instance = str(
        provenance.get("actor_instance_id") if provenance is not None else ""
    ).strip()
    owner_instance = str(previous_owner_instance_id or "").strip()
    authorized = bool(
        author_instance
        and selected_instance
        and (
            selected_instance == author_instance
            or (owner_instance and selected_instance == owner_instance)
        )
    )
    if not authorized:
        raise BacklogAttentionError(
            "BACKLOG_ATTENTION_WITHDRAWAL_AUTHORITY_REQUIRED: only the attributed "
            "agent author or current agent owner may withdraw this legacy escalation; "
            "terminal status does not bypass that fence, and a human tracking pin "
            "requires its authenticated human control"
        )


def normalize_backlog_human_attention(value: Any) -> dict[str, Any]:
    """Validate one closed, explicit human-Attention transition payload."""

    if not isinstance(value, Mapping) or set(value) != {
        "schema",
        "required",
        "recipient",
        "reason",
    }:
        raise BacklogAttentionError(
            "backlog human_attention must contain schema, required, recipient, and reason"
        )
    if value.get("schema") != BACKLOG_HUMAN_ATTENTION_SCHEMA:
        raise BacklogAttentionError(
            f"backlog human_attention schema must be {BACKLOG_HUMAN_ATTENTION_SCHEMA}"
        )
    required = value.get("required")
    if not isinstance(required, bool):
        raise BacklogAttentionError("backlog human_attention required must be boolean")
    recipient = _one_line(
        value.get("recipient"),
        field="recipient",
        max_bytes=MAX_BACKLOG_ATTENTION_RECIPIENT_BYTES,
        required=required,
    )
    reason = _one_line(
        value.get("reason"),
        field="reason",
        max_bytes=MAX_BACKLOG_ATTENTION_REASON_BYTES,
        required=True,
    )
    if not required and recipient:
        raise BacklogAttentionError(
            "cleared backlog human_attention must use an empty recipient"
        )
    return {
        "schema": BACKLOG_HUMAN_ATTENTION_SCHEMA,
        "required": required,
        "recipient": recipient,
        "reason": reason,
    }


def backlog_status_is_terminal(value: Any) -> bool:
    """Return whether a projected backlog status closes an Attention request."""

    return str(value or "").strip().casefold() in TERMINAL_BACKLOG_STATUSES


def _one_line(value: Any, *, field: str, max_bytes: int, required: bool) -> str:
    if not isinstance(value, str):
        raise BacklogAttentionError(f"backlog human_attention {field} must be text")
    if value != value.strip() or unicodedata.normalize("NFC", value) != value:
        raise BacklogAttentionError(
            f"backlog human_attention {field} must be trimmed NFC text"
        )
    if "\n" in value or "\r" in value or "\x00" in value:
        raise BacklogAttentionError(
            f"backlog human_attention {field} must be one line"
        )
    if required and not value:
        raise BacklogAttentionError(f"backlog human_attention {field} is required")
    if len(value.encode("utf-8")) > max_bytes:
        raise BacklogAttentionError(
            f"backlog human_attention {field} exceeds {max_bytes} UTF-8 bytes"
        )
    return value
