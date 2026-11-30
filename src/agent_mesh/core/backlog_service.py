"""Shared locked backlog-link write service for trusted application adapters.

Adapters own admission policy, operation identity, retry ordering and recovery.
CLI keeps its legacy rebuild/recovery behavior. MCP admits schema-validated input
under a revalidated host session and performs exact retry lookup BEFORE new-write
CAS. Neither an admission callback nor this service authenticates a caller.

The canonical backlog item-row revision does not include append-only links.
Adding a link therefore does not advance that revision; adapters must not claim
link-set CAS or invent an aggregate revision from the new event's hash.
"""
from __future__ import annotations

from typing import Any, Callable

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.events import Event, generate_event_id
from agent_mesh.core.lock import LockHandle, is_active_lock_handle


class BacklogServiceError(ValueError):
    """Closed internal error; adapters own public error/receipt mapping."""


CommitResult = tuple[dict[str, Any], bool, bool]


def link_backlog_reference(
    config: AgentMeshConfig, *, lock_handle: LockHandle, actor: str,
    item_id: str, ref_type: str, ref_value: str,
    require_item: Callable[[], str | None], commit: Callable[[Event], CommitResult],
    actor_instance_id: str = "", extra_payload: dict[str, Any] | None = None,
) -> CommitResult:
    """Admit, construct and commit one link while the same real lock is held.

    ``require_item`` is trusted adapter admission (existence, optional item-row
    CAS and duplicate policy). It returns None/reference_added for the legacy
    link event, or reference_already_present for the closed MCP audit outcome. ``commit`` is a trusted canonical writer strategy;
    it must use this same lock and return (record, created, derived_available).
    A post-commit lock failure does NOT establish that no event was committed.
    Legacy CLI accepts arbitrary string reference types and duplicate links; this
    shared service preserves them. MCP's narrower schema belongs in its adapter.
    """
    def require_lock() -> None:
        if (not isinstance(lock_handle, LockHandle)
                or not is_active_lock_handle(lock_handle, config.agent_dir / ".mail-lock")):
            raise BacklogServiceError("backlog_lock_authority_unavailable")

    require_lock()
    if any(type(value) is not str for value in (actor, actor_instance_id, item_id, ref_type, ref_value)):
        raise BacklogServiceError("backlog_link_input_invalid")
    if extra_payload is not None and (
        type(extra_payload) is not dict
        or set(extra_payload) - {"mcp_operation", "reason"}
    ):
        raise BacklogServiceError("backlog_link_payload_invalid")
    effect = require_item()
    require_lock()
    if effect not in (None, "reference_added", "reference_already_present"):
        raise BacklogServiceError("backlog_link_effect_invalid")
    payload = {**(extra_payload or {}), "item_id": item_id,
               "ref_type": ref_type, "ref_value": ref_value}
    kind = "backlog_link_added"
    if effect == "reference_already_present":
        if (not actor_instance_id or extra_payload is None
                or set(extra_payload) != {"mcp_operation", "reason"}
                or type(extra_payload["mcp_operation"]) is not dict
                or not extra_payload["mcp_operation"]
                or type(extra_payload["reason"]) is not str
                or not extra_payload["reason"]):
            raise BacklogServiceError("backlog_link_noop_binding_required")
        kind = "backlog_event_recorded"
        payload = {"item_id": item_id, "actor": actor,
                   "event_type": "reference_already_present",
                   "details": {"schema": "agent-mesh.backlog-link-noop.v1",
                               "ref_type": ref_type, "ref_value": ref_value,
                               "reason": extra_payload["reason"]},
                   "mcp_operation": extra_payload["mcp_operation"]}
    event = Event(
        event_id=generate_event_id(), actor=actor, actor_instance_id=actor_instance_id,
        kind=kind, entity_id=item_id, thread_id=item_id, payload=payload,
    )
    result = commit(event)
    try:
        require_lock()
    except BacklogServiceError:
        raise BacklogServiceError("backlog_write_outcome_unknown_lock_released") from None
    return result


# Canonical authored item fields. Unknown domain metadata remains intact; only
# transport operation evidence from an earlier write is discarded on composition.
BACKLOG_PAYLOAD_FIELDS = {
    "id", "title", "item_type", "summary", "root_cause_summary", "architectural_category",
    "status", "priority", "launch_scope", "release_phase", "production_state", "disposition",
    "owner_hint", "owner_instance_id", "lane", "notes", "human_attention", "workflow_origin", "refs",
}


def compose_backlog_payload(existing, changes, *, item_id, overrides=None, appended_refs=()):
    """Compose a fresh full item payload without inheriting prior retry identities.

    ``changes`` and ``overrides`` are adapter-admitted authored fields. Protected
    operation metadata must be attached AFTER this function by the current writer.
    CLI compatibility allows domain extensions; MCP enforces its closed schema.
    """
    from agent_mesh.config import ConfigError
    from agent_mesh.core.backlog_attention import BacklogAttentionError, normalize_backlog_human_attention
    from agent_mesh.core.workflow_origin import refs_with_workflow_origin

    if changes.get("id") and str(changes["id"]) != item_id:
        raise ConfigError(f"JSON id {changes['id']!r} does not match --id {item_id!r}")
    payload = {key: value for key, value in (existing or {}).items()
               if key not in {"write_operation", "mcp_operation", "mcp_request"}}
    payload.update(changes)
    payload["id"] = item_id
    for key, value in (overrides or {}).items():
        if value is not None:
            payload[key] = value
    if "human_attention" in payload:
        try:
            payload["human_attention"] = normalize_backlog_human_attention(payload["human_attention"])
        except BacklogAttentionError as exc:
            raise ConfigError(str(exc)) from exc
    refs = payload.get("refs", [])
    if refs is None:
        refs = []
    if not isinstance(refs, list):
        raise ConfigError("backlog refs must be a list")
    payload["refs"] = refs_with_workflow_origin(
        [*refs, *appended_refs], payload.get("workflow_origin"),
        replace=bool(payload.get("workflow_origin")))
    for key in BACKLOG_PAYLOAD_FIELDS - {"refs"}:
        if payload.get(key) is None:
            payload.pop(key, None)
    return payload


def allocate_backlog_id(item_ids, *, occurred_utc: str, project_timezone: str) -> str:
    """Allocate from authoritative item IDs under the caller's canonical lock."""
    from datetime import UTC, datetime
    import re
    from zoneinfo import ZoneInfo

    instant = datetime.fromisoformat(occurred_utc.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    date_stamp = instant.astimezone(ZoneInfo(project_timezone)).strftime("%Y%m%d")
    pattern = re.compile(rf"^BKL-{date_stamp}-(\d+)$")
    sequences = [int(match.group(1)) for item_id in item_ids
                 if (match := pattern.fullmatch(str(item_id))) is not None]
    return f"BKL-{date_stamp}-{max(sequences, default=0) + 1:02d}"


def upsert_backlog_item(config: AgentMeshConfig, *, lock_handle: LockHandle, actor: str,
                        item_id: str, occurred_utc: str, write_intent: str,
                        prepare_payload: Callable[[], dict[str, Any]],
                        commit: Callable[[Event], CommitResult],
                        actor_instance_id: str = "") -> CommitResult:
    """Shared event construction/commit; adapters admit, existing append rules govern.

    Exact retry lookup must precede this fresh-write service. The protected
    prepare_payload callback performs existence/CAS/owner checks and composition.
    It cannot grant authority or bypass append-time attention and assurance gates.
    """
    from agent_mesh.config import ConfigError

    def require_lock():
        if (not isinstance(lock_handle, LockHandle)
                or not is_active_lock_handle(lock_handle, config.agent_dir / ".mail-lock")):
            raise BacklogServiceError("backlog_lock_authority_unavailable")

    require_lock()
    if write_intent not in {"create", "update", "upsert"}:
        raise BacklogServiceError("backlog_write_intent_invalid")
    payload = dict(prepare_payload())
    require_lock()
    if payload.get("id") != item_id:
        raise BacklogServiceError("backlog_item_identity_mismatch")
    if not payload.get("title"):
        raise ConfigError(f"backlog upsert requires --title for new item {item_id}; "
                          "partial updates are only allowed after the item exists")
    attention = payload.get("human_attention")
    if isinstance(attention, dict) and attention.get("required"):
        recipient = str(attention["recipient"])
        if recipient not in config.participants:
            raise ConfigError(f"human Attention recipient {recipient!r} is not in participants")
    payload["write_intent"] = write_intent
    event = Event(event_id=generate_event_id(), occurred_utc=occurred_utc, actor=actor,
                  actor_instance_id=actor_instance_id, kind="backlog_item_upserted",
                  entity_id=item_id, thread_id=item_id, payload=payload)
    result = commit(event)
    try:
        require_lock()
    except BacklogServiceError:
        raise BacklogServiceError("backlog_write_outcome_unknown_lock_released") from None
    return result


def backlog_payload_from_row(row) -> dict[str, Any]:
    """Preserve the canonical CLI item payload and domain metadata projection."""
    from agent_mesh.store.sqlite import json_loads

    payload = json_loads(row["meta_json"], {})
    if not isinstance(payload, dict):
        payload = {}
    payload.update(
        {
            "id": row["id"],
            "title": row["title"],
            "item_type": row["item_type"],
            "summary": row["summary"],
            "root_cause_summary": row["root_cause_summary"],
            "architectural_category": row["architectural_category"],
            "status": row["status"],
            "priority": row["priority"],
            "launch_scope": row["launch_scope"],
            "release_phase": row["release_phase"],
            "production_state": row["production_state"],
            "disposition": row["disposition"],
            "owner_hint": row["owner_hint"],
            "owner_instance_id": row["owner_instance_id"],
            "lane": row["lane"],
            "notes": row["notes"],
            "workflow_origin": row["workflow_origin"],
            "refs": json_loads(row["refs_json"], []),
        }
    )
    return payload
