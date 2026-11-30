"""Pure single-event MCP operation bindings and internal canonical event proofs.

Trusted host code must hold its verified, complete snapshot lock throughout a
call. These functions neither append nor authenticate tool arguments. They do
not produce public MCP receipts: exact domain revision references still require
an authoritative domain resolver. No CLI legacy operation is adopted here.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from agent_mesh.core.mcp_session import SessionBinding, TrustedSessionSnapshot

OPERATION_SCHEMA = "agent-mesh.mcp-operation.v1"
OPERATION_PAYLOAD_KEY = "mcp_operation"
MAX_INPUT_BYTES = 65536
# Only audited canonical operation anchors. The source-only referral service
# binds this key to its first event and reconciles its pending suffix itself;
# generic lookup never claims the compound result. Dispatch remains separate.
_EVENT_KINDS = {
    ("request", "create"): "req_created",
    ("request", "close"): "req_status_changed",
    ("request", "reopen"): "req_status_changed",
    ("response", "record"): "res_posted",
    ("backlog", "create"): "backlog_item_upserted",
    ("backlog", "update"): "backlog_item_upserted",
    ("backlog", "link"): "backlog_link_added",
    ("backlog", "refer"): "backlog_event_recorded",
    ("decision", "propose"): "decision_proposed",
    ("decision", "revise"): "decision_metadata_updated",
    ("ruling", "record"): "agent_ruling_recorded",
    ("ruling", "revise"): "agent_ruling_revised",
    ("ruling", "withdraw"): "agent_ruling_withdrawn",
    ("review", "flag"): "review_assurance_flagged",
    ("human_action", "create"): "human_action_created",
    ("human_action", "revise"): "human_action_revised",
    ("human_action", "withdraw"): "human_action_withdrawn",
    ("human_action", "reopen"): "human_action_reopened",
    ("human_action", "curate"): "human_action_curated",
    ("handoff", "save"): "handoff_written",
}
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_SECRET = re.compile(
    r"(?i)(?:api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|bearer|password|secret|"
    r"(?:^|[-_:/])(?:sk|ghp|github_pat)[-_][A-Za-z0-9]{8,})"
)
_SHA = re.compile(r"[0-9a-f]{64}")


class OperationError(ValueError):
    """Closed error code; never includes keys, input, or canonical payloads."""


def _validate_identity(domain: str, action: str, operation_key: str) -> None:
    if (not isinstance(domain, str) or not isinstance(action, str)
            or (domain, action) not in _EVENT_KINDS):
        raise OperationError("unsupported_operation")
    if (not isinstance(operation_key, str) or not _KEY.fullmatch(operation_key)
            or _SECRET.search(operation_key)):
        raise OperationError("invalid_operation_key")


def normalized_input_digest(value: Any) -> str:
    """Canonicalize JSON structure only; preserve every caller field value.

    Closed domain schema validation must precede this function. Reject Python
    coercions (tuple, numeric object keys, custom objects) rather than silently
    changing input. Structural limits also bound recursion before serialization.
    """
    nodes = 0

    def check(item: Any, depth: int = 0) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_INPUT_BYTES or depth > 64:
            raise OperationError("invalid_operation_input")
        if item is None or type(item) in (str, bool, int):
            return
        if type(item) is float and math.isfinite(item):
            return
        if type(item) is list:
            for child in item:
                check(child, depth + 1)
            return
        if type(item) is dict and all(type(key) is str for key in item):
            for child in item.values():
                check(child, depth + 1)
            return
        raise OperationError("invalid_operation_input")

    try:
        check(value)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise OperationError("invalid_operation_input") from None
    if len(encoded) > MAX_INPUT_BYTES:
        raise OperationError("invalid_operation_input")
    return hashlib.sha256(encoded).hexdigest()


def prepare_operation_binding(binding: SessionBinding, snapshot: TrustedSessionSnapshot, *,
                              domain: str, action: str, operation_key: str,
                              normalized_input: Any) -> dict[str, str]:
    """Build exact P0 metadata for inclusion in the same domain event append."""
    binding.require_current(snapshot)
    _validate_identity(domain, action, operation_key)
    return {"schema": OPERATION_SCHEMA, "project_key": binding.project_key,
            "store_id": binding.store_id, "domain": domain, "action": action,
            "actor": binding.participant, "actor_instance_id": binding.instance_id,
            "authority_sha256": binding.expected_authority_sha256,
            "operation_key": operation_key,
            "normalized_input_sha256": normalized_input_digest(normalized_input)}


def _is_backlog_link_noop(record: dict[str, Any]) -> bool:
    """Closed audit discriminator only; domain replay must still prove prior presence."""
    payload = record.get("payload")
    if (record.get("kind") != "backlog_event_recorded" or type(payload) is not dict
            or set(payload) != {"item_id", "actor", "event_type", "details", "mcp_operation"}
            or payload.get("event_type") != "reference_already_present"
            or type(payload.get("item_id")) is not str or not payload["item_id"]
            or payload["item_id"] != record.get("entity_id")
            or payload["item_id"] != record.get("thread_id")
            or payload.get("actor") != record.get("actor")):
        return False
    details = payload.get("details")
    return bool(type(details) is dict
        and set(details) == {"schema", "ref_type", "ref_value", "reason"}
        and details["schema"] == "agent-mesh.backlog-link-noop.v1"
        and type(details["ref_type"]) is str
        and details["ref_type"] in {"request", "response", "backlog", "decision",
                                    "review_request", "review_response", "origin"}
        and type(details["ref_value"]) is str and 1 <= len(details["ref_value"]) <= 256
        and type(details["reason"]) is str and 1 <= len(details["reason"]) <= 1024)


def lookup_operation(binding: SessionBinding, snapshot: TrustedSessionSnapshot, *,
                     domain: str, action: str, operation_key: str,
                     expected_input_sha256: str | None = None) -> dict[str, Any]:
    """Return internal event evidence, a namespace miss, or fail closed.

    Status callers omit expected_input_sha256; retry callers supply the digest
    of their complete schema-validated input. A successful proof is append-only
    evidence, NOT a public receipt, domain revision, or projection health claim.
    """
    binding.require_current(snapshot)
    _validate_identity(domain, action, operation_key)
    if expected_input_sha256 is not None and (not isinstance(expected_input_sha256, str)
                                              or not _SHA.fullmatch(expected_input_sha256)):
        raise OperationError("invalid_operation_input")
    matches = []
    for record in snapshot.records:
        # Canonical envelope attribution owns the namespace. Foreign payloads
        # cannot opt into it by copying this caller's operation metadata.
        if (record.get("actor"), record.get("actor_instance_id")) != (
                binding.participant, binding.instance_id):
            continue
        payload = record.get("payload")
        raw = payload.get(OPERATION_PAYLOAD_KEY) if isinstance(payload, dict) else None
        if isinstance(payload, dict) and OPERATION_PAYLOAD_KEY in payload:
            # An unreadable local binding could hide this key. It cannot establish
            # absence. Foreign malformed bindings reveal nothing to this caller.
            namespace_fields = ("store_id", "domain", "action", "actor_instance_id", "operation_key")
            if not isinstance(raw, dict) or any(
                    not isinstance(raw.get(name), str) or not raw[name] for name in namespace_fields):
                raise OperationError("reconciliation_required")
        if not isinstance(raw, dict):
            continue
        # Never search or diagnose another actor instance's namespace.
        if (raw.get("store_id"), raw.get("domain"), raw.get("action"),
            raw.get("actor_instance_id"), raw.get("operation_key")) != (
                binding.store_id, domain, action, binding.instance_id, operation_key):
            continue
        matches.append((record, raw))
    if not matches:
        return {"status": "not_found"}
    if len(matches) != 1:
        raise OperationError("reconciliation_required")
    record, raw = matches[0]
    expected = {"schema": OPERATION_SCHEMA, "project_key": binding.project_key,
                "store_id": binding.store_id, "domain": domain, "action": action,
                "actor": binding.participant, "actor_instance_id": binding.instance_id,
                "authority_sha256": binding.expected_authority_sha256,
                "operation_key": operation_key,
                "normalized_input_sha256": raw.get("normalized_input_sha256")}
    digest = raw.get("normalized_input_sha256")
    entity_id = record.get("entity_id")
    if (raw != expected or not isinstance(digest, str) or not _SHA.fullmatch(digest)
            or not (record.get("kind") == _EVENT_KINDS[(domain, action)]
                    or ((domain, action) == ("backlog", "link") and _is_backlog_link_noop(record)))
            or record.get("actor") != binding.participant
            or record.get("actor_instance_id") != binding.instance_id
            or not isinstance(entity_id, str) or not entity_id
            or ("id" in record["payload"] and record["payload"]["id"] != entity_id)):
        raise OperationError("reconciliation_required")
    if expected_input_sha256 is not None and digest != expected_input_sha256:
        raise OperationError("operation_conflict")
    return {"status": "event_proven", "normalized_input_sha256": digest,
            "event_id": record["event_id"], "event_seq": record["event_seq"],
            "entity_id": entity_id}


def lookup_host_operation(context: Any, *, domain: str, action: str, operation_key: str,
                          expected_input_sha256: str | None = None) -> dict[str, Any]:
    """Trusted host callback adapter; expired contexts cannot reuse a snapshot.

    ``context`` is a host-owned active lock scope, never deserialized tool input.
    Domain services should map closed errors inside their own admission boundary.
    """
    context.require_active()
    result = lookup_operation(context.binding, context.snapshot, domain=domain, action=action,
                              operation_key=operation_key,
                              expected_input_sha256=expected_input_sha256)
    context.require_active()
    return result
