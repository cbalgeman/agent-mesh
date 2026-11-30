"""D047's two role-derived, exact-retry MCP maintenance operations."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import re
from typing import Any

from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.human_actions import (
    HUMAN_ACTION_ID_RE, HumanActionSchemaError, HumanActionStopLine,
    maintenance_role_eligibility, normalize_human_action_maintenance,
)
from agent_mesh.core.mcp_human_action_mutations import _preauthorize_references, _projection
from agent_mesh.core.mcp_operations import (
    OPERATION_SCHEMA, OperationError, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record

_SCHEMA = "agent-mesh.mcp-human-action-maintenance-request.v2"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_KINDS = {"maintain_revise": "human_action_maintain_revised",
          "maintain_withdraw": "human_action_maintain_withdrawn"}


def _historical_proof(binding: Any, snapshot: Any, action: str, operation_key: str,
                      expected_input_sha256: str | None = None) -> dict[str, Any]:
    """Find this actor's immutable receipt without renewing historical authority.

    The current session/store binding is still verified. Only the historical
    authority digest is exempt from today's value, so removing a curator cannot
    erase an ACK-lost committed operation or expose another actor's namespace.
    """
    binding.require_current(snapshot)
    matches = []
    for record in snapshot.records:
        if (record.get("actor"), record.get("actor_instance_id")) != (
                binding.participant, binding.instance_id):
            continue
        payload = record.get("payload")
        raw = payload.get("mcp_operation") if type(payload) is dict else None
        if type(raw) is not dict:
            continue
        if (raw.get("store_id"), raw.get("domain"), raw.get("action"),
                raw.get("actor_instance_id"), raw.get("operation_key")) != (
                binding.store_id, "human_action", action, binding.instance_id, operation_key):
            continue
        matches.append((record, raw))
    if not matches:
        return {"status": "not_found"}
    if len(matches) != 1:
        raise OperationError("reconciliation_required")
    record, raw = matches[0]
    digest = raw.get("normalized_input_sha256")
    expected = {"schema": OPERATION_SCHEMA, "project_key": binding.project_key,
                "store_id": binding.store_id, "domain": "human_action", "action": action,
                "actor": binding.participant, "actor_instance_id": binding.instance_id,
                "authority_sha256": raw.get("authority_sha256"),
                "operation_key": operation_key, "normalized_input_sha256": digest}
    if (raw != expected or type(raw["authority_sha256"]) is not str
            or not _SHA.fullmatch(raw["authority_sha256"])
            or type(digest) is not str or not _SHA.fullmatch(digest)
            or record.get("kind") != _KINDS[action]
            or record.get("entity_id") != record.get("thread_id")):
        raise OperationError("reconciliation_required")
    if expected_input_sha256 is not None and digest != expected_input_sha256:
        raise OperationError("operation_conflict")
    return {"status": "event_proven", "normalized_input_sha256": digest,
            "event_id": record["event_id"], "event_seq": record["event_seq"],
            "entity_id": record["entity_id"]}


class MaintenanceMutationError(ValueError):
    """Closed public error code; no private target/source text is included."""


def _validate(request: Any, action: str) -> dict[str, Any]:
    if action not in _KINDS:
        raise MaintenanceMutationError("unsupported_operation")
    required = {"operation_key", "action_id", "expected_store_id",
                "expected_revision_sha256", "expected_curation_revision_sha256",
                "configuration_revision_sha256", "reason"}
    if action == "maintain_revise":
        required.add("changes")
    if type(request) is not dict or set(request) != required:
        raise MaintenanceMutationError("invalid_input")
    if (type(request["operation_key"]) is not str or not _KEY.fullmatch(request["operation_key"])
            or type(request["action_id"]) is not str
            or not HUMAN_ACTION_ID_RE.fullmatch(request["action_id"])):
        raise MaintenanceMutationError("invalid_input")
    if any(type(request[key]) is not str or not _SHA.fullmatch(request[key]) for key in (
        "expected_revision_sha256", "expected_curation_revision_sha256",
        "configuration_revision_sha256",
    )):
        raise MaintenanceMutationError("invalid_input")
    try:
        normalized_input_digest(request)
        raw = {key: value for key, value in request.items() if key != "action_id"}
        raw.update(schema="agent-mesh.human-action-maintenance.v2", mail_schema_version=9)
        normalize_human_action_maintenance(_KINDS[action], raw,
                                           action_id=request["action_id"])
    except (HumanActionSchemaError, ValueError, TypeError, UnicodeError):
        raise MaintenanceMutationError("invalid_input") from None
    return json.loads(json.dumps(request, allow_nan=False))


def _persistence_key(binding: Any, action: str, key: str) -> str:
    material = {"store_id": binding.store_id, "actor_instance_id": binding.instance_id,
                "action": action, "operation_key": key}
    return "mcp-maintenance-v2-" + hashlib.sha256(canonical_json(material)).hexdigest()


def _compose(binding: Any, request: dict[str, Any], action: str,
             metadata: dict[str, Any]) -> dict[str, Any]:
    raw = {key: value for key, value in request.items() if key != "action_id"}
    raw.update(schema="agent-mesh.human-action-maintenance.v2", mail_schema_version=9,
               operation_key=_persistence_key(binding, action, request["operation_key"]),
               mcp_operation=metadata, mcp_request={"schema": _SCHEMA, "input": request})
    try:
        return normalize_human_action_maintenance(_KINDS[action], raw,
                                                  action_id=request["action_id"])
    except HumanActionSchemaError:
        raise MaintenanceMutationError("invalid_input") from None


def _receipt(binding: Any, snapshot: Any, action: str, proof: dict[str, Any],
             *, replayed: bool, derived_available: bool) -> dict[str, Any]:
    try:
        event = snapshot.records[proof["event_seq"] - 1]
        capsule = event["payload"].get("mcp_request")
        if (type(capsule) is not dict or set(capsule) != {"schema", "input"}
                or capsule["schema"] != _SCHEMA or event["event_id"] != proof["event_id"]):
            raise ValueError("receipt capsule invalid")
        request = _validate(capsule["input"], action)
        metadata = event["payload"]["mcp_operation"]
        if (event["payload"] != _compose(binding, request, action, metadata)
                or proof["normalized_input_sha256"] != normalized_input_digest(request)
                or proof["normalized_input_sha256"] != metadata["normalized_input_sha256"]
                or proof["entity_id"] != request["action_id"]):
            raise ValueError("receipt effect mismatch")
    except Exception:
        raise MaintenanceMutationError("reconciliation_required") from None
    references: list[dict[str, str]] = []
    try:
        with _projection(snapshot, proof["event_seq"]) as conn:
            row = conn.execute("SELECT revision_sha256,state FROM human_actions WHERE action_id=?",
                               (request["action_id"],)).fetchone()
            if row is None or (action == "maintain_withdraw" and row["state"] != "withdrawn"):
                raise ValueError("receipt projection unavailable")
            references.append({"kind": "canonical_reference", "domain": "human_action",
                               "public_id": request["action_id"],
                               "revision_sha256": str(row["revision_sha256"])})
    except Exception:
        if derived_available:
            raise MaintenanceMutationError("reconciliation_required") from None
    return {"schema": "agent-mesh.mcp-operation-receipt.v1",
            "operation_key": request["operation_key"], "domain": "human_action",
            "action": action, "normalized_input_sha256": proof["normalized_input_sha256"],
            "commit_state": "committed" if derived_available else "committed_derived_unavailable",
            "derived_state": "available" if derived_available else "unavailable",
            "result_references": references,
            "events": [{"event_id": proof["event_id"], "event_seq": proof["event_seq"],
                        "kind": _KINDS[action]}], "stages": [], "replayed": replayed}


def resolve_maintenance_operation(context: Any, action: str, operation_key: str):
    if action not in _KINDS:
        raise MaintenanceMutationError("unsupported_operation")
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = _historical_proof(context.binding, context.snapshot, action, operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, action, proof,
                    replayed=True, derived_available=True)


def _mutate(context: Any, supplied: Any, action: str, authorize: Any,
            maintenance_guard: object | None = None) -> dict[str, Any]:
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    proof = _historical_proof(binding, snapshot, action, request["operation_key"],
                              normalized_input_digest(request))
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, action, proof, replayed=True,
                        derived_available=True)
    if maintenance_guard is None:
        raise MaintenanceMutationError("contract_write_disabled")
    metadata = prepare_operation_binding(binding, snapshot, domain="human_action",
        action=action, operation_key=request["operation_key"], normalized_input=request)
    try:
        allowed = callable(authorize) and authorize(
            context, domain="human_action", action=action, item_id=request["action_id"]
        ) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise MaintenanceMutationError("write_not_authorized")
    payload = _compose(binding, request, action, metadata)
    with _projection(snapshot, len(snapshot.records)) as conn:
        row = conn.execute("SELECT recipient FROM human_actions WHERE action_id=?",
                           (request["action_id"],)).fetchone()
        if row is None:
            raise MaintenanceMutationError("record_not_found")
        config_row = conn.execute(
            "SELECT revision_sha256 FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        instance = conn.execute(
            "SELECT participant FROM agent_instances WHERE id=?",
            (binding.instance_id,),
        ).fetchone()
        if (config_row is None
                or config_row["revision_sha256"] != request["configuration_revision_sha256"]
                or instance is None or instance["participant"] != binding.participant
                or not maintenance_role_eligibility(
                    conn, actor_instance_id=binding.instance_id,
                    recipient=str(row["recipient"]),
                )):
            raise MaintenanceMutationError("write_not_authorized")
        thread_id = request["action_id"]
        if action == "maintain_revise":
            content_row = conn.execute(
                "SELECT payload_json FROM human_action_revisions WHERE action_id=? "
                "ORDER BY revision_number DESC LIMIT 1", (request["action_id"],)
            ).fetchone()
            if content_row is None:
                raise MaintenanceMutationError("record_not_found")
            content = json.loads(str(content_row["payload_json"]))
    if action == "maintain_revise":
        try:
            _preauthorize_references(context, {"content": content}, authorize)
        except Exception:
            # Private and missing nested sources have one public outcome. A
            # stale visible source is still admitted to the central CAS, which
            # refuses it without revealing hidden reference identity.
            raise MaintenanceMutationError("record_not_found") from None
    event = Event(event_id=generate_event_id(), actor=binding.participant,
                  actor_instance_id=binding.instance_id, kind=_KINDS[action],
                  entity_id=request["action_id"], thread_id=thread_id, payload=payload)
    with _projection(snapshot, len(snapshot.records)) as conn:
        trial = replace(event, event_seq=len(snapshot.records) + 1,
                        prev_event_hash="0" * 64).to_dict()
        try:
            apply_record(trial, snapshot.config, conn=conn,
                         require_next=True, manage_transaction=False)
        except HumanActionStopLine as exc:
            if exc.code in {"HUMAN_ACTION_CONFIG_REVISION_STALE", "HUMAN_ACTION_REVISION_STALE",
                            "HUMAN_ACTION_CURATION_REVISION_STALE"}:
                raise MaintenanceMutationError("revision_conflict") from None
            if exc.code in {"HUMAN_ACTION_MAINTENANCE_ROLE_REQUIRED",
                            "HUMAN_ACTION_MAINTENANCE_ACTOR_INVALID"}:
                raise MaintenanceMutationError("write_not_authorized") from None
            raise MaintenanceMutationError("transition_conflict") from None
    context.recapture_canonical(require_unchanged=True)
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle,
                     _maintenance_writer_guard_receipt=maintenance_guard)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = _historical_proof(binding, after, action, request["operation_key"],
                              metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise MaintenanceMutationError("reconciliation_required")
    return _receipt(binding, after, action, proof, replayed=False,
                    derived_available=failure is None)


def maintain_revise_human_action(context: Any, request: Any, *, authorize=None,
                                 maintenance_guard=None):
    return _mutate(context, request, "maintain_revise", authorize, maintenance_guard)


def maintain_withdraw_human_action(context: Any, request: Any, *, authorize=None,
                                   maintenance_guard=None):
    return _mutate(context, request, "maintain_withdraw", authorize, maintenance_guard)
