"""Host-locked, exact-instance agent ruling writes and operation recovery.

Rulings are operational evidence, never human approval or execution authority.
The trusted host supplies the canonical lock, bound session, and write policy.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import re
import sqlite3
from typing import Any

from agent_mesh.core.agent_rulings import (
    AGENT_RULING_SCHEMA, AgentRulingSchemaError, AgentRulingStopLine,
    RULING_ID_RE, new_agent_ruling_id,
    normalize_agent_ruling_lifecycle_payload, normalize_agent_ruling_payload,
)
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record, _validate_open_request_ruling_authority
from agent_mesh.store.sqlite import initialize_schema


class RulingMutationError(ValueError):
    """Closed error code; never includes ruling text or another author's ID."""


_SCHEMA = "agent-mesh.mcp-ruling-request.v1"
_SHA = re.compile(r"[0-9a-f]{64}")
_CONTENT = frozenset({"question", "ruling", "targets", "reversibility", "disposition",
                      "assumptions", "assumptions_none", "revisit_condition",
                      "alternatives_considered", "rationale", "expected_consequence",
                      "verification", "evidence_refs"})
_REQUIRED_CONTENT = frozenset({"question", "ruling", "targets", "reversibility", "disposition"})
_KINDS = {"record": "agent_ruling_recorded", "revise": "agent_ruling_revised",
          "withdraw": "agent_ruling_withdrawn"}


def _persistence_key(binding, action: str, operation_key: str) -> str:
    material = {"store_id": binding.store_id, "actor_instance_id": binding.instance_id,
                "action": action, "operation_key": operation_key}
    return "mcp-ruling-v1-" + hashlib.sha256(canonical_json(material)).hexdigest()


def _validate(supplied: Any, action: str) -> dict[str, Any]:
    if action not in _KINDS:
        raise RulingMutationError("unsupported_operation")
    required = ({"operation_key", "ruling_id", "expected_revision_sha256", "reason"}
                if action == "withdraw" else
                {"operation_key", "request_id", "authority_revision_sha256", "content"}
                | ({"ruling_id", "expected_revision_sha256", "reason"}
                   if action == "revise" else set()))
    if type(supplied) is not dict or set(supplied) != required:
        raise RulingMutationError("invalid_input")
    if action != "withdraw":
        content = supplied["content"]
        if (type(content) is not dict or not _REQUIRED_CONTENT <= set(content)
                or set(content) - _CONTENT
                or type(supplied["request_id"]) is not str
                or not re.fullmatch(r"REQ-[A-Za-z0-9_-]{1,156}", supplied["request_id"])
                or type(supplied["authority_revision_sha256"]) is not str
                or not _SHA.fullmatch(supplied["authority_revision_sha256"])):
            raise RulingMutationError("invalid_input")
    if action != "record":
        if (type(supplied["ruling_id"]) is not str
                or not RULING_ID_RE.fullmatch(supplied["ruling_id"])
                or type(supplied["expected_revision_sha256"]) is not str
                or not _SHA.fullmatch(supplied["expected_revision_sha256"])
                or type(supplied["reason"]) is not str
                or not 1 <= len(supplied["reason"].encode("utf-8")) <= 1024):
            raise RulingMutationError("invalid_input")
    try:
        normalized_input_digest(supplied)
    except (ValueError, UnicodeError):
        raise RulingMutationError("invalid_input") from None
    return json.loads(json.dumps(supplied, allow_nan=False))


@contextmanager
def _projection(snapshot, through_seq: int):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in snapshot.records[:through_seq]:
            apply_record(dict(record), snapshot.config, conn=conn,
                         require_next=True, manage_transaction=False)
        yield conn
    except RulingMutationError:
        raise
    except Exception:
        raise RulingMutationError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _require_visible_request_authority(conn, binding, request_id: str) -> None:
    """Hide absent, unscoped, and other-instance REQs before any state diagnosis."""
    row = conn.execute(
        "SELECT recipient_instance_ids_json, meta_json FROM messages "
        "WHERE id=? AND kind='request'", (request_id,),
    ).fetchone()
    if row is None:
        raise RulingMutationError("record_not_found")
    try:
        recipients = json.loads(row["recipient_instance_ids_json"] or "[]")
        meta = json.loads(row["meta_json"] or "{}")
    except (TypeError, ValueError):
        raise RulingMutationError("authoritative_projection_unavailable") from None
    if type(recipients) is not list or type(meta) is not dict:
        raise RulingMutationError("authoritative_projection_unavailable")
    if (recipients != [binding.instance_id]
            or meta.get("ruling_scope_target_instance_id") != binding.instance_id
            or type(meta.get("ruling_scope")) is not dict):
        raise RulingMutationError("record_not_found")


def _compose(snapshot, binding, request, action, *, ruling_id, through_seq, metadata,
             occurred_utc):
    persistence_key = _persistence_key(binding, action, request["operation_key"])
    if action == "withdraw":
        raw = {"schema": AGENT_RULING_SCHEMA,
               "expected_revision_sha256": request["expected_revision_sha256"],
               "reason": request["reason"], "operation_key": persistence_key}
        try:
            payload = normalize_agent_ruling_lifecycle_payload(
                _KINDS[action], raw, ruling_id=ruling_id)
        except AgentRulingSchemaError:
            raise RulingMutationError("invalid_input") from None
    else:
        authority = request["authority_revision_sha256"]
        request_id = request["request_id"]
        raw = {**request["content"], "schema": AGENT_RULING_SCHEMA,
               "authority_basis": [{"kind": "open_request_ruling_scope_v1",
                                    "request_id": request_id,
                                    "authority_revision_sha256": authority}],
               "work_ref": {"kind": "canonical_reference", "domain": "request",
                            "public_id": request_id, "revision_sha256": authority},
               "operation_key": persistence_key}
        if action == "revise":
            raw.update(expected_revision_sha256=request["expected_revision_sha256"],
                       revision_reason=request["reason"])
        try:
            payload = normalize_agent_ruling_payload(raw, ruling_id=ruling_id,
                                                     expected_kind=_KINDS[action])
        except AgentRulingSchemaError:
            raise RulingMutationError("invalid_input") from None
    # The capsule is part of the one canonical event, but not ruling content.
    capsule = {"schema": _SCHEMA, "input": request}
    raw = {**payload, OPERATION_PAYLOAD_KEY: metadata, "mcp_request": capsule}
    try:
        payload = (normalize_agent_ruling_lifecycle_payload(_KINDS[action], raw,
                    ruling_id=ruling_id) if action == "withdraw" else
                   normalize_agent_ruling_payload(raw, ruling_id=ruling_id,
                    expected_kind=_KINDS[action]))
    except AgentRulingSchemaError:
        raise RulingMutationError("invalid_input") from None
    with _projection(snapshot, through_seq) as conn:
        if action != "withdraw":
            _require_visible_request_authority(conn, binding, request["request_id"])
        existing_key = conn.execute("SELECT 1 FROM agent_ruling_events WHERE operation_key=?",
                                    (persistence_key,)).fetchone()
        if existing_key:
            raise RulingMutationError("reconciliation_required")
        current = conn.execute("SELECT * FROM agent_rulings WHERE ruling_id=?",
                               (ruling_id,)).fetchone()
        if action == "record":
            if current:
                raise RulingMutationError("reconciliation_required")
        else:
            if (current is None or current["author"] != binding.participant
                    or current["author_instance_id"] != binding.instance_id):
                raise RulingMutationError("record_not_found")
            if current["revision_sha256"] != request["expected_revision_sha256"]:
                raise RulingMutationError("revision_conflict")
            if current["lifecycle_state"] == "withdrawn":
                raise RulingMutationError("transition_conflict")
            if action == "revise" and current["request_id"] != request["request_id"]:
                raise RulingMutationError("authority_changed")
        thread_id = (request["request_id"] if action != "withdraw"
                     else str(current["request_id"]))
        if action != "withdraw":
            try:
                _validate_open_request_ruling_authority(conn, {
                    "actor": binding.participant, "actor_instance_id": binding.instance_id,
                    "occurred_utc": occurred_utc,
                }, payload)
            except AgentRulingStopLine as exc:
                if exc.code in {"AGENT_RULING_AUTHORITY_REQUEST_UNKNOWN",
                                "AGENT_RULING_AUTHORITY_SCOPE_MISSING",
                                "AGENT_RULING_AUTHOR_INSTANCE_INVALID"}:
                    raise RulingMutationError("record_not_found") from None
                raise RulingMutationError("authority_changed") from None
    return payload, thread_id


def _receipt(binding, snapshot, action, proof, *, replayed, derived_available):
    event = snapshot.records[proof["event_seq"] - 1]
    capsule = event["payload"].get("mcp_request")
    if (type(capsule) is not dict or set(capsule) != {"schema", "input"}
            or capsule["schema"] != _SCHEMA or event["event_id"] != proof["event_id"]):
        raise RulingMutationError("reconciliation_required")
    try:
        request = _validate(capsule["input"], action)
        metadata = prepare_operation_binding(binding, snapshot, domain="ruling", action=action,
            operation_key=request["operation_key"], normalized_input=request)
        expected, thread = _compose(snapshot, binding, request, action,
            ruling_id=proof["entity_id"], through_seq=proof["event_seq"] - 1,
            metadata=metadata, occurred_utc=event["occurred_utc"])
        if (metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]
                or event["payload"] != expected or event["thread_id"] != thread
                or (action != "record" and request["ruling_id"] != proof["entity_id"])):
            raise ValueError("different committed effect")
        with _projection(snapshot, proof["event_seq"]) as conn:
            row = conn.execute("SELECT revision_sha256, lifecycle_state FROM agent_rulings "
                               "WHERE ruling_id=?", (proof["entity_id"],)).fetchone()
            if row is None or (action == "withdraw" and row["lifecycle_state"] != "withdrawn"):
                raise ValueError("unprojected effect")
            revision = row["revision_sha256"]
    except Exception:
        raise RulingMutationError("reconciliation_required") from None
    return {"schema": "agent-mesh.mcp-operation-receipt.v1",
            "operation_key": request["operation_key"], "domain": "ruling", "action": action,
            "normalized_input_sha256": proof["normalized_input_sha256"],
            "commit_state": "committed" if derived_available else "committed_derived_unavailable",
            "derived_state": "available" if derived_available else "unavailable",
            "result_references": [{"kind": "canonical_reference", "domain": "agent_ruling",
                                   "public_id": proof["entity_id"],
                                   "revision_sha256": revision}],
            "events": [{"event_id": proof["event_id"], "event_seq": proof["event_seq"],
                        "kind": _KINDS[action]}], "stages": [], "replayed": replayed}


def resolve_ruling_operation(context, action: str, operation_key: str):
    if action not in _KINDS:
        raise RulingMutationError("unsupported_operation")
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="ruling", action=action,
                             operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, action, proof,
                    replayed=True, derived_available=True)


def _mutate(context, supplied: Any, action: str, authorize):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    metadata = prepare_operation_binding(binding, snapshot, domain="ruling", action=action,
        operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain="ruling", action=action,
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, action, proof, replayed=True,
                        derived_available=True)
    try:
        allowed = callable(authorize) and authorize(context, domain="ruling", action=action,
            item_id=request.get("ruling_id"), request_id=request.get("request_id")) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise RulingMutationError("write_not_authorized")
    ruling_id = new_agent_ruling_id() if action == "record" else request["ruling_id"]
    event = Event(event_id=generate_event_id(), actor=binding.participant,
                  actor_instance_id=binding.instance_id, kind=_KINDS[action],
                  entity_id=ruling_id, thread_id="", payload={})
    payload, thread = _compose(snapshot, binding, request, action, ruling_id=ruling_id,
        through_seq=len(snapshot.records), metadata=metadata,
        occurred_utc=event.occurred_utc)
    event = replace(event, payload=payload, thread_id=thread)
    context.recapture_canonical(require_unchanged=True)
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = lookup_operation(binding, after, domain="ruling", action=action,
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise RulingMutationError("reconciliation_required")
    return _receipt(binding, after, action, proof, replayed=False,
                    derived_available=failure is None)


def record_ruling(context, request: Any, *, authorize=None):
    return _mutate(context, request, "record", authorize)


def revise_ruling(context, request: Any, *, authorize=None):
    return _mutate(context, request, "revise", authorize)


def withdraw_ruling(context, request: Any, *, authorize=None):
    return _mutate(context, request, "withdraw", authorize)
