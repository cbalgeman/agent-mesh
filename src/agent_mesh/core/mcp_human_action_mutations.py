"""Locked, agent-only Human Action lifecycle writes with exact event recovery.

The host supplies the bound instance, canonical lock, and ordinary-write policy.
Human responses, resolutions, configuration, and pin release have no entry point.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import re
import sqlite3
from typing import Any

from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.human_actions import (
    HUMAN_ACTION_ID_RE, HUMAN_ACTION_SCHEMA, HumanActionSchemaError,
    HumanActionStopLine, new_human_action_id, validate_human_action_event,
)
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.core.mcp_record_content import _row, _visible
from agent_mesh.store.rebuild import (
    _canonical_reference_revision, _require_curator_authority, apply_record,
)
from agent_mesh.store.sqlite import initialize_schema


class HumanActionMutationError(ValueError):
    """Closed error; never echoes an ask, reference, or another author's ID."""


_SCHEMA = "agent-mesh.mcp-human-action-request.v1"
_SHA = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_KINDS = {
    "create": "human_action_created",
    "revise": "human_action_revised",
    "withdraw": "human_action_withdrawn",
    "reopen": "human_action_reopened",
    "curate": "human_action_curated",
}
_CONTENT_REQUIRED = {"recipient", "kind", "reason", "ask", "consequence", "source_ref"}
_CONTENT_ALLOWED = _CONTENT_REQUIRED | {
    "recommendation", "choice_options", "recommended_choice_id",
    "assumption_refs", "local_assumptions", "evidence_refs", "blockers",
    "initial_attention", "urgency", "schema", "questions",
}


def _persistence_key(binding, action: str, key: str) -> str:
    material = {"store_id": binding.store_id, "actor_instance_id": binding.instance_id,
                "action": action, "operation_key": key}
    return "mcp-human-action-v1-" + hashlib.sha256(canonical_json(material)).hexdigest()


def _require_new_contract_write(request: dict[str, Any], action: str, config: Any) -> None:
    if action not in {"create", "revise"}:
        return
    content = request["content"]
    if content.get("schema", HUMAN_ACTION_SCHEMA) != HUMAN_ACTION_SCHEMA:
        # This MCP callback already holds the project lock and has no managed
        # writer lease or central append receipt. A project grant cannot make
        # this surface a v2 authoring route. Exact committed retries returned
        # above remain readable before this new-write refusal.
        raise HumanActionMutationError("contract_write_disabled")


def _validate(request: Any, action: str) -> dict[str, Any]:
    if action not in _KINDS:
        raise HumanActionMutationError("unsupported_operation")
    common = {"operation_key", "configuration_revision_sha256"}
    required = (common | {"content"} if action == "create" else
                common | {"action_id", "expected_revision_sha256", "reason"} |
                ({"content"} if action == "revise" else
                 {"expected_curation_revision_sha256", "attention", "relative_order"}
                 if action == "curate" else set()))
    if type(request) is not dict or set(request) != required:
        raise HumanActionMutationError("invalid_input")
    if (type(request["operation_key"]) is not str
            or _KEY.fullmatch(request["operation_key"]) is None
            or type(request["configuration_revision_sha256"]) is not str
            or _SHA.fullmatch(request["configuration_revision_sha256"]) is None):
        raise HumanActionMutationError("invalid_input")
    if action != "create":
        if (type(request["action_id"]) is not str
                or HUMAN_ACTION_ID_RE.fullmatch(request["action_id"]) is None
                or type(request["expected_revision_sha256"]) is not str
                or _SHA.fullmatch(request["expected_revision_sha256"]) is None
                or type(request["reason"]) is not str
                or not 1 <= len(request["reason"]) <= 2048
                or request["reason"] != request["reason"].strip()):
            raise HumanActionMutationError("invalid_input")
    if action in {"create", "revise"}:
        content = request["content"]
        if (type(content) is not dict or not _CONTENT_REQUIRED <= set(content)
                or set(content) - _CONTENT_ALLOWED):
            raise HumanActionMutationError("invalid_input")
    if action == "curate":
        if (type(request["expected_curation_revision_sha256"]) is not str
                or _SHA.fullmatch(request["expected_curation_revision_sha256"]) is None
                or type(request["attention"]) is not str
                or request["attention"] not in {"A0", "A1", "A2", "A3", "A4"}
                or type(request["relative_order"]) is not int
                or not 0 <= request["relative_order"] <= 1_000_000):
            raise HumanActionMutationError("invalid_input")
    try:
        normalized_input_digest(request)
        if action in {"create", "revise"}:
            raw = {**request["content"], "schema": request["content"].get("schema", HUMAN_ACTION_SCHEMA),
                   "configuration_revision_sha256": request["configuration_revision_sha256"],
                   "operation_key": request["operation_key"]}
            if action == "revise":
                raw.update(expected_revision_sha256=request["expected_revision_sha256"],
                           revision_reason=request["reason"])
            validate_human_action_event(_KINDS[action], raw,
                action_id=request.get("action_id", "HAC-" + "0" * 26))
        return json.loads(json.dumps(request, allow_nan=False))
    except (HumanActionSchemaError, ValueError, TypeError, UnicodeError):
        raise HumanActionMutationError("invalid_input") from None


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
    except (HumanActionMutationError, HumanActionStopLine):
        raise
    except Exception:
        raise HumanActionMutationError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _references(content):
    yield content["source_ref"]
    yield from content.get("evidence_refs", [])
    for blocker in content.get("blockers", []):
        yield blocker["blocked_ref"]
    for assumption in content.get("assumption_refs", []):
        yield {"kind": "canonical_reference", "domain": "decision",
               "public_id": assumption["decision_id"],
               "revision_sha256": assumption["revision_sha256"]}


def _preauthorize_references(context, request, authorize):
    if "content" not in request:
        return
    with _projection(context.snapshot, len(context.snapshot.records)) as conn:
        for ref in _references(request["content"]):
            if type(ref) is not dict:
                raise HumanActionMutationError("invalid_input")
            try:
                allowed = callable(authorize) and authorize(
                    context, domain="exact_read", action="read", reference=dict(ref)) is True
            except Exception:
                allowed = False
            context.recapture_canonical(require_unchanged=True)
            if not allowed:
                raise HumanActionMutationError("write_not_authorized")
            if ref.get("kind") == "canonical_reference":
                domain, identifier = ref.get("domain"), ref.get("public_id")
                if type(domain) is not str or type(identifier) is not str:
                    raise HumanActionMutationError("invalid_input")
                try:
                    row = _row(conn, domain, identifier)
                except (KeyError, sqlite3.Error):
                    raise HumanActionMutationError("invalid_input") from None
                if row is None or not _visible(conn, domain, row, context.binding):
                    raise HumanActionMutationError("record_not_found")
                actual = _canonical_reference_revision(conn, domain, identifier)
                if actual != ref.get("revision_sha256"):
                    raise HumanActionMutationError("revision_conflict")
            elif ref.get("kind") != "external_reference":
                raise HumanActionMutationError("invalid_input")
        for assumption in request["content"].get("assumption_refs", []):
            if type(assumption) is not dict:
                raise HumanActionMutationError("invalid_input")
            row = conn.execute(
                "SELECT 1 FROM decision_assumptions WHERE dec_ulid=("
                "SELECT dec_ulid FROM decisions WHERE human_id=?) AND assumption_id=?",
                (assumption.get("decision_id"), assumption.get("assumption_id")),
            ).fetchone()
            if row is None:
                raise HumanActionMutationError("record_not_found")


def _compose(snapshot, binding, request, action, *, action_id, through_seq,
             metadata, occurred_utc, event_id):
    key = _persistence_key(binding, action, request["operation_key"])
    if action in {"create", "revise"}:
        raw = {**request["content"], "schema": request["content"].get("schema", HUMAN_ACTION_SCHEMA),
               "configuration_revision_sha256": request["configuration_revision_sha256"],
               "operation_key": key}
        if action == "revise":
            raw.update(expected_revision_sha256=request["expected_revision_sha256"],
                       revision_reason=request["reason"])
    else:
        raw = {"schema": HUMAN_ACTION_SCHEMA,
               "configuration_revision_sha256": request["configuration_revision_sha256"],
               "expected_revision_sha256": request["expected_revision_sha256"],
               "reason": request["reason"], "operation_key": key}
        if action == "curate":
            raw.update(expected_curation_revision_sha256=request["expected_curation_revision_sha256"],
                       attention_code=request["attention"],
                       relative_order=request["relative_order"])
    raw[OPERATION_PAYLOAD_KEY] = metadata
    raw["mcp_request"] = {"schema": _SCHEMA, "input": request}
    try:
        payload = validate_human_action_event(_KINDS[action], raw, action_id=action_id)
    except HumanActionSchemaError:
        raise HumanActionMutationError("invalid_input") from None
    with _projection(snapshot, through_seq) as conn:
        if conn.execute("SELECT 1 FROM human_action_events WHERE operation_key=?",
                        (key,)).fetchone():
            raise HumanActionMutationError("reconciliation_required")
        current = conn.execute("SELECT * FROM human_actions WHERE action_id=?",
                               (action_id,)).fetchone()
        if action != "create":
            if current is None:
                raise HumanActionMutationError("record_not_found")
            if action == "curate":
                try:
                    _require_curator_authority(conn, {
                        "actor": binding.participant,
                        "actor_instance_id": binding.instance_id,
                    }, current)
                except HumanActionStopLine:
                    raise HumanActionMutationError("record_not_found") from None
            elif (current["author"] != binding.participant
                  or current["author_instance_id"] != binding.instance_id):
                raise HumanActionMutationError("record_not_found")
            if current["revision_sha256"] != request["expected_revision_sha256"]:
                raise HumanActionMutationError("revision_conflict")
            if action == "curate":
                if current["curation_revision_sha256"] != request["expected_curation_revision_sha256"]:
                    raise HumanActionMutationError("revision_conflict")
        elif current is not None:
            raise HumanActionMutationError("reconciliation_required")
        if action in {"create", "revise"}:
            source = payload["source_ref"]
        else:
            source = json.loads(str(current["source_ref_json"]))
        thread_id = str(source.get("public_id") or action_id)
        candidate = Event(event_id=event_id, actor=binding.participant,
                          actor_instance_id=binding.instance_id, kind=_KINDS[action],
                          entity_id=action_id, thread_id=thread_id,
                          occurred_utc=occurred_utc, payload=payload)
        trial = replace(candidate, event_seq=through_seq + 1,
                        prev_event_hash="0" * 64).to_dict()
        try:
            apply_record(trial, snapshot.config, conn=conn,
                         require_next=True, manage_transaction=False)
        except HumanActionStopLine as exc:
            mapping = {
                "HUMAN_ACTION_CONFIG_REVISION_STALE": "revision_conflict",
                "HUMAN_ACTION_REVISION_STALE": "revision_conflict",
                "HUMAN_ACTION_CURATION_REVISION_STALE": "revision_conflict",
                "HUMAN_ACTION_AUTHOR_MISMATCH": "record_not_found",
                "HUMAN_ACTION_CURATOR_AUTHORITY_INVALID": "write_not_authorized",
                "HUMAN_ACTION_ATTENTION_HUMAN_PINNED": "attention_not_authorized",
                "HUMAN_ACTION_ATTENTION_INVALID": "invalid_input",
                "HUMAN_ACTION_RECIPIENT_NOT_CONFIGURED": "write_not_authorized",
                "HUMAN_ACTION_DOMAIN_DISABLED": "write_not_authorized",
            }
            raise HumanActionMutationError(mapping.get(exc.code, "transition_conflict")) from None
    return payload, thread_id


def _receipt(binding, snapshot, action, proof, *, replayed, derived_available):
    event = snapshot.records[proof["event_seq"] - 1]
    capsule = event["payload"].get("mcp_request")
    if (type(capsule) is not dict or set(capsule) != {"schema", "input"}
            or capsule["schema"] != _SCHEMA or event["event_id"] != proof["event_id"]):
        raise HumanActionMutationError("reconciliation_required")
    try:
        request = _validate(capsule["input"], action)
        metadata = prepare_operation_binding(binding, snapshot, domain="human_action",
            action=action, operation_key=request["operation_key"], normalized_input=request)
        expected, thread = _compose(snapshot, binding, request, action,
            action_id=proof["entity_id"], through_seq=proof["event_seq"] - 1,
            metadata=metadata, occurred_utc=event["occurred_utc"], event_id=event["event_id"])
        if (metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]
                or event["payload"] != expected or event["thread_id"] != thread
                or (action != "create" and request["action_id"] != proof["entity_id"])):
            raise ValueError("different committed effect")
        with _projection(snapshot, proof["event_seq"]) as conn:
            row = conn.execute(
                "SELECT revision_sha256, curation_revision_sha256, state FROM human_actions "
                "WHERE action_id=?", (proof["entity_id"],)).fetchone()
            if row is None:
                raise ValueError("unprojected effect")
            if action == "withdraw" and row["state"] != "withdrawn":
                raise ValueError("wrong state")
            if action == "reopen" and row["state"] != "pending":
                raise ValueError("wrong state")
            revision = row["revision_sha256"]
    except Exception:
        raise HumanActionMutationError("reconciliation_required") from None
    return {"schema": "agent-mesh.mcp-operation-receipt.v1",
            "operation_key": request["operation_key"], "domain": "human_action",
            "action": action, "normalized_input_sha256": proof["normalized_input_sha256"],
            "commit_state": "committed" if derived_available else "committed_derived_unavailable",
            "derived_state": "available" if derived_available else "unavailable",
            "result_references": [{"kind": "canonical_reference", "domain": "human_action",
                                   "public_id": proof["entity_id"], "revision_sha256": revision}],
            "events": [{"event_id": proof["event_id"], "event_seq": proof["event_seq"],
                        "kind": _KINDS[action]}], "stages": [], "replayed": replayed}


def resolve_human_action_operation(context, action: str, operation_key: str):
    if action not in _KINDS:
        raise HumanActionMutationError("unsupported_operation")
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="human_action",
                             action=action, operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, action, proof,
                    replayed=True, derived_available=True)


def _mutate(context, supplied: Any, action: str, authorize):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    metadata = prepare_operation_binding(binding, snapshot, domain="human_action",
        action=action, operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain="human_action", action=action,
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, action, proof, replayed=True,
                        derived_available=True)
    _require_new_contract_write(request, action, context.config)
    try:
        allowed = callable(authorize) and authorize(
            context, domain="human_action", action=action,
            item_id=request.get("action_id"),
            recipient=request.get("content", {}).get("recipient")) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise HumanActionMutationError("write_not_authorized")
    _preauthorize_references(context, request, authorize)
    action_id = new_human_action_id() if action == "create" else request["action_id"]
    event = Event(event_id=generate_event_id(), actor=binding.participant,
                  actor_instance_id=binding.instance_id, kind=_KINDS[action],
                  entity_id=action_id, thread_id="", payload={})
    payload, thread = _compose(snapshot, binding, request, action, action_id=action_id,
        through_seq=len(snapshot.records), metadata=metadata,
        occurred_utc=event.occurred_utc, event_id=event.event_id)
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
    proof = lookup_operation(binding, after, domain="human_action", action=action,
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise HumanActionMutationError("reconciliation_required")
    return _receipt(binding, after, action, proof, replayed=False,
                    derived_available=failure is None)


def create_human_action(context, request: Any, *, authorize=None):
    return _mutate(context, request, "create", authorize)


def revise_human_action(context, request: Any, *, authorize=None):
    return _mutate(context, request, "revise", authorize)


def withdraw_human_action(context, request: Any, *, authorize=None):
    return _mutate(context, request, "withdraw", authorize)


def reopen_human_action(context, request: Any, *, authorize=None):
    return _mutate(context, request, "reopen", authorize)


def curate_human_action(context, request: Any, *, authorize=None):
    return _mutate(context, request, "curate", authorize)
