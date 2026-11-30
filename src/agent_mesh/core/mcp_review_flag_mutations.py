"""Bound MCP review-assurance flag, without retirement or human authority."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import re
import sqlite3
import unicodedata
from typing import Any

from agent_mesh.core.assurance import assurance_lifecycle_for_response
from agent_mesh.core.dispatch_schema import ASSURANCE_LIFECYCLE_REASON_CODES
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.human_actions import human_action_reference_freshness
from agent_mesh.core.mcp_context_records import message_visible
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


class ReviewFlagMutationError(ValueError):
    """Closed code; no response body, private instance ID, or note in diagnostics."""


_SCHEMA = "agent-mesh.mcp-review-flag-request.v1"
_SHA = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_REASONS = ASSURANCE_LIFECYCLE_REASON_CODES - {"human_retirement"}


def _validate(supplied: Any) -> dict[str, Any]:
    fields = {"operation_key", "response_id", "expected_revision_sha256",
              "expected_lifecycle_version", "reason_code", "note"}
    if type(supplied) is not dict or set(supplied) != fields:
        raise ReviewFlagMutationError("invalid_input")
    note = supplied["note"]
    try:
        note_bytes = note.encode("utf-8") if type(note) is str else b""
    except UnicodeError:
        raise ReviewFlagMutationError("invalid_input") from None
    if (type(supplied["response_id"]) is not str
            or not _ID.fullmatch(supplied["response_id"])
            or type(supplied["expected_revision_sha256"]) is not str
            or not _SHA.fullmatch(supplied["expected_revision_sha256"])
            or type(supplied["expected_lifecycle_version"]) is not int
            or not 1 <= supplied["expected_lifecycle_version"] <= 9007199254740991
            or type(supplied["reason_code"]) is not str
            or supplied["reason_code"] not in _REASONS
            or type(note) is not str or note != note.strip()
            or not 1 <= len(note_bytes) <= 512
            or any(unicodedata.category(ch) in {"Cc", "Zl", "Zp"} for ch in note)):
        raise ReviewFlagMutationError("invalid_input")
    normalized_input_digest(supplied)
    return dict(supplied)


def _persistence_key(binding, operation_key: str) -> str:
    return hashlib.sha256(canonical_json({
        "store_id": binding.store_id, "actor_instance_id": binding.instance_id,
        "action": "flag", "operation_key": operation_key,
    })).hexdigest()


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
    except ReviewFlagMutationError:
        raise
    except Exception:
        raise ReviewFlagMutationError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _compose(snapshot, binding, request, metadata, *, through_seq: int):
    response_id = request["response_id"]
    operation_key = _persistence_key(binding, request["operation_key"])
    with _projection(snapshot, through_seq) as conn:
        response = conn.execute("SELECT * FROM messages WHERE id=? AND kind='response'",
                                (response_id,)).fetchone()
        if response is None or not message_visible(conn, response, binding):
            raise ReviewFlagMutationError("record_not_found")
        current = assurance_lifecycle_for_response(conn, response_id)
        if current is None or not current["authoritative"]:
            raise ReviewFlagMutationError("record_not_found")
        if response["body_sha"] != request["expected_revision_sha256"]:
            raise ReviewFlagMutationError("revision_conflict")
        if current["version"] != request["expected_lifecycle_version"]:
            raise ReviewFlagMutationError("revision_conflict")
        if current["state"] != "active":
            raise ReviewFlagMutationError("transition_conflict")
        if conn.execute("SELECT 1 FROM review_assurance_lifecycle WHERE operation_key=?",
                        (operation_key,)).fetchone():
            raise ReviewFlagMutationError("reconciliation_required")
        assurance_id = current["assurance_id"]
        request_id = current["request_id"]
    payload = {"contract_version": "review-assurance-lifecycle.v1",
               "assurance_id": assurance_id, "response_id": response_id,
               "expected_version": request["expected_lifecycle_version"],
               "next_version": request["expected_lifecycle_version"] + 1,
               "reason_code": request["reason_code"], "note": request["note"],
               "operation_key": operation_key,
               OPERATION_PAYLOAD_KEY: metadata,
               "mcp_request": {"schema": _SCHEMA, "input": request}}
    return payload, assurance_id, request_id


def _receipt(binding, snapshot, proof, *, replayed: bool, derived_available: bool):
    event = snapshot.records[proof["event_seq"] - 1]
    payload = event["payload"]
    capsule = payload.get("mcp_request")
    if (type(capsule) is not dict or set(capsule) != {"schema", "input"}
            or capsule["schema"] != _SCHEMA or event["event_id"] != proof["event_id"]):
        raise ReviewFlagMutationError("reconciliation_required")
    try:
        request = _validate(capsule["input"])
        metadata = prepare_operation_binding(binding, snapshot, domain="review",
            action="flag", operation_key=request["operation_key"], normalized_input=request)
        expected, assurance_id, thread_id = _compose(snapshot, binding, request,
            metadata, through_seq=proof["event_seq"] - 1)
        if (payload != expected or event["entity_id"] != assurance_id
                or event["thread_id"] != thread_id
                or metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]):
            raise ValueError("different committed effect")
        with _projection(snapshot, proof["event_seq"]) as conn:
            historical = conn.execute(
                "SELECT assurance_id, lifecycle_version, state FROM review_assurance_lifecycle "
                "WHERE lifecycle_event_id=?", (proof["event_id"],)).fetchone()
            if (historical is None or historical["assurance_id"] != assurance_id
                    or historical["lifecycle_version"] != request["expected_lifecycle_version"] + 1
                    or historical["state"] != "flagged"):
                raise ValueError("effect not projected")
            revision = human_action_reference_freshness(conn, {
                "kind": "canonical_reference", "domain": "review_assurance",
                "public_id": assurance_id, "revision_sha256": "0" * 64,
            })["current_revision_sha256"]
            if not _SHA.fullmatch(revision):
                raise ValueError("revision unavailable")
    except Exception:
        raise ReviewFlagMutationError("reconciliation_required") from None
    return {"schema": "agent-mesh.mcp-operation-receipt.v1",
            "operation_key": request["operation_key"], "domain": "review", "action": "flag",
            "normalized_input_sha256": proof["normalized_input_sha256"],
            "commit_state": "committed" if derived_available else "committed_derived_unavailable",
            "derived_state": "available" if derived_available else "unavailable",
            "result_references": [{"kind": "canonical_reference", "domain": "review_assurance",
                                   "public_id": assurance_id, "revision_sha256": revision}],
            "events": [{"event_id": proof["event_id"], "event_seq": proof["event_seq"],
                        "kind": "review_assurance_flagged"}],
            "stages": [], "replayed": replayed}


def resolve_review_flag_operation(context, operation_key: str):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="review",
                             action="flag", operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, proof,
                    replayed=True, derived_available=True)


def flag_review_assurance(context, supplied: Any, *, authorize=None):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied)
    metadata = prepare_operation_binding(binding, snapshot, domain="review", action="flag",
        operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain="review", action="flag",
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, proof, replayed=True, derived_available=True)
    try:
        allowed = callable(authorize) and authorize(context, domain="review", action="flag",
            response_id=request["response_id"]) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise ReviewFlagMutationError("write_not_authorized")
    payload, assurance_id, thread_id = _compose(snapshot, binding, request, metadata,
                                                through_seq=len(snapshot.records))
    event = Event(event_id=generate_event_id(), actor=binding.participant,
                  actor_instance_id=binding.instance_id, kind="review_assurance_flagged",
                  entity_id=assurance_id, thread_id=thread_id, payload=payload)
    context.recapture_canonical(require_unchanged=True)
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = lookup_operation(binding, after, domain="review", action="flag",
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise ReviewFlagMutationError("reconciliation_required")
    return _receipt(binding, after, proof, replayed=False,
                    derived_available=failure is None)
