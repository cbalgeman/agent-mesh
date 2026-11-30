"""Host-locked, instance-bound handoff save and exact operation recovery.

The trusted host owns the actor, store, lock, and authorization callback. This
service reuses native handoff normalization and reference binding without
entering the native writer's second lock scope.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import re
import sqlite3
import time
from typing import Any

from agent_mesh.core.events import read_tail_line
from agent_mesh.core.handoff import (
    HandoffSchemaError, HandoffStopLine, HANDOFF_SCHEMA, _append_normalized_handoff_locked,
    _normalize_save_intent, _resolve_save_content, new_handoff_id,
    normalize_handoff_content, validate_handoff_event,
)
from agent_mesh.core.handoff_context import resolve_handoff_reference
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.mcp_artifact_read import ArtifactReadError, verify_artifact_digest
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest, prepare_operation_binding,
)
from agent_mesh.core.mcp_context_records import _HIDDEN
from agent_mesh.core.mcp_record_content import _row, _visible
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


class HandoffMutationError(ValueError):
    """Closed code; never includes a handoff body, key, or artifact path."""


_CAPSULE_SCHEMA = "agent-mesh.mcp-handoff-request.v1"


def _persistence_key(binding, operation_key: str) -> str:
    # Native handoffs use one global operation_key index. MCP's public key is
    # scoped to the bound store and instance, never inserted into that index.
    material = {"store_id": binding.store_id, "actor_instance_id": binding.instance_id,
                "operation_key": operation_key}
    return "mcp-handoff-v1-" + hashlib.sha256(canonical_json(material)).hexdigest()


def _validated_request(request: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    if type(request) is not dict or set(request) != {
        "operation_key", "content", "expected_head", "capture_git"
    } or type(request["content"]) is not dict:
        raise HandoffMutationError("invalid_input")
    try:
        intent = _normalize_save_intent(
            request["content"], operation_key=request["operation_key"],
            expected_head=request["expected_head"], capture_git=request["capture_git"],
        )
        normalized_input_digest(request)
    except (HandoffSchemaError, ValueError, TypeError):
        raise HandoffMutationError("invalid_input") from None
    return json.loads(json.dumps(request, allow_nan=False)), intent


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
    except HandoffMutationError:
        raise
    except Exception:
        raise HandoffMutationError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _raw_refs(intent):
    values = list(intent["refs"])
    for claim in intent["verified_completed"]:
        values.extend(claim["evidence_refs"])
    values.extend(step["backlog_ref"] for step in intent["next_work"]
                  if step["backlog_ref"] is not None)
    return values


def _canonical_selector(value):
    if isinstance(value, dict):
        return value["domain"], value["public_id"], value.get("revision_sha256")
    identifier = value
    prefixes = {"BKL-": "backlog", "REQ-": "request", "RES-": "response",
                "HAC-": "human_action", "RUL-": "agent_ruling", "HOF-": "handoff"}
    domain = next((name for prefix, name in prefixes.items()
                   if identifier.startswith(prefix)), None)
    if domain is None:
        domain = "decision" if re.fullmatch(r"D[0-9]+", identifier) else "review_assurance"
    return domain, identifier, None


def _authorize(context, authorize, intent, conn):
    try:
        allowed = callable(authorize) and authorize(
            context, domain="handoff", action="save", item_id=None) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise HandoffMutationError("write_not_authorized")
    deadline = time.monotonic() + 5.0
    for reference in _raw_refs(intent):
        if isinstance(reference, dict) and reference.get("kind") == "project_artifact":
            digest = reference.get("revision_sha256")
            if not digest:
                # Native CLI may discover the digest, but MCP requires exact
                # content-bound authorization before any artifact bytes are read.
                raise HandoffMutationError("invalid_input")
            selector = {"path": reference["path"], "sha256": digest}
        else:
            from agent_mesh.store.rebuild import _canonical_reference_revision

            domain, identifier, expected = _canonical_selector(reference)
            if (_HIDDEN.search(identifier) or "/" in identifier or "\\" in identifier):
                raise HandoffMutationError("reference_unavailable")
            try:
                row = _row(conn, domain, identifier)
                if row is None or not _visible(conn, domain, row, context.binding):
                    raise HandoffMutationError("reference_unavailable")
                actual = _canonical_reference_revision(conn, domain, identifier)
            except HandoffMutationError:
                raise
            except Exception:
                raise HandoffMutationError("reference_unavailable") from None
            if not actual or (expected and expected != actual):
                raise HandoffMutationError("reference_unavailable")
            selector = {"domain": domain, "id": identifier, "revision_sha256": actual}
        try:
            allowed = authorize(context, domain="exact_read", action="read",
                                reference=selector) is True
        except Exception:
            allowed = False
        context.recapture_canonical(require_unchanged=True)
        if not allowed:
            raise HandoffMutationError(
                "write_not_authorized" if "path" in selector else "reference_unavailable"
            )
        if "path" in selector:
            try:
                verify_artifact_digest(context.config.project_root, selector["path"],
                                       selector["sha256"], deadline=deadline)
            except ArtifactReadError as exc:
                raise HandoffMutationError(str(exc)) from None


def _receipt(binding, snapshot, proof, *, replayed: bool, derived_available: bool):
    event = snapshot.records[proof["event_seq"] - 1]
    try:
        payload = validate_handoff_event("handoff_written", event["payload"],
                                         handoff_id=proof["entity_id"])
        metadata = payload[OPERATION_PAYLOAD_KEY]
        capsule = payload["mcp_request"]
        request, intent = _validated_request(capsule["input"])
        if (event["event_id"] != proof["event_id"]
                or event["actor"] != binding.participant
                or event.get("actor_instance_id") != binding.instance_id
                or metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]
                or metadata["actor_instance_id"] != binding.instance_id
                or metadata["authority_sha256"] != binding.expected_authority_sha256
                or payload["store_id"] != binding.store_id
                or payload["project_key"] != binding.project_key
                or payload["operation_key"] != _persistence_key(binding, request["operation_key"])
                or payload["save_intent_sha256"] != hashlib.sha256(canonical_json(intent)).hexdigest()
                or payload["expected_event_seq"] != proof["event_seq"] - 1
                or payload["expected_tail_event_sha256"] != event.get("prev_event_hash")
                or (not request["capture_git"] and payload["git_snapshot_sha256"])):
            raise ValueError("unbound handoff")
        with _projection(snapshot, proof["event_seq"] - 1) as conn:
            heads = conn.execute(
                "SELECT h.handoff_id FROM handoffs h "
                "LEFT JOIN handoffs successor ON successor.supersedes=h.handoff_id "
                "WHERE h.project_key=? AND h.store_id=? AND h.lane=? "
                "AND successor.handoff_id IS NULL ORDER BY h.event_seq, h.handoff_id",
                (binding.project_key, binding.store_id, intent["lane"]),
            ).fetchall()
            if len(heads) > 1:
                raise ValueError("ambiguous prior head")
            actual_head = str(heads[0]["handoff_id"]) if heads else ""
            if (payload["supersedes"] != actual_head
                    or (intent["expected_head"] is not None
                        and intent["expected_head"] != actual_head)):
                raise ValueError("wrong prior head")

            def historical_ref(raw):
                if isinstance(raw, dict) and raw.get("kind") == "project_artifact":
                    digest = raw.get("revision_sha256")
                    if not digest:
                        raise ValueError("unbound artifact")
                    return {"kind": "project_artifact", "path": raw["path"],
                            "revision_sha256": digest}
                return resolve_handoff_reference(
                    snapshot.config, conn, raw, deadline_monotonic=time.monotonic() + 5.0)

            resolved = {key: item for key, item in intent.items()
                        if key not in {"operation_key", "capture_git", "expected_head"}}
            resolved["refs"] = [historical_ref(item) for item in intent["refs"]]
            resolved["verified_completed"] = [{
                "summary": item["summary"],
                "evidence_refs": [historical_ref(ref) for ref in item["evidence_refs"]],
            } for item in intent["verified_completed"]]
            resolved["next_work"] = [{
                **item, "backlog_ref": historical_ref(item["backlog_ref"])
                if item["backlog_ref"] is not None else None,
            } for item in intent["next_work"]]
        expected_content = normalize_handoff_content({
            **resolved, "schema": HANDOFF_SCHEMA, "supersedes": actual_head,
            "git_snapshot_sha256": payload["git_snapshot_sha256"],
            "operation_key": _persistence_key(binding, request["operation_key"]),
            "save_intent_sha256": payload["save_intent_sha256"],
            OPERATION_PAYLOAD_KEY: metadata,
            "mcp_request": {"schema": _CAPSULE_SCHEMA, "input": request},
        }, handoff_id=proof["entity_id"])
        actual_content = {key: value for key, value in payload.items()
                          if key in expected_content}
        if actual_content != expected_content:
            raise ValueError("different committed effect")
    except (ValueError, KeyError, TypeError, HandoffSchemaError, HandoffMutationError,
            HandoffStopLine):
        raise HandoffMutationError("reconciliation_required") from None
    return {
        "schema": "agent-mesh.mcp-operation-receipt.v1",
        "operation_key": metadata["operation_key"],
        "domain": "handoff", "action": "save",
        "normalized_input_sha256": proof["normalized_input_sha256"],
        "commit_state": "committed" if derived_available else "committed_derived_unavailable",
        "derived_state": "available" if derived_available else "unavailable",
        "result_references": [{"kind": "canonical_reference", "domain": "handoff",
                               "public_id": proof["entity_id"],
                               "revision_sha256": payload["revision_sha256"]}],
        "events": [{"event_id": proof["event_id"], "event_seq": proof["event_seq"],
                    "kind": "handoff_written"}],
        "stages": [], "replayed": replayed,
    }


def resolve_handoff_operation(context, operation_key: str):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="handoff",
                             action="save", operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, proof,
                    replayed=True, derived_available=True)


def save_handoff(context, supplied: Any, *, authorize=None):
    """Save once under the host lock; prove any ambiguous append before reply."""
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    request, intent = _validated_request(supplied)
    binding, snapshot = context.binding, context.snapshot
    metadata = prepare_operation_binding(binding, snapshot, domain="handoff", action="save",
        operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain="handoff", action="save",
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, proof, replayed=True, derived_available=True)
    intent_sha256 = hashlib.sha256(canonical_json(intent)).hexdigest()
    persistence_key = _persistence_key(binding, request["operation_key"])
    with _projection(snapshot, len(snapshot.records)) as conn:
        _authorize(context, authorize, intent, conn)
        context.recapture_canonical(require_unchanged=True)
        existing = conn.execute(
            "SELECT 1 FROM handoffs WHERE operation_key=?", (persistence_key,)
        ).fetchone()
        if existing is not None:
            # An occupied internal namespace without matching event proof is
            # ambiguous, never evidence about a caller's public key.
            raise HandoffMutationError("reconciliation_required")
        heads = conn.execute(
            "SELECT h.handoff_id FROM handoffs h "
            "LEFT JOIN handoffs successor ON successor.supersedes=h.handoff_id "
            "WHERE h.project_key=? AND h.store_id=? AND h.lane=? "
            "AND successor.handoff_id IS NULL ORDER BY h.event_seq, h.handoff_id",
            (binding.project_key, binding.store_id, intent["lane"]),
        ).fetchall()
        if len(heads) > 1:
            raise HandoffMutationError("lane_ambiguous")
        actual_head = str(heads[0]["handoff_id"]) if heads else ""
        if intent["expected_head"] is not None and intent["expected_head"] != actual_head:
            raise HandoffMutationError("revision_conflict")
        try:
            resolved = _resolve_save_content(context.config, conn, intent,
                                              deadline_monotonic=time.monotonic() + 5.0)
        except (HandoffSchemaError, HandoffStopLine):
            raise HandoffMutationError("reference_unavailable") from None
        event_seq = int(conn.execute("SELECT last_event_seq FROM events_seen").fetchone()[0])
    git_digest = ""
    if request["capture_git"]:
        from agent_mesh.core.git_changes import GitChangeUnavailable, capture_git_snapshot_identity
        try:
            git_digest = capture_git_snapshot_identity(
                context.config.project_root, deadline_monotonic=time.monotonic() + 5.0)
        except GitChangeUnavailable:
            raise HandoffMutationError("git_snapshot_unavailable") from None
    handoff_id = new_handoff_id()
    try:
        content = normalize_handoff_content({
            **resolved, "schema": HANDOFF_SCHEMA, "supersedes": actual_head,
            "git_snapshot_sha256": git_digest, "operation_key": persistence_key,
            "save_intent_sha256": intent_sha256, OPERATION_PAYLOAD_KEY: metadata,
            "mcp_request": {"schema": _CAPSULE_SCHEMA, "input": request},
        }, handoff_id=handoff_id)
    except HandoffSchemaError:
        raise HandoffMutationError("invalid_input") from None
    context.recapture_canonical(require_unchanged=True)
    _tail, tail_sha256 = read_tail_line(context.config.events_path)
    failure = None
    try:
        _append_normalized_handoff_locked(context.config, actor=binding.participant,
            actor_instance_id=binding.instance_id, lock_handle=context.lock_handle,
            handoff_id=handoff_id, content=content, event_seq=event_seq,
            tail_sha256=tail_sha256)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = lookup_operation(binding, after, domain="handoff", action="save",
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["entity_id"] != handoff_id:
        raise HandoffMutationError("reconciliation_required")
    return _receipt(binding, after, proof, replayed=False, derived_available=failure is None)
