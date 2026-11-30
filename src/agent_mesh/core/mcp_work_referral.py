"""Source-only, source-locked MCP backlog referral intent and pending receipt.

This service deliberately uses the legacy source-local event types. It never
opens or writes the target repository and never invokes the disabled D035 v2
writer, cross-project apply, completion, or withdrawal paths.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import re
import sqlite3
import time
from types import SimpleNamespace
from typing import Any

from agent_mesh.core.backlog_tracking import backlog_projection_revision_sha256
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.project_registry import (
    ProjectRegistrySnapshotError, read_project_registry_snapshot,
)
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


class WorkReferralError(ValueError):
    """Closed service error; no target root or project registry data is echoed."""


_SCHEMA = "agent-mesh.mcp-work-referral-request.v1"
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_HASH = re.compile(r"[0-9a-f]{64}")
_ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_SOURCE_EVENT = "backlog_referral_intent"
_PENDING_EVENT = "backlog_referral_pending"
_PENDING_REASON = "target_write_scope_absent"


def _validate(value: Any) -> dict[str, str]:
    required = {"operation_key", "source_work_id", "expected_source_revision_sha256",
                "target_project_alias", "reason", "blocks_current_work", "risk"}
    if type(value) is not dict or set(value) != required:
        raise WorkReferralError("invalid_input")
    if (type(value["operation_key"]) is not str
            or _KEY.fullmatch(value["operation_key"]) is None
            or type(value["source_work_id"]) is not str
            or not 1 <= len(value["source_work_id"]) <= 128
            or type(value["expected_source_revision_sha256"]) is not str
            or _HASH.fullmatch(value["expected_source_revision_sha256"]) is None
            or type(value["target_project_alias"]) is not str
            or _ALIAS.fullmatch(value["target_project_alias"]) is None
            or type(value["reason"]) is not str
            or not 1 <= len(value["reason"]) <= 2048
            or value["reason"] != value["reason"].strip()
            or type(value["blocks_current_work"]) is not str
            or value["blocks_current_work"] not in {"yes", "no", "unknown"}
            or type(value["risk"]) is not str
            or not 1 <= len(value["risk"]) <= 1024
            or value["risk"] != value["risk"].strip()):
        raise WorkReferralError("invalid_input")
    try:
        normalized_input_digest(value)
        return json.loads(json.dumps(value, allow_nan=False))
    except (ValueError, UnicodeError, TypeError):
        raise WorkReferralError("invalid_input") from None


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
    except WorkReferralError:
        raise
    except Exception:
        raise WorkReferralError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _registered_target(config, alias: str):
    try:
        registry = read_project_registry_snapshot(
            max_entries=256, deadline=time.monotonic() + 5)
    except ProjectRegistrySnapshotError:
        raise WorkReferralError("source_unavailable") from None
    source = [item for item in registry.entries
              if item.id == config.store_id
              and item.key == config.project_key
              and item.root == config.project_root.resolve()]
    target = [item for item in registry.entries if item.key == alias]
    if len(source) != 1:
        raise WorkReferralError("source_unavailable")
    if len(target) != 1 or target[0].id == config.store_id:
        raise WorkReferralError("recipient_unavailable")
    return target[0]


def _referral_id(source_store: str, source_item: str, target_store: str) -> str:
    # Keep legacy CLI's exact source/target identity, not a new v2 ID.
    material = f"{source_store}\0{source_item}\0{target_store}".encode("utf-8")
    return "RFL-" + hashlib.sha256(material).hexdigest()[:20].upper()


def _intent_payload(binding, request, metadata, target):
    referral_id = _referral_id(binding.store_id, request["source_work_id"], target.id)
    return {
        "item_id": request["source_work_id"],
        "event_type": _SOURCE_EVENT,
        "actor": binding.participant,
        "details": {
            "referral_id": referral_id,
            "source_backlog": f"{binding.project_key}:{request['source_work_id']}",
            "target_project": target.key,
            "target_store_id": target.id,
            "ownership_reason": request["reason"],
            "blocks_current_work": request["blocks_current_work"],
            "risk": request["risk"],
        },
        OPERATION_PAYLOAD_KEY: metadata,
        "mcp_request": {"schema": _SCHEMA, "input": request},
    }


def _pending_payload(binding, intent_event):
    details = intent_event["payload"]["details"]
    return {
        "item_id": intent_event["entity_id"], "event_type": _PENDING_EVENT,
        "actor": binding.participant,
        "details": {
            "referral_id": details["referral_id"],
            "reason_code": _PENDING_REASON,
            "target_project": details["target_project"],
            "target_store_id": details["target_store_id"],
            "intent_event_id": intent_event["event_id"],
        },
    }


def _matching_pending(snapshot, binding, intent_event):
    expected = _pending_payload(binding, intent_event)
    matches = [record for record in snapshot.records[intent_event["event_seq"]:]
               if record.get("kind") == "backlog_event_recorded"
               and record.get("entity_id") == intent_event["entity_id"]
               and record.get("thread_id") == intent_event["entity_id"]
               and record.get("actor") == binding.participant
               and record.get("actor_instance_id") == binding.instance_id
               and record.get("payload") == expected]
    if len(matches) > 1:
        raise WorkReferralError("reconciliation_required")
    return matches[0] if matches else None


def _receipt(binding, snapshot, proof, *, replayed, derived_available):
    intent = snapshot.records[proof["event_seq"] - 1]
    capsule = intent.get("payload", {}).get("mcp_request")
    if (type(capsule) is not dict or set(capsule) != {"schema", "input"}
            or capsule["schema"] != _SCHEMA
            or intent["event_id"] != proof["event_id"]):
        raise WorkReferralError("reconciliation_required")
    try:
        request = _validate(capsule["input"])
        metadata = prepare_operation_binding(
            binding, snapshot, domain="backlog", action="refer",
            operation_key=request["operation_key"], normalized_input=request)
        details = intent["payload"]["details"]
        target_id = details["target_store_id"]
        target = SimpleNamespace(id=target_id, key=request["target_project_alias"])
        expected = _intent_payload(binding, request, metadata, target)
        if (intent["payload"] != expected
                or intent["entity_id"] != request["source_work_id"]
                or intent["thread_id"] != request["source_work_id"]
                or metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]):
            raise ValueError("intent differs")
        with _projection(snapshot, proof["event_seq"] - 1) as conn:
            row = conn.execute("SELECT * FROM backlog_items WHERE id=?",
                               (request["source_work_id"],)).fetchone()
            if row is None or backlog_projection_revision_sha256(row) != request[
                    "expected_source_revision_sha256"]:
                raise ValueError("source revision differs")
        pending = _matching_pending(snapshot, binding, intent)
    except Exception:
        raise WorkReferralError("reconciliation_required") from None
    events = [{"event_id": intent["event_id"], "event_seq": intent["event_seq"],
               "kind": "backlog_event_recorded", "event_type": _SOURCE_EVENT}]
    if pending:
        events.append({"event_id": pending["event_id"], "event_seq": pending["event_seq"],
                       "kind": "backlog_event_recorded", "event_type": _PENDING_EVENT})
    complete = bool(pending and derived_available)
    return {
        "schema": "agent-mesh.mcp-operation-receipt.v1",
        "operation_key": request["operation_key"], "domain": "backlog",
        "action": "refer", "normalized_input_sha256": proof["normalized_input_sha256"],
        "commit_state": "committed" if complete else "committed_derived_unavailable",
        "derived_state": "available" if complete else "unavailable",
        "result_references": [{"kind": "canonical_reference", "domain": "backlog",
                               "public_id": request["source_work_id"],
                               "revision_sha256": request["expected_source_revision_sha256"]}],
        "events": events, "stages": [], "replayed": replayed,
        "referral": {"referral_id": details["referral_id"],
                     "source_work": {"kind": "canonical_reference", "domain": "backlog",
                                     "public_id": request["source_work_id"],
                                     "revision_sha256": request["expected_source_revision_sha256"]},
                     "target_project_key": details["target_project"],
                     "target_store_id": details["target_store_id"],
                     "state": "pending" if pending else "intent_recorded"},
    }


def resolve_work_referral_operation(context, operation_key: str):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="backlog",
                             action="refer", operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, proof, replayed=True,
                    derived_available=True)


def _append_and_recapture(context, snapshot, event):
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    return replace(snapshot, records=captured.records), failure


def refer_work(context, supplied: Any, *, authorize=None):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied)
    metadata = prepare_operation_binding(
        binding, snapshot, domain="backlog", action="refer",
        operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(
        binding, snapshot, domain="backlog", action="refer",
        operation_key=request["operation_key"],
        expected_input_sha256=metadata["normalized_input_sha256"])
    replayed = proof["status"] == "event_proven"
    if not replayed:
        try:
            allowed = callable(authorize) and authorize(
                context, domain="backlog", action="refer",
                item_id=request["source_work_id"],
                target_project_alias=request["target_project_alias"]) is True
        except Exception:
            allowed = False
        context.recapture_canonical(require_unchanged=True)
        if not allowed:
            raise WorkReferralError("write_not_authorized")
        with _projection(snapshot, len(snapshot.records)) as conn:
            row = conn.execute("SELECT * FROM backlog_items WHERE id=?",
                               (request["source_work_id"],)).fetchone()
            if row is None:
                raise WorkReferralError("record_not_found")
            if backlog_projection_revision_sha256(row) != request[
                    "expected_source_revision_sha256"]:
                raise WorkReferralError("revision_conflict")
        target = _registered_target(context.config, request["target_project_alias"])
        payload = _intent_payload(binding, request, metadata, target)
        # A legacy intent for the same source/target is not silently adopted as
        # this session's operation; the source owner must reconcile it explicitly.
        for record in snapshot.records:
            if (record.get("kind") == "backlog_event_recorded"
                    and record.get("entity_id") == request["source_work_id"]
                    and record.get("payload", {}).get("event_type") == _SOURCE_EVENT
                    and record.get("payload", {}).get("details", {}).get("referral_id")
                    == payload["details"]["referral_id"]):
                raise WorkReferralError("operation_conflict")
        event = Event(event_id=generate_event_id(), actor=binding.participant,
                      actor_instance_id=binding.instance_id, kind="backlog_event_recorded",
                      entity_id=request["source_work_id"], thread_id=request["source_work_id"],
                      payload=payload)
        context.recapture_canonical(require_unchanged=True)
        snapshot, failure = _append_and_recapture(context, snapshot, event)
        proof = lookup_operation(
            binding, snapshot, domain="backlog", action="refer",
            operation_key=request["operation_key"],
            expected_input_sha256=metadata["normalized_input_sha256"])
        if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
            context.recapture_canonical()
            raise WorkReferralError("reconciliation_required") from failure
    intent = snapshot.records[proof["event_seq"] - 1]
    # Reconstruct and verify the parent before any compound suffix.
    current = _receipt(binding, snapshot, proof, replayed=replayed,
                       derived_available=True)
    if current["referral"]["state"] == "pending":
        return current
    pending_event = Event(event_id=generate_event_id(), actor=binding.participant,
                          actor_instance_id=binding.instance_id, kind="backlog_event_recorded",
                          entity_id=intent["entity_id"], thread_id=intent["entity_id"],
                          payload=_pending_payload(binding, intent))
    context.recapture_canonical()
    after, failure = _append_and_recapture(context, snapshot, pending_event)
    pending = _matching_pending(after, binding, intent)
    if pending is None and failure is None:
        raise WorkReferralError("reconciliation_required")
    return _receipt(binding, after, proof, replayed=replayed,
                    derived_available=failure is None)
