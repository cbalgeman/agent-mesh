"""Protected MCP decision proposals and full-replacement revisions.

The caller supplies an authenticated, locked session context and a write
authorizer. This module never records human acceptance or approval.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import time
from typing import Any

from agent_mesh.core.decision_invariants import normalize_decision_invariants
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.decision_schema import (
    DECISION_BODY_FORMAT_CUSTOM, DECISION_BODY_FORMAT_GENERATED_V1,
    DECISION_CONTRACT_VERSION, DecisionBodyIntegrityError,
    decision_file_evidence_references, normalize_decision_file_evidence_reference,
    decision_verification_from_projection, generated_decision_body,
    normalize_decision_assumptions, normalize_decision_evidence,
    normalize_decision_review_policy, normalize_decision_verification,
    read_verified_decision_body, validate_decision_file_evidence_revision_reason,
)
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.ids import new_ulid
from agent_mesh.core.mcp_artifact_read import (
    ArtifactReadError, read_artifact_bytes, verify_artifact_digest,
)
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.core.mcp_schema_registry import DECISION_DIGEST, DECISION_SCHEMA, decision_schema_bytes
from agent_mesh.store.rebuild import apply_record, validate_decision_proposal_identity
from agent_mesh.store.sqlite import initialize_schema, json_loads, resolve_decision

_SCHEMA = "agent-mesh.mcp-decision-request.v1"
_MEDIA_TYPE = "application/vnd.agent-mesh.decision-proposal+json"
_HASH = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_DOCUMENT_FIELDS = frozenset(json.loads(decision_schema_bytes())["required"])
_SCHEMA_DOCUMENT = json.loads(decision_schema_bytes())
_FIELDS = _DOCUMENT_FIELDS - {"schema", "body"}


class DecisionMutationError(ValueError):
    """Closed diagnostic code; never includes artifact content or decision text."""


def _matches(value: Any, schema: dict[str, Any], root: dict[str, Any]) -> bool:
    """Evaluate only keywords present in the pinned closed document schema."""
    if "$ref" in schema:
        ref = schema["$ref"]
        return type(ref) is str and ref.startswith("#/$defs/") and _matches(
            value, root["$defs"][ref.removeprefix("#/$defs/")], root)
    if "allOf" in schema and not all(_matches(value, part, root) for part in schema["allOf"]):
        return False
    if "oneOf" in schema and sum(_matches(value, part, root) for part in schema["oneOf"]) != 1:
        return False
    if "if" in schema and _matches(value, schema["if"], root):
        if not _matches(value, schema.get("then", {}), root):
            return False
    if "const" in schema and (type(value) is not type(schema["const"]) or value != schema["const"]):
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    kind = schema.get("type")
    if kind == "object" or (kind is None and ("properties" in schema or "required" in schema)):
        if type(value) is not dict:
            return False
        props = schema.get("properties", {})
        if not set(schema.get("required", ())) <= set(value):
            return False
        if schema.get("additionalProperties") is False and set(value) - set(props):
            return False
        if len(value) > schema.get("maxProperties", len(value)):
            return False
        return all(_matches(item, props[key], root) for key, item in value.items() if key in props)
    if kind == "array" or (kind is None and any(key in schema for key in
            ("items", "minItems", "maxItems", "uniqueItems"))):
        if type(value) is not list or not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            return False
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            return False
        return all(_matches(item, schema["items"], root) for item in value) if "items" in schema else True
    if kind == "integer" or (kind is None and any(key in schema for key in ("minimum", "maximum"))):
        if type(value) is not int or not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            return False
    elif kind == "string" or (kind is None and any(key in schema for key in
            ("minLength", "maxLength", "pattern"))):
        if type(value) is not str or not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value)):
            return False
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            return False
    return True


def _validate(request: Any, action: str) -> dict[str, Any]:
    required = {"operation_key", "proposal"} if action == "propose" else {
        "operation_key", "proposal", "decision_id", "expected_revision_sha256", "reason"}
    if type(request) is not dict or set(request) != required:
        raise DecisionMutationError("invalid_input")
    key, proposal = request["operation_key"], request["proposal"]
    if type(key) is not str or _KEY.fullmatch(key) is None or type(proposal) is not dict or set(proposal) != {
        "artifact", "media_type", "schema", "schema_sha256"}:
        raise DecisionMutationError("invalid_input")
    artifact = proposal["artifact"]
    if (proposal["media_type"] != _MEDIA_TYPE or proposal["schema"] != DECISION_SCHEMA
            or proposal["schema_sha256"] != DECISION_DIGEST or type(artifact) is not dict
            or set(artifact) != {"path", "sha256"} or type(artifact["path"]) is not str
            or type(artifact["sha256"]) is not str or _HASH.fullmatch(artifact["sha256"]) is None):
        raise DecisionMutationError("invalid_input")
    if action == "revise" and (type(request["decision_id"]) is not str
            or not 1 <= len(request["decision_id"]) <= 128
            or type(request["expected_revision_sha256"]) is not str
            or _HASH.fullmatch(request["expected_revision_sha256"]) is None
            or type(request["reason"]) is not str or not 1 <= len(request["reason"]) <= 1024
            or request["reason"] != request["reason"].strip()):
        raise DecisionMutationError("invalid_input")
    normalized_input_digest(request)
    return json.loads(json.dumps(request, allow_nan=False))


def _decode_document(raw: bytes) -> dict[str, Any]:
    if len(raw) > 256 * 1024:
        raise DecisionMutationError("artifact_limit_exceeded")
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, TypeError):
        raise DecisionMutationError("invalid_input") from None
    if not _matches(document, _SCHEMA_DOCUMENT, _SCHEMA_DOCUMENT):
        raise DecisionMutationError("invalid_input")
    return document


def _document(context, request: dict[str, Any], authorize) -> tuple[dict[str, Any], str]:
    config = context.config
    artifact = request["proposal"]["artifact"]
    def require_artifact_authority(reference):
        try:
            allowed = callable(authorize) and authorize(context, domain="exact_read",
                action="read", reference=dict(reference)) is True
        except Exception:
            allowed = False
        context.recapture_canonical(require_unchanged=True)
        if not allowed:
            raise DecisionMutationError("write_not_authorized")

    require_artifact_authority(artifact)
    deadline = time.monotonic() + 5
    try:
        raw = read_artifact_bytes(config.project_root, artifact["path"], artifact["sha256"],
                                  deadline=deadline)
    except ArtifactReadError as exc:
        raise DecisionMutationError(str(exc)) from None
    document = _decode_document(raw)
    try:
        if normalize_decision_assumptions(document["assumptions"]) != document["assumptions"]:
            raise ValueError("assumptions must be canonical")
        if normalize_decision_invariants(document["invariants"]) != document["invariants"]:
            raise ValueError("invariants must be canonical")
        if normalize_decision_evidence(document["evidence"], require_bound_file_evidence=True) != document["evidence"]:
            raise ValueError("evidence must be canonical")
        normalize_decision_review_policy(document["review_policy"],
            participants=config.decision_approval_identities)
        normalize_decision_verification(document["verification"], reject_unsafe=True)
    except (ValueError, TypeError):
        raise DecisionMutationError("invalid_input") from None
    for reference in decision_file_evidence_references(document["evidence"]):
        path, digest = normalize_decision_file_evidence_reference(reference, require_digest=True)
        assert digest is not None  # enforced by the native bound-evidence parser
        require_artifact_authority({"path": path, "sha256": digest})
        try:
            verify_artifact_digest(config.project_root, path, digest, deadline=deadline)
        except ArtifactReadError as exc:
            raise DecisionMutationError(str(exc)) from None
    return document, raw.decode("utf-8")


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
    except DecisionMutationError:
        raise
    except Exception:
        raise DecisionMutationError("authoritative_projection_unavailable") from None
    finally:
        conn.close()


def _next_human_id(conn) -> str:
    sequence = []
    for row in conn.execute("SELECT human_id FROM decisions"):
        match = re.match(r"^D(\d+)(?:-|$)", str(row["human_id"]))
        if match:
            sequence.append(int(match.group(1)))
    width = max(3, max((len(str(number)) for number in sequence), default=3))
    number = max(sequence, default=0) + 1
    while resolve_decision(conn, f"D{number:0{width}d}") is not None:
        number += 1
    return f"D{number:0{width}d}"


def _body(document: dict[str, Any], human_id: str) -> tuple[str, str]:
    body = document["body"]
    if body["format"] == "custom":
        return body["markdown"], DECISION_BODY_FORMAT_CUSTOM
    return generated_decision_body(human_id, title=document["title"],
        context=document["context"], decision=document["decision"]), DECISION_BODY_FORMAT_GENERATED_V1


def _body_location(body: str) -> tuple[str, str, int]:
    data = body.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    return f"bodies/{digest}.md", digest, len(data)


def _store_body(config, body: str) -> None:
    relative, digest, size = _body_location(body)
    directory = config.agent_dir / "bodies"
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():
        raise DecisionMutationError("source_unavailable")
    target = config.agent_dir / relative
    if target.exists():
        try:
            read_verified_decision_body(config.agent_dir, body_path=relative,
                                        body_sha=digest, body_bytes=size)
        except DecisionBodyIntegrityError:
            raise DecisionMutationError("source_unavailable") from None
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".mcp-body-", delete=False) as handle:
            temp = Path(handle.name)
            handle.write(body.encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        if target.exists():
            read_verified_decision_body(config.agent_dir, body_path=relative,
                                        body_sha=digest, body_bytes=size)
        else:
            os.replace(temp, target)
            temp = None
    except (OSError, ValueError):
        raise DecisionMutationError("source_unavailable") from None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _current(conn, row) -> dict[str, Any]:
    dec_ulid = row["dec_ulid"]
    meta = json_loads(row["meta_json"], {})
    if type(meta) is not dict:
        raise DecisionMutationError("authoritative_projection_unavailable")
    arrays = {field: [] for field in ("affected_code_globs", "exemptions",
                                      "generated_artifact_paths", "required_checks", "verification", "tags", "assumptions", "invariants")}
    for item in conn.execute("SELECT kind,pattern FROM decision_globs WHERE dec_ulid=? ORDER BY rowid", (dec_ulid,)):
        arrays[{"affected": "affected_code_globs", "exempt": "exemptions",
                "generated": "generated_artifact_paths"}[item["kind"]]].append(item["pattern"])
    arrays["required_checks"] = [item["check_name"] for item in conn.execute(
        "SELECT check_name FROM decision_checks WHERE dec_ulid=? ORDER BY rowid", (dec_ulid,))]
    arrays["verification"] = [decision_verification_from_projection(item) for item in conn.execute(
        "SELECT * FROM decision_verifications WHERE dec_ulid=? ORDER BY rowid", (dec_ulid,))]
    arrays["tags"] = [item["tag"] for item in conn.execute(
        "SELECT tag FROM decision_tags WHERE dec_ulid=? ORDER BY rowid", (dec_ulid,))]
    arrays["assumptions"] = [{"id": item["assumption_id"], "text": item["text"],
        "references": json_loads(item["references_json"], [])} for item in conn.execute(
        "SELECT assumption_id,text,references_json FROM decision_assumptions WHERE dec_ulid=? ORDER BY rowid", (dec_ulid,))]
    arrays["invariants"] = [json_loads(item["invariant_json"], {}) for item in conn.execute(
        "SELECT invariant_json FROM decision_invariants WHERE dec_ulid=? ORDER BY ordinal,invariant_id", (dec_ulid,))]
    evidence = {}
    for item in conn.execute("SELECT evidence_kind,ref_value FROM decision_evidence WHERE dec_ulid=? ORDER BY evidence_kind,ref_value", (dec_ulid,)):
        evidence.setdefault(item["evidence_kind"], []).append(item["ref_value"])
    return {"title": row["title"], "tier": row["tier"], "applicability_scope": row["applicability_scope"],
        "context": meta.get("context", ""), "decision": meta.get("decision", ""),
        "owner": row["owner"] or "", "review_policy": meta.get("review_policy", {}),
        "evidence": evidence, **arrays, "body_path": row["body_path"],
        "body_sha": row["body_sha"], "body_bytes": row["body_bytes"],
        "body_format": meta.get("body_format", "unknown")}


def _compose(snapshot, binding, request, document, artifact_utf8, action, entity_id, *, through_seq, metadata):
    with _projection(snapshot, through_seq) as conn:
        if action == "propose":
            human_id = _next_human_id(conn)
            validate_decision_proposal_identity(conn, human_id, dec_ulid=entity_id)
            current = None
            row = None
        else:
            target = resolve_decision(conn, request["decision_id"])
            row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (target,)).fetchone() if target else None
            if row is None:
                raise DecisionMutationError("record_not_found")
            if int(row["contract_version"] or 0) == 8 or row["status"] in {"superseded", "retired", "rejected"}:
                raise DecisionMutationError("transition_not_authorized")
            if decision_revision_sha_from_projection(conn, row) != request["expected_revision_sha256"]:
                raise DecisionMutationError("revision_conflict")
            human_id = row["human_id"]
            current = _current(conn, row)
    body, body_format = _body(document, human_id)
    body_path, body_sha, body_bytes = _body_location(body)
    content = {field: document[field] for field in _FIELDS}
    content["review_policy"] = normalize_decision_review_policy(document["review_policy"])
    content["verification"] = normalize_decision_verification(document["verification"], reject_unsafe=True)
    content["evidence"] = normalize_decision_evidence(document["evidence"], require_bound_file_evidence=True)
    content.update(body_path=body_path, body_sha=body_sha, body_bytes=body_bytes, body_format=body_format)
    if action == "propose":
        payload = {"decision_contract_version": DECISION_CONTRACT_VERSION, "human_id": human_id,
            "aliases": [], "rejected_alternatives": [], "consequences": [], "supersedes": None,
            **content}
    else:
        validate_decision_file_evidence_revision_reason(current["evidence"], content["evidence"], request["reason"])
        changes = {field: [current[field], value] for field, value in content.items() if current[field] != value}
        if not changes:
            raise DecisionMutationError("invalid_input")
        if row["status"] in {"accepted", "in_force"}:
            changes["status"] = [row["status"], "proposed"]
        payload = {"decision_contract_version": DECISION_CONTRACT_VERSION,
            "decision_id": entity_id, "reason": request["reason"],
            "change_kind": "content_revision" if body_sha != current["body_sha"]
                or row["status"] in {"accepted", "in_force"} else "content_update",
            "fields_changed": changes}
    payload[OPERATION_PAYLOAD_KEY] = metadata
    payload["mcp_request"] = {"schema": _SCHEMA, "input": request,
                              "document": document, "artifact_utf8": artifact_utf8}
    return payload, human_id, body


def _receipt(binding, snapshot, action, proof, *, replayed, derived_available):
    event = snapshot.records[proof["event_seq"] - 1]
    capsule = event["payload"].get("mcp_request")
    if (type(capsule) is not dict or set(capsule) != {"schema", "input", "document", "artifact_utf8"}
            or capsule["schema"] != _SCHEMA):
        raise DecisionMutationError("reconciliation_required")
    try:
        request = _validate(capsule["input"], action)
        document = capsule["document"]
        raw = capsule["artifact_utf8"].encode("utf-8")
        if (hashlib.sha256(raw).hexdigest() != request["proposal"]["artifact"]["sha256"]
                or _decode_document(raw) != document):
            raise ValueError("document")
        metadata = prepare_operation_binding(binding, snapshot, domain="decision", action=action,
            operation_key=request["operation_key"], normalized_input=request)
        expected, human_id, _ = _compose(snapshot, binding, request, document,
            capsule["artifact_utf8"], action,
            proof["entity_id"], through_seq=proof["event_seq"] - 1, metadata=metadata)
        if (event["payload"] != expected or event["thread_id"] != proof["entity_id"]
                or metadata["normalized_input_sha256"] != proof["normalized_input_sha256"]):
            raise ValueError("event mismatch")
        with _projection(snapshot, proof["event_seq"]) as conn:
            row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (proof["entity_id"],)).fetchone()
            if row is None or row["human_id"] != human_id:
                raise ValueError("projection mismatch")
            revision = decision_revision_sha_from_projection(conn, row)
        try:
            read_verified_decision_body(snapshot.config.agent_dir,
                body_path=row["body_path"],
                body_sha=row["body_sha"], body_bytes=row["body_bytes"])
        except DecisionBodyIntegrityError:
            derived_available = False
    except Exception:
        raise DecisionMutationError("reconciliation_required") from None
    return {"schema": "agent-mesh.mcp-operation-receipt.v1", "operation_key": request["operation_key"],
        "domain": "decision", "action": action,
        "normalized_input_sha256": proof["normalized_input_sha256"],
        "commit_state": "committed" if derived_available else "committed_derived_unavailable",
        "derived_state": "available" if derived_available else "unavailable",
        "result_references": [{"kind": "canonical_reference", "domain": "decision",
            "public_id": human_id, "revision_sha256": revision}],
        "events": [{"event_id": event["event_id"], "event_seq": event["event_seq"],
                    "kind": event["kind"]}], "stages": [], "replayed": replayed}


def resolve_decision_operation(context, action: str, operation_key: str):
    if action not in {"propose", "revise"}:
        raise DecisionMutationError("unsupported_operation")
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain="decision", action=action,
                             operation_key=operation_key)
    if proof["status"] == "not_found":
        return None
    return _receipt(context.binding, context.snapshot, action, proof,
                    replayed=True, derived_available=True)


def _mutate(context, supplied, action, authorize):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    metadata = prepare_operation_binding(binding, snapshot, domain="decision", action=action,
        operation_key=request["operation_key"], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain="decision", action=action,
        operation_key=request["operation_key"], expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] == "event_proven":
        return _receipt(binding, snapshot, action, proof, replayed=True, derived_available=True)
    try:
        allowed = callable(authorize) and authorize(context, domain="decision", action=action,
            item_id=request.get("decision_id")) is True
    except Exception:
        allowed = False
    if not allowed:
        raise DecisionMutationError("write_not_authorized")
    context.recapture_canonical(require_unchanged=True)
    document, artifact_utf8 = _document(context, request, authorize)
    context.recapture_canonical(require_unchanged=True)
    entity_id = new_ulid("dec") if action == "propose" else request["decision_id"]
    if action == "revise":
        with _projection(snapshot, len(snapshot.records)) as conn:
            entity_id = resolve_decision(conn, request["decision_id"]) or request["decision_id"]
    payload, _, body = _compose(snapshot, binding, request, document, artifact_utf8, action, entity_id,
                                through_seq=len(snapshot.records), metadata=metadata)
    _store_body(context.config, body)
    event = Event(event_id=generate_event_id(), actor=binding.participant,
        actor_instance_id=binding.instance_id,
        kind="decision_proposed" if action == "propose" else "decision_metadata_updated",
        entity_id=entity_id, thread_id=entity_id, payload=payload)
    context.recapture_canonical(require_unchanged=True)
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = lookup_operation(binding, after, domain="decision", action=action,
        operation_key=request["operation_key"], expected_input_sha256=metadata["normalized_input_sha256"])
    if proof["status"] != "event_proven" or proof["event_id"] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise DecisionMutationError("reconciliation_required")
    return _receipt(binding, after, action, proof, replayed=False,
                    derived_available=failure is None)


def propose_decision(context, request: Any, *, authorize=None):
    return _mutate(context, request, "propose", authorize)


def revise_decision(context, request: Any, *, authorize=None):
    return _mutate(context, request, "revise", authorize)
