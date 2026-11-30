"""Strict schemas and deterministic identities for bounded agent rulings."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Mapping

from agent_mesh.core.decision_applicability import (
    DecisionPathError,
    normalize_candidate_path,
)
from agent_mesh.core.hashing import canonical_json

REQUEST_RULING_SCOPE_SCHEMA = "agent-mesh.open-request-ruling-scope.v1"
AGENT_RULING_SCHEMA = "agent-mesh.agent-ruling.v1"
AGENT_RULING_EVENT_KINDS = frozenset(
    {
        "agent_ruling_recorded",
        "agent_ruling_revised",
        "agent_ruling_withdrawn",
        "agent_ruling_acknowledged",
        "agent_ruling_challenged",
    }
)
RULING_DISPOSITIONS = frozenset(
    {
        "advice_only",
        "action_already_completed",
        "action_requires_separate_mandate",
    }
)
REQUEST_SCOPE_DISPOSITIONS = frozenset(
    {"advice_only", "action_requires_separate_mandate"}
)
REVERSIBILITY_VALUES = frozenset(
    {"fully_reversible", "conditionally_reversible", "irreversible"}
)
CANONICAL_REFERENCE_DOMAINS = frozenset(
    {
        "decision",
        "backlog",
        "request",
        "response",
        "review_assurance",
        "human_action",
        "agent_ruling",
    }
)
RULING_ID_RE = re.compile(r"^RUL-[0-9A-HJKMNP-TV-Z]{26}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
INSTANCE_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

MAX_RULING_PAYLOAD_BYTES = 16 * 1024
MAX_RULING_ASSUMPTIONS = 8
MAX_RULING_REFERENCES = 12
MAX_RULING_TARGETS = 12
MAX_RULING_TEXT_BYTES = 4096
MAX_ASSUMPTION_BYTES = 512


class AgentRulingSchemaError(ValueError):
    """Raised when a request scope or ruling payload violates its closed schema."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class AgentRulingStopLine(RuntimeError):
    """Raised when canonical state does not authorize a ruling transition."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class AgentRulingWriteResult:
    """Outcome of one idempotent semantic ruling write."""

    ruling_id: str
    revision_sha256: str
    event_id: str
    event_seq: int | None
    created: bool
    derived_state_available: bool


def new_agent_ruling_id() -> str:
    """Mint one sortable public ruling identifier."""

    from agent_mesh.core.ids import new_ulid

    return "RUL-" + new_ulid("rul").partition("_")[2]


def append_agent_ruling_event(
    config: Any,
    *,
    kind: str,
    actor: str,
    payload: Mapping[str, Any],
    ruling_id: str | None = None,
) -> AgentRulingWriteResult:
    """Append one ruling event with lock-scoped idempotency."""

    from agent_mesh.core.events import Event, append_event, generate_event_id
    from agent_mesh.core.lock import acquire
    from agent_mesh.store.rebuild import rebuild_all
    from agent_mesh.store.sqlite import connect, initialize_schema

    identifier = ruling_id or ""
    operation_key = str(payload.get("operation_key") or "")
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            existing = conn.execute(
                "SELECT ruling_id, event_kind, target_revision, actor, event_id, "
                "event_seq, payload_json FROM agent_ruling_events WHERE operation_key=?",
                (operation_key,),
            ).fetchone()
            if existing is not None:
                existing_identifier = str(existing["ruling_id"])
                if identifier and identifier != existing_identifier:
                    raise AgentRulingStopLine(
                        "AGENT_RULING_OPERATION_CONFLICT",
                        operation_key,
                    )
                normalized = validate_agent_ruling_event(
                    kind,
                    payload,
                    ruling_id=existing_identifier,
                )
                assert normalized is not None
                existing_payload = json.loads(str(existing["payload_json"]))
                if (
                    str(existing["event_kind"]) == kind
                    and str(existing["actor"]) == actor
                    and existing_payload == normalized
                ):
                    return AgentRulingWriteResult(
                        ruling_id=str(existing["ruling_id"]),
                        revision_sha256=str(existing["target_revision"]),
                        event_id=str(existing["event_id"]),
                        event_seq=int(existing["event_seq"]),
                        created=False,
                        derived_state_available=True,
                    )
                raise AgentRulingStopLine(
                    "AGENT_RULING_OPERATION_CONFLICT",
                    operation_key,
                )
            identifier = identifier or new_agent_ruling_id()
            normalized = validate_agent_ruling_event(
                kind,
                payload,
                ruling_id=identifier,
            )
            if normalized is None:
                raise AgentRulingSchemaError("AGENT_RULING_EVENT_INVALID", kind)
            if kind in {"agent_ruling_recorded", "agent_ruling_revised"}:
                thread_id = str(normalized["authority_basis"][0]["request_id"])
            else:
                current = conn.execute(
                    "SELECT request_id FROM agent_rulings WHERE ruling_id=?",
                    (identifier,),
                ).fetchone()
                if current is None:
                    raise AgentRulingStopLine("AGENT_RULING_UNKNOWN", identifier)
                thread_id = str(current["request_id"])
        finally:
            conn.close()
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind=kind,
            entity_id=identifier,
            thread_id=thread_id,
            payload=normalized,
        )
        result = append_event(
            config.events_path,
            event,
            lock_acquired=True,
        )
        last_event_seq = result.event.event_seq
        try:
            rebuild_all(config)
            derived_state_available = True
        except Exception:
            derived_state_available = False
        return AgentRulingWriteResult(
            ruling_id=identifier,
            revision_sha256=str(
                normalized.get("revision_sha256")
                or normalized.get("expected_revision_sha256")
                or ""
            ),
            event_id=result.event.event_id,
            event_seq=result.event.event_seq,
            created=True,
            derived_state_available=derived_state_available,
        )
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def normalize_request_ruling_scope(value: Any) -> dict[str, Any]:
    """Validate and canonicalize optional authority authored on one REQ."""

    if not isinstance(value, Mapping):
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID", "ruling_scope must be an object"
        )
    allowed = {
        "schema",
        "instance_handle",
        "allowed_dispositions",
        "targets",
        "expires_utc",
    }
    _reject_unknown_keys(value, allowed, code="AGENT_RULING_SCOPE_INVALID")
    if value.get("schema") != REQUEST_RULING_SCOPE_SCHEMA:
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID",
            f"schema must be {REQUEST_RULING_SCOPE_SCHEMA!r}",
        )
    instance_handle = _one_line(
        value.get("instance_handle"),
        field="instance_handle",
        max_bytes=128,
    )
    if not INSTANCE_HANDLE_RE.fullmatch(instance_handle):
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID", "instance_handle is not a valid public handle"
        )
    raw_dispositions = value.get("allowed_dispositions")
    if not isinstance(raw_dispositions, list) or not raw_dispositions:
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID",
            "allowed_dispositions must be a non-empty array",
        )
    dispositions = tuple(str(item) for item in raw_dispositions)
    if (
        len(dispositions) != len(set(dispositions))
        or not set(dispositions).issubset(REQUEST_SCOPE_DISPOSITIONS)
    ):
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID",
            "allowed_dispositions must contain unique V1 scope dispositions",
        )
    targets = _normalize_targets(value.get("targets"), code="AGENT_RULING_SCOPE_INVALID")
    result: dict[str, Any] = {
        "schema": REQUEST_RULING_SCOPE_SCHEMA,
        "instance_handle": instance_handle,
        "allowed_dispositions": sorted(dispositions),
        "targets": targets,
    }
    if value.get("expires_utc") not in {None, ""}:
        result["expires_utc"] = _utc_text(
            value.get("expires_utc"),
            field="expires_utc",
            code="AGENT_RULING_SCOPE_INVALID",
        )
    _check_json_size(
        result,
        max_bytes=MAX_RULING_PAYLOAD_BYTES,
        code="AGENT_RULING_SCOPE_TOO_LARGE",
    )
    return result


def request_ruling_scope_revision(
    *,
    request_id: str,
    request_event_id: str,
    request_body_sha256: str,
    target_instance_id: str,
    scope: Mapping[str, Any],
) -> str:
    """Bind an authority scope to one immutable request creation event."""

    if not request_id or not request_event_id or not target_instance_id:
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID", "request authority identity is incomplete"
        )
    if not SHA256_RE.fullmatch(request_body_sha256):
        raise AgentRulingSchemaError(
            "AGENT_RULING_SCOPE_INVALID", "request body digest is invalid"
        )
    normalized = normalize_request_ruling_scope(scope)
    material = {
        "request_id": request_id,
        "request_event_id": request_event_id,
        "request_body_sha256": request_body_sha256,
        "scope": normalized,
        "target_instance_id": target_instance_id,
    }
    return _domain_sha256(REQUEST_RULING_SCOPE_SCHEMA, material)


def normalize_agent_ruling_payload(
    value: Any,
    *,
    ruling_id: str,
    expected_kind: str = "agent_ruling_recorded",
) -> dict[str, Any]:
    """Validate and canonicalize one complete ruling revision payload."""

    if expected_kind not in {"agent_ruling_recorded", "agent_ruling_revised"}:
        raise AgentRulingSchemaError(
            "AGENT_RULING_EVENT_INVALID", f"unsupported revision event {expected_kind!r}"
        )
    if not RULING_ID_RE.fullmatch(ruling_id):
        raise AgentRulingSchemaError("AGENT_RULING_ID_INVALID", ruling_id)
    if not isinstance(value, Mapping):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", "ruling payload must be an object"
        )
    allowed = {
        "schema",
        "question",
        "ruling",
        "targets",
        "reversibility",
        "disposition",
        "assumptions",
        "assumptions_none",
        "authority_basis",
        "work_ref",
        "revisit_condition",
        "alternatives_considered",
        "rationale",
        "expected_consequence",
        "verification",
        "evidence_refs",
        "operation_key",
        "revision_sha256",
        "expected_revision_sha256",
        "revision_reason",
        "mcp_operation",
        "mcp_request",
    }
    _reject_unknown_keys(value, allowed, code="AGENT_RULING_PAYLOAD_INVALID")
    if value.get("schema") != AGENT_RULING_SCHEMA:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", f"schema must be {AGENT_RULING_SCHEMA!r}"
        )
    question = _one_line(value.get("question"), field="question", max_bytes=2048)
    ruling = _one_line(value.get("ruling"), field="ruling", max_bytes=MAX_RULING_TEXT_BYTES)
    targets = _normalize_targets(value.get("targets"), code="AGENT_RULING_PAYLOAD_INVALID")
    reversibility = str(value.get("reversibility") or "")
    if reversibility not in REVERSIBILITY_VALUES:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID",
            f"reversibility must be one of {sorted(REVERSIBILITY_VALUES)}",
        )
    disposition = str(value.get("disposition") or "")
    if disposition not in RULING_DISPOSITIONS:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID",
            f"disposition must be one of {sorted(RULING_DISPOSITIONS)}",
        )
    assumptions = _string_array(
        value.get("assumptions", []),
        field="assumptions",
        maximum=MAX_RULING_ASSUMPTIONS,
        item_bytes=MAX_ASSUMPTION_BYTES,
    )
    assumptions_none = value.get("assumptions_none", False)
    if not isinstance(assumptions_none, bool):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", "assumptions_none must be true or false"
        )
    if bool(assumptions) == assumptions_none:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID",
            "provide at least one assumption or set assumptions_none=true, but not both",
        )
    authority_basis = _normalize_authority_basis(value.get("authority_basis"))
    work_ref = _normalize_versioned_ref(value.get("work_ref"), field="work_ref")
    revisit_condition = ""
    if value.get("revisit_condition") not in {None, ""}:
        revisit_condition = _one_line(
            value.get("revisit_condition"),
            field="revisit_condition",
            max_bytes=2048,
        )
    if reversibility != "fully_reversible" and not revisit_condition:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID",
            "revisit_condition is required unless the ruling is fully reversible",
        )
    alternatives = _string_array(
        value.get("alternatives_considered", []),
        field="alternatives_considered",
        maximum=8,
        item_bytes=1024,
    )
    evidence_refs = _normalize_reference_array(value.get("evidence_refs", []))
    operation_key = _one_line(
        value.get("operation_key"),
        field="operation_key",
        max_bytes=128,
    )
    if not OPERATION_KEY_RE.fullmatch(operation_key):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", "operation_key has an invalid format"
        )
    result: dict[str, Any] = {
        "schema": AGENT_RULING_SCHEMA,
        "question": question,
        "ruling": ruling,
        "targets": targets,
        "reversibility": reversibility,
        "disposition": disposition,
        "assumptions": assumptions,
        "assumptions_none": assumptions_none,
        "authority_basis": authority_basis,
        "work_ref": work_ref,
        "operation_key": operation_key,
    }
    if revisit_condition:
        result["revisit_condition"] = revisit_condition
    if alternatives:
        result["alternatives_considered"] = alternatives
    for field in ("rationale", "expected_consequence", "verification"):
        if value.get(field) not in {None, ""}:
            result[field] = _one_line(
                value.get(field),
                field=field,
                max_bytes=MAX_RULING_TEXT_BYTES,
            )
    if evidence_refs:
        result["evidence_refs"] = evidence_refs
    if expected_kind == "agent_ruling_revised":
        expected_revision = str(value.get("expected_revision_sha256") or "")
        if not SHA256_RE.fullmatch(expected_revision):
            raise AgentRulingSchemaError(
                "AGENT_RULING_PAYLOAD_INVALID",
                "expected_revision_sha256 must be a lowercase SHA-256 digest",
            )
        result["expected_revision_sha256"] = expected_revision
        result["revision_reason"] = _one_line(
            value.get("revision_reason"),
            field="revision_reason",
            max_bytes=1024,
        )
    result.update(_normalize_mcp_ruling_metadata(
        value, operation_key,
        "record" if expected_kind == "agent_ruling_recorded" else "revise",
    ))
    revision = agent_ruling_revision_sha256(ruling_id, result)
    supplied_revision = str(value.get("revision_sha256") or "")
    if supplied_revision and supplied_revision != revision:
        raise AgentRulingSchemaError(
            "AGENT_RULING_REVISION_MISMATCH",
            f"supplied revision does not match {revision}",
        )
    result["revision_sha256"] = revision
    _check_json_size(
        result,
        max_bytes=MAX_RULING_PAYLOAD_BYTES,
        code="AGENT_RULING_PAYLOAD_TOO_LARGE",
    )
    return result


def normalize_agent_ruling_lifecycle_payload(
    kind: str,
    value: Any,
    *,
    ruling_id: str,
) -> dict[str, Any]:
    """Validate withdrawal, acknowledgment, and challenge payloads."""

    if kind not in AGENT_RULING_EVENT_KINDS - {
        "agent_ruling_recorded",
        "agent_ruling_revised",
    }:
        raise AgentRulingSchemaError("AGENT_RULING_EVENT_INVALID", kind)
    if not RULING_ID_RE.fullmatch(ruling_id) or not isinstance(value, Mapping):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", "lifecycle payload is invalid"
        )
    allowed = {
        "schema",
        "expected_revision_sha256",
        "reason",
        "operation_key",
        "mcp_operation",
        "mcp_request",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
    }
    _reject_unknown_keys(value, allowed, code="AGENT_RULING_PAYLOAD_INVALID")
    if value.get("schema") != AGENT_RULING_SCHEMA:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", f"schema must be {AGENT_RULING_SCHEMA!r}"
        )
    expected_revision = str(value.get("expected_revision_sha256") or "")
    if not SHA256_RE.fullmatch(expected_revision):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID",
            "expected_revision_sha256 must be a lowercase SHA-256 digest",
        )
    result = {
        "schema": AGENT_RULING_SCHEMA,
        "expected_revision_sha256": expected_revision,
        "reason": _one_line(value.get("reason"), field="reason", max_bytes=2048),
        "operation_key": _one_line(
            value.get("operation_key"),
            field="operation_key",
            max_bytes=128,
        ),
    }
    result.update(_normalize_mcp_ruling_metadata(
        value, result["operation_key"], "withdraw" if kind == "agent_ruling_withdrawn" else None,
    ))
    if not OPERATION_KEY_RE.fullmatch(result["operation_key"]):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", "operation_key has an invalid format"
        )
    if kind in {"agent_ruling_acknowledged", "agent_ruling_challenged"}:
        authority_mode = str(value.get("human_authority_mode") or "")
        authority_revision = str(value.get("human_authority_revision") or "")
        source = str(value.get("human_source") or "")
        if authority_mode not in {"legacy_participants", "explicit_human_approvers"}:
            raise AgentRulingSchemaError(
                "AGENT_RULING_HUMAN_AUTHORITY_INVALID", "human_authority_mode is invalid"
            )
        if not SHA256_RE.fullmatch(authority_revision):
            raise AgentRulingSchemaError(
                "AGENT_RULING_HUMAN_AUTHORITY_INVALID",
                "human_authority_revision is invalid",
            )
        if source not in {"workbench", "interactive_cli"}:
            raise AgentRulingSchemaError(
                "AGENT_RULING_HUMAN_AUTHORITY_INVALID", "human_source is invalid"
            )
        result.update(
            {
                "human_authority_mode": authority_mode,
                "human_authority_revision": authority_revision,
                "human_source": source,
            }
        )
    _check_json_size(
        result,
        max_bytes=MAX_RULING_PAYLOAD_BYTES,
        code="AGENT_RULING_PAYLOAD_TOO_LARGE",
    )
    return result


def validate_agent_ruling_event(kind: str, payload: Any, *, ruling_id: str) -> dict[str, Any] | None:
    """Validate one ruling-domain event and return its canonical payload."""

    if kind not in AGENT_RULING_EVENT_KINDS:
        return None
    if kind in {"agent_ruling_recorded", "agent_ruling_revised"}:
        return normalize_agent_ruling_payload(payload, ruling_id=ruling_id, expected_kind=kind)
    return normalize_agent_ruling_lifecycle_payload(kind, payload, ruling_id=ruling_id)


def agent_ruling_revision_sha256(ruling_id: str, payload: Mapping[str, Any]) -> str:
    """Return the immutable version identity for a full ruling revision."""

    material = {
        key: value
        for key, value in payload.items()
        if key
        not in {
            "operation_key",
            "revision_sha256",
            "expected_revision_sha256",
            "revision_reason",
            "mcp_operation",
            "mcp_request",
        }
    }
    return _domain_sha256(
        AGENT_RULING_SCHEMA,
        {"ruling_id": ruling_id, "content": material},
    )


def _normalize_mcp_ruling_metadata(value: Mapping[str, Any], operation_key: str,
                                   expected_action: str | None) -> dict[str, Any]:
    """Preserve a closed same-event MCP receipt without changing ruling identity."""

    present = {"mcp_operation", "mcp_request"} & set(value)
    if not present:
        return {}
    if present != {"mcp_operation", "mcp_request"}:
        raise AgentRulingSchemaError("AGENT_RULING_PAYLOAD_INVALID", "incomplete MCP receipt")
    if expected_action is None:
        raise AgentRulingSchemaError("AGENT_RULING_PAYLOAD_INVALID", "unsupported MCP receipt")
    operation = value["mcp_operation"]
    capsule = value["mcp_request"]
    fields = {"schema", "project_key", "store_id", "domain", "action", "actor",
              "actor_instance_id", "authority_sha256", "operation_key",
              "normalized_input_sha256"}
    if (not isinstance(operation, dict) or set(operation) != fields
            or operation.get("schema") != "agent-mesh.mcp-operation.v1"
            or operation.get("domain") != "ruling"
            or operation.get("action") != expected_action
            or any(not isinstance(operation.get(key), str) or not operation[key]
                   for key in fields - {"schema", "domain", "action"})
            or not SHA256_RE.fullmatch(operation["authority_sha256"])
            or not SHA256_RE.fullmatch(operation["normalized_input_sha256"])
            or not isinstance(capsule, dict) or set(capsule) != {"schema", "input"}
            or capsule.get("schema") != "agent-mesh.mcp-ruling-request.v1"
            or not isinstance(capsule.get("input"), dict)
            or capsule["input"].get("operation_key") != operation["operation_key"]
            or not OPERATION_KEY_RE.fullmatch(operation["operation_key"])
            or operation_key != "mcp-ruling-v1-" + hashlib.sha256(canonical_json({
                "store_id": operation["store_id"],
                "actor_instance_id": operation["actor_instance_id"],
                "action": operation["action"],
                "operation_key": operation["operation_key"],
            })).hexdigest()):
        raise AgentRulingSchemaError("AGENT_RULING_PAYLOAD_INVALID", "invalid MCP receipt")
    return {"mcp_operation": dict(operation), "mcp_request": dict(capsule)}


def target_identity(value: Mapping[str, Any]) -> str:
    """Return the canonical equality key used for exact target containment."""

    normalized = _normalize_target(value, code="AGENT_RULING_TARGET_INVALID")
    return canonical_json(normalized).decode("utf-8")


def utc_is_expired(value: str, *, at_utc: str) -> bool:
    expiry = _parse_utc(value, field="expires_utc", code="AGENT_RULING_SCOPE_INVALID")
    instant = _parse_utc(at_utc, field="occurred_utc", code="AGENT_RULING_EVENT_INVALID")
    return instant > expiry


def _normalize_authority_basis(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], Mapping):
        raise AgentRulingSchemaError(
            "AGENT_RULING_AUTHORITY_INVALID",
            "authority_basis must contain exactly one supported basis",
        )
    basis = value[0]
    allowed = {"kind", "request_id", "authority_revision_sha256"}
    _reject_unknown_keys(basis, allowed, code="AGENT_RULING_AUTHORITY_INVALID")
    if basis.get("kind") != "open_request_ruling_scope_v1":
        raise AgentRulingSchemaError(
            "AGENT_RULING_AUTHORITY_INVALID",
            "only open_request_ruling_scope_v1 is supported",
        )
    request_id = _one_line(basis.get("request_id"), field="request_id", max_bytes=160)
    revision = str(basis.get("authority_revision_sha256") or "")
    if not SHA256_RE.fullmatch(revision):
        raise AgentRulingSchemaError(
            "AGENT_RULING_AUTHORITY_INVALID", "authority revision is invalid"
        )
    return [
        {
            "kind": "open_request_ruling_scope_v1",
            "request_id": request_id,
            "authority_revision_sha256": revision,
        }
    ]


def _normalize_targets(value: Any, *, code: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise AgentRulingSchemaError(code, "targets must be a non-empty array")
    if len(value) > MAX_RULING_TARGETS:
        raise AgentRulingSchemaError(code, f"targets exceeds {MAX_RULING_TARGETS} items")
    normalized = [_normalize_target(item, code=code) for item in value]
    keyed = sorted(
        ((target_identity(item), item) for item in normalized),
        key=lambda pair: pair[0],
    )
    if len({key for key, _item in keyed}) != len(keyed):
        raise AgentRulingSchemaError(code, "targets must be unique")
    return [item for _key, item in keyed]


def _normalize_target(value: Any, *, code: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise AgentRulingSchemaError(code, "each target must be an object")
    kind = str(value.get("kind") or "")
    if kind == "repository_path":
        _reject_unknown_keys(value, {"kind", "path"}, code=code)
        try:
            path = normalize_candidate_path(str(value.get("path") or ""))
        except DecisionPathError as exc:
            raise AgentRulingSchemaError(code, str(exc)) from exc
        return {"kind": kind, "path": path}
    if kind == "canonical_reference":
        _reject_unknown_keys(
            value,
            {"kind", "domain", "public_id", "revision_sha256"},
            code=code,
        )
        domain = str(value.get("domain") or "")
        if domain not in CANONICAL_REFERENCE_DOMAINS:
            raise AgentRulingSchemaError(code, f"unsupported canonical domain {domain!r}")
        public_id = _one_line(value.get("public_id"), field="public_id", max_bytes=160)
        revision = str(value.get("revision_sha256") or "")
        if not SHA256_RE.fullmatch(revision):
            raise AgentRulingSchemaError(code, "canonical target revision is invalid")
        return {
            "kind": kind,
            "domain": domain,
            "public_id": public_id,
            "revision_sha256": revision,
        }
    raise AgentRulingSchemaError(code, f"unsupported target kind {kind!r}")


def _normalize_versioned_ref(value: Any, *, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID", f"{field} must be an object"
        )
    _reject_unknown_keys(
        value,
        {"kind", "domain", "public_id", "revision_sha256"},
        code="AGENT_RULING_REFERENCE_INVALID",
    )
    if value.get("kind") != "canonical_reference":
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID",
            f"{field}.kind must be 'canonical_reference'",
        )
    domain = str(value.get("domain") or "")
    if domain not in CANONICAL_REFERENCE_DOMAINS:
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID", f"{field}.domain is unsupported"
        )
    revision = str(value.get("revision_sha256") or "")
    if not SHA256_RE.fullmatch(revision):
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID", f"{field}.revision_sha256 is invalid"
        )
    return {
        "kind": "canonical_reference",
        "domain": domain,
        "public_id": _one_line(
            value.get("public_id"), field=f"{field}.public_id", max_bytes=160
        ),
        "revision_sha256": revision,
    }


def _normalize_reference_array(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID", "evidence_refs must be an array"
        )
    if len(value) > MAX_RULING_REFERENCES:
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID",
            f"evidence_refs exceeds {MAX_RULING_REFERENCES} items",
        )
    normalized = [
        _normalize_versioned_ref(item, field=f"evidence_refs[{index}]")
        for index, item in enumerate(value)
    ]
    keys = [canonical_json(item) for item in normalized]
    if len(set(keys)) != len(keys):
        raise AgentRulingSchemaError(
            "AGENT_RULING_REFERENCE_INVALID", "evidence_refs must be unique"
        )
    return [item for _key, item in sorted(zip(keys, normalized), key=lambda pair: pair[0])]


def _string_array(
    value: Any,
    *,
    field: str,
    maximum: int,
    item_bytes: int,
) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", f"{field} must contain at most {maximum} items"
        )
    result = [
        _one_line(item, field=f"{field}[{index}]", max_bytes=item_bytes)
        for index, item in enumerate(value)
    ]
    if len(set(result)) != len(result):
        raise AgentRulingSchemaError(
            "AGENT_RULING_PAYLOAD_INVALID", f"{field} must not contain duplicates"
        )
    return result


def _one_line(value: Any, *, field: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise AgentRulingSchemaError(
            "AGENT_RULING_TEXT_INVALID", f"{field} must be text"
        )
    normalized = unicodedata.normalize("NFC", value)
    if normalized != value or not normalized or normalized != normalized.strip():
        raise AgentRulingSchemaError(
            "AGENT_RULING_TEXT_INVALID",
            f"{field} must be non-empty NFC text without surrounding whitespace",
        )
    if any(unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"} for character in normalized):
        raise AgentRulingSchemaError(
            "AGENT_RULING_TEXT_INVALID", f"{field} must not contain control text"
        )
    if len(normalized.encode("utf-8")) > max_bytes:
        raise AgentRulingSchemaError(
            "AGENT_RULING_TEXT_INVALID", f"{field} exceeds {max_bytes} UTF-8 bytes"
        )
    return normalized


def _utc_text(value: Any, *, field: str, code: str) -> str:
    parsed = _parse_utc(value, field=field, code=code)
    return parsed.isoformat().replace("+00:00", "Z")


def _parse_utc(value: Any, *, field: str, code: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise AgentRulingSchemaError(code, f"{field} must be an RFC3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AgentRulingSchemaError(code, f"{field} is not a valid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != UTC.utcoffset(parsed):
        raise AgentRulingSchemaError(code, f"{field} must use UTC")
    return parsed.astimezone(UTC)


def _reject_unknown_keys(value: Mapping[str, Any], allowed: set[str], *, code: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise AgentRulingSchemaError(code, f"unknown fields: {', '.join(unknown)}")


def _check_json_size(value: Mapping[str, Any], *, max_bytes: int, code: str) -> None:
    size = len(canonical_json(dict(value)))
    if size > max_bytes:
        raise AgentRulingSchemaError(code, f"payload is {size} bytes; maximum is {max_bytes}")


def _domain_sha256(domain: str, value: Mapping[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(dict(value)))
    return digest.hexdigest()
