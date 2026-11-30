"""Closed reader contract for exact external native-attribution bindings.

The writer is deliberately source-disabled.  This module validates and reduces
the append-only event domain, but it does not turn a caller assertion into
integration or human authority.  A future activation must connect a private
append receipt to a verified runtime-handshake or authenticated Workbench
ingress before changing :data:`EXTERNAL_NATIVE_ATTRIBUTION_WRITER_ENABLED`.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.native_attribution import (
    NativeAttributionError,
    validate_native_attribution,
)

EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA = "agent-mesh.external-native-attribution.v1"
AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION = 5
EXTERNAL_NATIVE_ATTRIBUTION_WRITER_ENABLED = False
EXTERNAL_NATIVE_ATTRIBUTION_EVENT_KINDS = frozenset(
    {
        "external_native_attribution_bound",
        "external_native_attribution_corrected",
        "external_native_attribution_retired",
    }
)
EXTERNAL_NATIVE_ATTRIBUTION_SOURCE_KINDS = frozenset(
    {"external_integration", "harness_native", "manual_workbench"}
)
EXTERNAL_NATIVE_ATTRIBUTION_PROVIDER_NAMESPACES = frozenset(
    {"openai.codex-app-server.v1"}
)
EXTERNAL_NATIVE_ATTRIBUTION_REASON_CODES = frozenset(
    {
        "incorrect_native_membership",
        "incorrect_contribution",
        "authority_revoked",
        "duplicate_record",
    }
)
WORK_REVISION_DOMAIN = "agent-mesh.backlog-projection-ref.v1"
MESSAGE_REVISION_DOMAIN = "agent-mesh.message-projection-ref.v1"
DISPATCH_REVISION_DOMAIN = "agent-mesh.dispatch-projection-ref.v1"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_BINDING_ID_RE = re.compile(r"^NAB-[0-9A-HJKMNP-TV-Z]{26}$")
_INSTANCE_ID_RE = re.compile(r"^AI-\d{8}-\d{2,}$")
_INSTANCE_HANDLE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PROVIDER_NAMESPACE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$")
_OPERATION_KEY_RE = re.compile(r"^NABOP-[0-9A-HJKMNP-TV-Z]{26}$")
_EVENT_ID_RE = re.compile(r"^ev_[0-9A-HJKMNP-TV-Z]{26}$")
_STORE_ID_RE = re.compile(r"^store_[0-9A-HJKMNP-TV-Z]{26}$")
_WORK_ID_RE = re.compile(r"^BKL-[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_MESSAGE_CONTRIBUTION_RE = re.compile(
    r"^message:(?:REQ|RES)-[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"
)
_DISPATCH_CONTRIBUTION_RE = re.compile(r"^dispatch:run_[0-9A-HJKMNP-TV-Z]{26}$")
_MAX_IDENTIFIER_BYTES = 256

_BINDING_FIELDS = frozenset(
    {
        "store_id",
        "provider_namespace",
        "source_kind",
        "actor_identity",
        "work_id",
        "work_revision_sha256",
        "contribution_id",
        "contribution_revision_sha256",
        "dimensions",
        "native_attribution",
    }
)
_ACTOR_FIELDS = frozenset({"participant", "actor_instance_id", "instance_handle"})
_DIMENSION_FIELDS = frozenset(
    {
        "canonical_message_kind",
        "canonical_message_id",
        "dispatch_run_id",
        "dispatch_attempt",
        "segment_id",
    }
)
_AUTHORITY_FIELDS = {
    "trusted_integration_handshake": frozenset(
        {
            "kind",
            "actor",
            "actor_instance_id",
            "instance_handle",
            "handshake_event_id",
            "handshake_event_seq",
        }
    ),
    "authenticated_workbench": frozenset(
        {
            "kind",
            "actor",
            "workbench_authority_revision",
            "authenticated_session_revision",
        }
    ),
}


class ExternalNativeAttributionError(ValueError):
    """A closed external-attribution value is malformed or unsafe."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class ExternalNativeAttributionConflict(ExternalNativeAttributionError):
    """A candidate overlaps an existing active exact-membership claim."""

    def __init__(
        self,
        *,
        conflict_kind: str,
        binding_id: str,
        binding_revision_sha256: str,
    ) -> None:
        self.conflict_kind = conflict_kind
        self.binding_id = binding_id
        self.binding_revision_sha256 = binding_revision_sha256
        super().__init__(
            "EXTERNAL_NATIVE_ATTRIBUTION_CONFLICT",
            "candidate conflicts with an active exact-membership binding",
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "state": "conflicted",
            "code": self.code,
            "conflict_kind": self.conflict_kind,
            "active_binding_id": self.binding_id,
            "active_binding_revision_sha256": self.binding_revision_sha256,
        }


@dataclass(frozen=True)
class ExternalNativeAttributionRevision:
    binding_id: str
    revision_sha256: str
    state: str
    binding: dict[str, Any]
    authority_evidence: dict[str, Any]
    operation_key: str
    event_kind: str
    event_id: str = ""
    event_seq: int | None = None
    supersedes_revision_sha256: str | None = None
    reason: str | None = None


@dataclass
class ExternalNativeAttributionProjection:
    """Deterministic replay state, including immutable history and active claims."""

    revisions: dict[str, list[ExternalNativeAttributionRevision]] = field(
        default_factory=dict
    )
    active: dict[str, ExternalNativeAttributionRevision] = field(default_factory=dict)
    operations: dict[str, tuple[str, str, dict[str, Any]]] = field(default_factory=dict)

    def history(self, binding_id: str) -> tuple[ExternalNativeAttributionRevision, ...]:
        return tuple(self.revisions.get(binding_id, ()))

    def status(self, binding_id: str) -> str:
        history = self.revisions.get(binding_id)
        if not history:
            return "unknown"
        if binding_id in self.active:
            return "corrected" if len(history) > 1 else "active"
        return "retired"


def validate_external_native_attribution_event(
    kind: str,
    payload: object,
    *,
    binding_id: str,
) -> dict[str, Any] | None:
    """Return one canonical closed event payload, or ``None`` for other domains."""

    if kind not in EXTERNAL_NATIVE_ATTRIBUTION_EVENT_KINDS:
        return None
    if not _BINDING_ID_RE.fullmatch(str(binding_id or "")):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_ID_INVALID", "binding_id is invalid"
        )
    if not isinstance(payload, Mapping):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID", "payload must be an object"
        )
    common = {"schema", "operation_key", "authority_evidence"}
    authority = _authority_evidence(payload.get("authority_evidence"))
    if authority["kind"] == "authenticated_workbench":
        common.add("mail_schema_version")
    if kind == "external_native_attribution_bound":
        expected = common | {"binding", "binding_revision_sha256"}
    elif kind == "external_native_attribution_corrected":
        expected = common | {
            "binding",
            "binding_revision_sha256",
            "supersedes_revision_sha256",
            "reason_code",
        }
    else:
        expected = common | {
            "expected_revision_sha256",
            "retirement_revision_sha256",
            "reason_code",
        }
    if set(payload) != expected:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID",
            "payload does not use the closed event field set",
        )
    if payload.get("schema") != EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID", "schema is unsupported"
        )
    operation_key = _operation_key(payload.get("operation_key"))
    result: dict[str, Any] = {
        "schema": EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA,
        "operation_key": operation_key,
        "authority_evidence": authority,
    }
    if authority["kind"] == "authenticated_workbench":
        mail_schema_version = payload.get("mail_schema_version")
        if (
            isinstance(mail_schema_version, bool)
            or not isinstance(mail_schema_version, int)
            or mail_schema_version != AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION
        ):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID",
                "authenticated Workbench attribution requires mail_schema_version=5",
            )
        result["mail_schema_version"] = AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION
    if kind == "external_native_attribution_retired":
        expected_revision = _digest(payload.get("expected_revision_sha256"), "expected revision")
        reason = _reason_code(payload.get("reason_code"))
        result.update(
            {
                "expected_revision_sha256": expected_revision,
                "reason_code": reason,
            }
        )
        revision = _event_revision(binding_id, kind, result)
        supplied = str(payload.get("retirement_revision_sha256") or "")
        if supplied and supplied != revision:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_REVISION_MISMATCH",
                "retirement revision does not match canonical payload",
            )
        result["retirement_revision_sha256"] = revision
        return result

    binding = validate_external_native_attribution_binding(payload.get("binding"))
    actor = binding["actor_identity"]
    if authority["kind"] == "trusted_integration_handshake":
        if (
            binding["source_kind"] == "manual_workbench"
            or authority["actor"] != actor["participant"]
            or authority["actor_instance_id"] != actor["actor_instance_id"]
            or authority["instance_handle"] != actor["instance_handle"]
        ):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
                "integration authority does not match binding source and instance",
            )
    elif kind == "external_native_attribution_bound" and (
        binding["source_kind"] != "manual_workbench"
        or authority["actor"] != actor["participant"]
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "Workbench authority requires a manual Workbench binding",
        )
    result["binding"] = binding
    if kind == "external_native_attribution_corrected":
        result["supersedes_revision_sha256"] = _digest(
            payload.get("supersedes_revision_sha256"), "superseded revision"
        )
        result["reason_code"] = _reason_code(payload.get("reason_code"))
    revision = _event_revision(binding_id, kind, result)
    supplied = str(payload.get("binding_revision_sha256") or "")
    if supplied and supplied != revision:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_REVISION_MISMATCH",
            "binding revision does not match canonical payload",
        )
    result["binding_revision_sha256"] = revision
    return result


def validate_external_native_attribution_binding(value: object) -> dict[str, Any]:
    """Validate exact contribution identity plus a digest-only native envelope."""

    if not isinstance(value, Mapping) or set(value) != _BINDING_FIELDS:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "binding does not use the closed field set",
        )
    store_id = _text(value.get("store_id"), "store_id")
    if not _STORE_ID_RE.fullmatch(store_id):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "store_id is invalid"
        )
    provider_namespace = str(value.get("provider_namespace") or "")
    if (
        not _PROVIDER_NAMESPACE_RE.fullmatch(provider_namespace)
        or provider_namespace not in EXTERNAL_NATIVE_ATTRIBUTION_PROVIDER_NAMESPACES
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "provider_namespace is invalid",
        )
    source_kind = str(value.get("source_kind") or "")
    if source_kind not in EXTERNAL_NATIVE_ATTRIBUTION_SOURCE_KINDS:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "source_kind is unsupported"
        )
    actor = _actor_identity(value.get("actor_identity"))
    if source_kind == "manual_workbench" and actor["actor_instance_id"] is not None:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "manual Workbench authorship must be instance-free",
        )
    if source_kind != "manual_workbench" and actor["actor_instance_id"] is None:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "integration authorship requires an exact agent instance",
        )
    dimensions = _dimensions(value.get("dimensions"))
    try:
        native = validate_native_attribution(value.get("native_attribution"))
    except NativeAttributionError as exc:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "native_attribution is invalid",
        ) from exc
    work_id = _text(value.get("work_id"), "work_id")
    contribution_id = _text(value.get("contribution_id"), "contribution_id")
    if not _WORK_ID_RE.fullmatch(work_id):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "work_id is invalid"
        )
    if not (
        _MESSAGE_CONTRIBUTION_RE.fullmatch(contribution_id)
        or _DISPATCH_CONTRIBUTION_RE.fullmatch(contribution_id)
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "contribution_id is invalid"
        )
    return {
        "store_id": store_id,
        "provider_namespace": provider_namespace,
        "source_kind": source_kind,
        "actor_identity": actor,
        "work_id": work_id,
        "work_revision_sha256": _digest(value.get("work_revision_sha256"), "work revision"),
        "contribution_id": contribution_id,
        "contribution_revision_sha256": _digest(
            value.get("contribution_revision_sha256"), "contribution revision"
        ),
        "dimensions": dimensions,
        "native_attribution": native,
    }


def validate_external_native_attribution_references(
    conn: sqlite3.Connection,
    binding: object,
    *,
    receiving_store_id: str,
) -> dict[str, Any]:
    """Bind a candidate to current canonical work and contribution revisions."""

    normalized = validate_external_native_attribution_binding(binding)
    if normalized["store_id"] != receiving_store_id:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_STORE_MISMATCH",
            "binding store does not match the receiving canonical store",
        )
    work = conn.execute(
        "SELECT * FROM backlog_items WHERE id=?", (normalized["work_id"],)
    ).fetchone()
    if work is None or canonical_record_revision(WORK_REVISION_DOMAIN, work) != normalized[
        "work_revision_sha256"
    ]:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_WORK_REVISION_INVALID",
            "binding does not name the exact current work revision",
        )
    contribution_id = normalized["contribution_id"]
    dimensions = normalized["dimensions"]
    if contribution_id.startswith("message:"):
        message_id = contribution_id.removeprefix("message:")
        row = conn.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
        expected_kind = dimensions["canonical_message_kind"]
        projected_kind = None
        if row is not None:
            projected_kind = {
                "request": "request",
                "response": "material_response",
            }.get(str(row["kind"]))
        if (
            row is None
            or dimensions["canonical_message_id"] != message_id
            or expected_kind != projected_kind
            or dimensions["dispatch_run_id"] is not None
            or dimensions["dispatch_attempt"] is not None
            or canonical_record_revision(MESSAGE_REVISION_DOMAIN, row)
            != normalized["contribution_revision_sha256"]
        ):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_CONTRIBUTION_REVISION_INVALID",
                "binding does not name the exact canonical message revision",
            )
    else:
        run_id = contribution_id.removeprefix("dispatch:")
        row = conn.execute("SELECT * FROM dispatch_runs WHERE run_id=?", (run_id,)).fetchone()
        message_id = dimensions["canonical_message_id"]
        message_kind = dimensions["canonical_message_kind"]
        message_matches = message_id is None and message_kind is None
        if row is not None and message_id is not None:
            expected_id = (
                row["input_message_id"]
                if message_kind == "request"
                else row["output_message_id"]
            )
            message_matches = message_id == expected_id
        if (
            row is None
            or dimensions["dispatch_run_id"] != run_id
            or dimensions["dispatch_attempt"] != row["attempt_number"]
            or not message_matches
            or canonical_record_revision(DISPATCH_REVISION_DOMAIN, row)
            != normalized["contribution_revision_sha256"]
        ):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_CONTRIBUTION_REVISION_INVALID",
                "binding does not name the exact canonical dispatch revision",
            )
    return normalized


def validate_external_native_attribution_actor_context(
    conn: sqlite3.Connection,
    *,
    kind: str,
    payload: Mapping[str, Any],
    event_actor: str,
    event_actor_instance_id: str | None,
) -> None:
    """Verify persisted authority against the event envelope and identity projection.

    This is replay validation, not an authoring receipt.  In particular, it
    cannot mint an authenticated Workbench session and therefore does not make
    the disabled writer usable.
    """

    authority = payload["authority_evidence"]
    if authority["actor"] != event_actor:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "authority actor does not match the event envelope",
        )
    if authority["kind"] == "authenticated_workbench":
        if event_actor_instance_id not in {None, ""}:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
                "authenticated Workbench authority must be instance-free",
            )
        return
    instance_id = authority["actor_instance_id"]
    if event_actor_instance_id != instance_id:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "integration authority does not match the event instance",
        )
    row = conn.execute("SELECT * FROM agent_instances WHERE id=?", (instance_id,)).fetchone()
    if (
        row is None
        or str(row["participant"]) != event_actor
        or str(row["label"]) != authority["instance_handle"]
        or str(row["status"]) != "active"
        or str(row["adapter_trust"]) != "configured"
        or str(row["registration_origin"]) != "integration"
        or not str(row["last_binding_source"] or "")
        or int(row["created_event_seq"]) > int(authority["handshake_event_seq"])
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "integration handshake authority is not current canonical identity state",
        )
    handshake = conn.execute(
        "SELECT * FROM external_native_attribution_handshakes "
        "WHERE event_id=? AND instance_id=?",
        (authority["handshake_event_id"], instance_id),
    ).fetchone()
    latest = conn.execute(
        "SELECT MAX(event_seq) FROM external_native_attribution_handshakes "
        "WHERE instance_id=? AND kind='agent_instance_bound'",
        (instance_id,),
    ).fetchone()
    try:
        handshake_payload = (
            json.loads(str(handshake["payload_json"])) if handshake is not None else None
        )
    except (TypeError, ValueError):
        handshake_payload = None
    if (
        handshake is None
        or str(handshake["kind"]) != "agent_instance_bound"
        or int(handshake["event_seq"]) != int(authority["handshake_event_seq"])
        or latest is None
        or latest[0] is None
        or int(latest[0]) != int(handshake["event_seq"])
        or not isinstance(handshake_payload, dict)
        or str(handshake_payload.get("id") or "") != instance_id
        or str(handshake_payload.get("runtime_profile") or "")
        != str(row["runtime_profile"] or "")
        or str(handshake_payload.get("binding_source") or "")
        != str(row["last_binding_source"] or "")
        or str(handshake_payload.get("external_session_ref_digest") or "")
        != str(row["external_session_ref_digest"] or "")
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "integration authority does not name the exact current handshake event",
        )


def apply_external_native_attribution_event(
    projection: ExternalNativeAttributionProjection,
    *,
    kind: str,
    binding_id: str,
    payload: object,
    event_id: str = "",
    event_seq: int | None = None,
) -> ExternalNativeAttributionRevision:
    """Apply one event with retry, correction, retirement, and overlap semantics."""

    normalized = validate_external_native_attribution_event(
        kind, payload, binding_id=binding_id
    )
    if normalized is None:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_EVENT_INVALID", "event kind is unsupported"
        )
    operation_key = normalized["operation_key"]
    prior_operation = projection.operations.get(operation_key)
    operation_identity = (kind, binding_id, normalized)
    if prior_operation is not None:
        if prior_operation == operation_identity:
            history = projection.revisions.get(binding_id, ())
            return next(
                revision for revision in history if revision.operation_key == operation_key
            )
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT",
            "operation_key is already bound to a different canonical payload",
        )

    current = projection.active.get(binding_id)
    if kind == "external_native_attribution_bound":
        if projection.revisions.get(binding_id):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_EXISTS",
                "binding_id already has canonical history",
            )
        candidate_binding = normalized["binding"]
        revision_sha = normalized["binding_revision_sha256"]
        supersedes = None
        state = "active"
        reason = None
    elif kind == "external_native_attribution_corrected":
        if current is None:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_NOT_ACTIVE", "binding is not active"
            )
        supersedes = normalized["supersedes_revision_sha256"]
        if current.revision_sha256 != supersedes:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_STALE_REVISION",
                "correction does not name the exact active revision",
            )
        _require_transition_authority(normalized["authority_evidence"], current.binding)
        candidate_binding = normalized["binding"]
        revision_sha = normalized["binding_revision_sha256"]
        state = "corrected"
        reason = normalized["reason_code"]
    else:
        if current is None:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_NOT_ACTIVE", "binding is not active"
            )
        supersedes = normalized["expected_revision_sha256"]
        if current.revision_sha256 != supersedes:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_STALE_REVISION",
                "retirement does not name the exact active revision",
            )
        _require_transition_authority(normalized["authority_evidence"], current.binding)
        candidate_binding = current.binding
        revision_sha = normalized["retirement_revision_sha256"]
        state = "retired"
        reason = normalized["reason_code"]

    if kind != "external_native_attribution_retired":
        _check_active_conflicts(
            projection,
            candidate_binding,
            excluding_binding_id=binding_id if current is not None else None,
        )
    revision = ExternalNativeAttributionRevision(
        binding_id=binding_id,
        revision_sha256=revision_sha,
        state=state,
        binding=candidate_binding,
        authority_evidence=normalized["authority_evidence"],
        operation_key=operation_key,
        event_kind=kind,
        event_id=event_id,
        event_seq=event_seq,
        supersedes_revision_sha256=supersedes,
        reason=reason,
    )
    projection.revisions.setdefault(binding_id, []).append(revision)
    projection.operations[operation_key] = operation_identity
    if state == "retired":
        projection.active.pop(binding_id, None)
    else:
        projection.active[binding_id] = revision
    return revision


def reduce_external_native_attribution_events(
    events: Iterable[Mapping[str, Any]],
) -> ExternalNativeAttributionProjection:
    projection = ExternalNativeAttributionProjection()
    for event in events:
        kind = str(event.get("kind") or "")
        if kind not in EXTERNAL_NATIVE_ATTRIBUTION_EVENT_KINDS:
            continue
        apply_external_native_attribution_event(
            projection,
            kind=kind,
            binding_id=str(event.get("entity_id") or ""),
            payload=event.get("payload"),
            event_id=str(event.get("event_id") or ""),
            event_seq=(
                int(event["event_seq"]) if event.get("event_seq") is not None else None
            ),
        )
    return projection


def external_native_attribution_writer_stop() -> None:
    """Fail closed until a separately reviewed ingress-authority receipt exists."""

    raise ExternalNativeAttributionError(
        "EXTERNAL_NATIVE_ATTRIBUTION_WRITER_DISABLED",
        "external native-attribution authoring is reader-only in this release",
    )


def _check_active_conflicts(
    projection: ExternalNativeAttributionProjection,
    candidate: Mapping[str, Any],
    *,
    excluding_binding_id: str | None,
) -> None:
    native = candidate["native_attribution"]
    candidate_responses = set(native["response_ref_digests"])
    for binding_id, active in projection.active.items():
        if binding_id == excluding_binding_id:
            continue
        existing = active.binding
        if (
            existing["store_id"] != candidate["store_id"]
            or existing["provider_namespace"] != candidate["provider_namespace"]
        ):
            continue
        existing_native = existing["native_attribution"]
        existing_responses = set(existing_native["response_ref_digests"])
        same_turn = (
            existing_native["thread_ref_digest"] == native["thread_ref_digest"]
            and existing_native["turn_ref_digest"] == native["turn_ref_digest"]
        )
        conflict_kind = ""
        if same_turn and (not existing_responses or not candidate_responses):
            conflict_kind = "whole_turn_overlap"
        elif existing_responses & candidate_responses:
            conflict_kind = "response_overlap"
        if conflict_kind:
            raise ExternalNativeAttributionConflict(
                conflict_kind=conflict_kind,
                binding_id=binding_id,
                binding_revision_sha256=active.revision_sha256,
            )


def _require_transition_authority(
    authority: Mapping[str, Any], current_binding: Mapping[str, Any]
) -> None:
    if authority["kind"] == "authenticated_workbench":
        return
    actor = current_binding["actor_identity"]
    if (
        authority["actor"] != actor["participant"]
        or authority["actor_instance_id"] != actor["actor_instance_id"]
        or authority["instance_handle"] != actor["instance_handle"]
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "integration authority does not own the active binding",
        )


def _actor_identity(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _ACTOR_FIELDS:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "actor_identity does not use the closed field set",
        )
    participant = _text(value.get("participant"), "actor participant")
    instance_id = value.get("actor_instance_id")
    handle = value.get("instance_handle")
    if (instance_id is None) != (handle is None):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "actor instance identity must be wholly present or absent",
        )
    if instance_id is not None and not _INSTANCE_ID_RE.fullmatch(str(instance_id)):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "actor_instance_id is invalid"
        )
    if handle is not None and not _INSTANCE_HANDLE_RE.fullmatch(str(handle)):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "instance_handle is invalid"
        )
    return {
        "participant": participant,
        "actor_instance_id": str(instance_id) if instance_id is not None else None,
        "instance_handle": str(handle) if handle is not None else None,
    }


def _dimensions(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _DIMENSION_FIELDS:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "dimensions do not use the closed explicit-absence field set",
        )
    message_kind = value.get("canonical_message_kind")
    message_id = value.get("canonical_message_id")
    if message_kind not in {None, "request", "material_response"}:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "canonical_message_kind is unsupported",
        )
    if (message_kind is None) != (message_id is None):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID",
            "canonical message kind and ID must be present together",
        )
    if value.get("segment_id") is not None:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_SEGMENT_UNBOUND",
            "no canonical segment identity is available in this reader version",
        )
    dispatch_run_id = _optional_text(value.get("dispatch_run_id"), "dispatch_run_id")
    dispatch_attempt = value.get("dispatch_attempt")
    if dispatch_attempt is not None and (
        not isinstance(dispatch_attempt, int)
        or isinstance(dispatch_attempt, bool)
        or dispatch_attempt < 1
        or dispatch_run_id is None
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID", "dispatch_attempt is invalid"
        )
    return {
        "canonical_message_kind": message_kind,
        "canonical_message_id": (
            _text(message_id, "canonical_message_id") if message_id is not None else None
        ),
        "dispatch_run_id": dispatch_run_id,
        "dispatch_attempt": dispatch_attempt,
        "segment_id": _optional_text(value.get("segment_id"), "segment_id"),
    }


def _authority_evidence(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "authority_evidence must be an object",
        )
    kind = str(value.get("kind") or "")
    expected = _AUTHORITY_FIELDS.get(kind)
    if expected is None or set(value) != expected:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "authority_evidence does not use a supported closed field set",
        )
    actor = _text(value.get("actor"), "authority actor")
    if kind == "trusted_integration_handshake":
        instance_id = str(value.get("actor_instance_id") or "")
        handle = str(value.get("instance_handle") or "")
        event_id = str(value.get("handshake_event_id") or "")
        event_seq = value.get("handshake_event_seq")
        if (
            not _INSTANCE_ID_RE.fullmatch(instance_id)
            or not _INSTANCE_HANDLE_RE.fullmatch(handle)
            or not _EVENT_ID_RE.fullmatch(event_id)
            or not isinstance(event_seq, int)
            or isinstance(event_seq, bool)
            or event_seq < 1
        ):
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
                "integration handshake authority is incomplete",
            )
        return {
            "kind": kind,
            "actor": actor,
            "actor_instance_id": instance_id,
            "instance_handle": handle,
            "handshake_event_id": event_id,
            "handshake_event_seq": event_seq,
        }
    return {
        "kind": kind,
        "actor": actor,
        "workbench_authority_revision": _digest(
            value.get("workbench_authority_revision"), "Workbench authority revision"
        ),
        "authenticated_session_revision": _digest(
            value.get("authenticated_session_revision"), "authenticated session revision"
        ),
    }


def _event_revision(binding_id: str, kind: str, payload: Mapping[str, Any]) -> str:
    material = {
        key: value
        for key, value in payload.items()
        if key not in {"operation_key", "binding_revision_sha256", "retirement_revision_sha256"}
    }
    digest = hashlib.sha256()
    digest.update(EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA.encode("utf-8"))
    digest.update(b"\0")
    digest.update(binding_id.encode("utf-8"))
    digest.update(b"\0")
    digest.update(kind.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return digest.hexdigest()


def _digest(value: object, field_name: str) -> str:
    text = str(value or "")
    if not _SHA256_RE.fullmatch(text):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID",
            f"{field_name} must be a lowercase SHA-256 digest",
        )
    return text


def _text(value: object, field_name: str) -> str:
    text = str(value or "")
    if (
        not text
        or text != text.strip()
        or "\n" in text
        or "\r" in text
        or len(text.encode("utf-8")) > _MAX_IDENTIFIER_BYTES
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID", f"{field_name} is invalid"
        )
    return text


def _optional_text(value: object, field_name: str) -> str | None:
    if value is None:
        return None
    return _text(value, field_name)


def _operation_key(value: object) -> str:
    text = str(value or "")
    if not _OPERATION_KEY_RE.fullmatch(text):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID", "operation_key is invalid"
        )
    return text


def _reason_code(value: object) -> str:
    text = str(value or "")
    if text not in EXTERNAL_NATIVE_ATTRIBUTION_REASON_CODES:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID", "reason_code is invalid"
        )
    return text


def canonical_record_revision(domain: str, row: sqlite3.Row) -> str:
    """Return the version identity used by bindings and outcome projections."""

    material = {
        key: row[key]
        for key in row.keys()
        if key
        not in {"event_seq", "updated_utc", "policy_role", "policy_request_id"}
    }
    digest = hashlib.sha256()
    digest.update(domain.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return digest.hexdigest()
