"""Deterministic projection from events.jsonl into SQLite."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

from agent_mesh.config import (
    AgentMeshConfig,
    config_from_agent_dir,
    ensure_project_dirs,
    load_config,
)
from agent_mesh.core.external_native_attribution import (
    EXTERNAL_NATIVE_ATTRIBUTION_EVENT_KINDS,
    ExternalNativeAttributionProjection,
    ExternalNativeAttributionRevision,
    apply_external_native_attribution_event,
    validate_external_native_attribution_actor_context,
    validate_external_native_attribution_event,
)
from agent_mesh.core.agent_instances import (
    INSTANCE_ADAPTER_TRUST_SOURCES,
    INSTANCE_CONTRACT_VERSION,
    INSTANCE_EVENT_KINDS,
    INSTANCE_ID_RE,
    INSTANCE_LIFECYCLE_DISPOSITIONS,
    INSTANCE_REGISTRATION_ORIGINS,
    INSTANCE_SESSION_IDENTITY_MODES,
    INSTANCE_TERMINAL_OBSERVATION_MODES,
    INSTANCE_TERMINAL_OUTCOMES,
    MUTABLE_INSTANCE_FIELDS,
    AgentInstanceError,
    normalize_instance_label,
    normalize_new_instance_handle,
    validate_actor_shadow,
    validate_external_session_ref_digest,
)
from agent_mesh.core.agent_notifications import (
    AGENT_OUTCOME_NOTIFICATION_EVENT_KINDS,
    AGENT_OUTCOME_NOTIFICATION_RECEIPT_STATE,
    AgentNotificationError,
    build_agent_outcome_notification_delivery_digest,
    derive_agent_outcome_notification,
    validate_agent_outcome_notification_receipt_event,
)
from agent_mesh.core.agent_rulings import (
    AGENT_RULING_EVENT_KINDS,
    AGENT_RULING_SCHEMA,
    AgentRulingSchemaError,
    AgentRulingStopLine,
    normalize_request_ruling_scope,
    request_ruling_scope_revision,
    target_identity,
    utc_is_expired,
    validate_agent_ruling_event,
)
from agent_mesh.core.backlog_attention import (
    BacklogAttentionError,
    backlog_status_is_terminal,
    normalize_backlog_human_attention,
)
from agent_mesh.core.backlog_tracking import (
    BACKLOG_TRACKING_EVENT_KIND,
    BacklogTrackingError,
    normalize_backlog_tracking_payload,
    reduce_backlog_tracking,
)
from agent_mesh.core.backlog_referrals_v2 import (
    ACTION_LINK,
    BACKLOG_REFERRAL_V2_EVENT_KINDS,
    SOURCE_COMPLETION_EVENT_KIND,
    SOURCE_INTENT_EVENT_KIND,
    TARGET_CREATE_EVENT_KIND,
    BacklogReferralV2Error,
    parse_source_completion_receipt,
    parse_source_intent,
    validate_target_event_replay,
)
from agent_mesh.core.decision_schema import (
    DECISION_IN_FORCE_TIERS,
    DECISION_BODY_FORMAT_GENERATED_V1,
    DECISION_BODY_FORMAT_UNKNOWN,
    DecisionBodyIntegrityError,
    applicability_scope_for,
    decision_applicability_issues,
    decision_current_revision_events,
    decision_body_format_for_proposal,
    decision_review_progress,
    enforcement_for_tier,
    is_valid_decision_tier,
    normalize_decision_assumptions,
    normalize_decision_contract_documents,
    normalize_decision_evidence,
    normalize_decision_review_policy,
    normalize_decision_verification,
    parse_decision_contract_version,
    parse_generated_decision_body,
    read_verified_decision_body,
    safe_verification_definition_material,
    validate_decision_file_evidence_revision_reason,
)
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.decision_invariants import (
    DECISION_INVARIANT_ACTIVATION_EVENT,
    DECISION_INVARIANT_ACTIVATION_META_KEY,
    DECISION_INVARIANT_SCHEMA,
    DecisionInvariantError,
    invariant_contract_activation,
    invariant_contract_self_check,
    normalize_decision_invariants,
    normalize_invariant_activation_payload,
)
from agent_mesh.core.decision_import_triage import (
    DecisionImportTriageError,
    normalize_import_batch_id,
)
from agent_mesh.core.dispatch_schema import (
    DISPATCH_EVENT_KINDS,
    DispatchSchemaError,
    classify_review_independence,
    validate_dispatch_payload,
)
from agent_mesh.core.governing_delivery_schema import (
    GoverningDeliveryError,
    validate_governing_delivery_payload,
)
from agent_mesh.core.events import Event, require_supported_mail_schema, utc_now
from agent_mesh.core.hashing import canonical_json, hash_event_line
from agent_mesh.core.chain import verify_chain_bytes
from agent_mesh.core.human_authority import (
    has_persisted_direct_human_authority,
    is_direct_human_control_event,
)
from agent_mesh.core.human_actions import (
    ATTENTION_CODES,
    EMPTY_REVISION_SHA256,
    HUMAN_ACTION_BLOCKER_ITEM_SHAPE,
    HUMAN_ACTION_EVENT_KINDS,
    maintenance_clarification_suffix,
    maintenance_role_eligibility,
    HUMAN_ACTION_SCHEMA,
    HUMAN_ACTION_SCHEMA_V2,
    HUMAN_ACTION_SCHEMA_V3,
    HUMAN_ACTION_RESPONSE_SCHEMA_V3,
    HumanActionSchemaError,
    HumanActionStopLine,
    human_action_curation_revision_sha256,
    normalize_human_action_delegation,
    validate_human_action_event,
)
from agent_mesh.core.handoff import (
    HANDOFF_CONTENT_FIELDS,
    HANDOFF_CONTEXT_FIELDS,
    HANDOFF_EVENT_KINDS,
    HandoffSchemaError,
    HandoffStopLine,
    handoff_authored_sha256,
    validate_handoff_event,
)
from agent_mesh.core.provenance import (
    body_authority_for_payload,
    body_fidelity_for_payload,
    confidence_value,
    validate_event_provenance,
)
from agent_mesh.core.request_lifecycle import validate_request_hygiene_payload
from agent_mesh.core.workflow_origin import (
    ProjectedWorkflowOrigin,
    project_workflow_origin,
)
from agent_mesh.store.sqlite import (
    ALL_TABLES,
    connect,
    get_meta,
    get_last_event_seq,
    initialize_schema,
    json_dumps,
    json_loads,
    reset_schema,
    resolve_agent_instance,
    resolve_decision,
    set_last_event_seq,
    set_meta,
)
from agent_mesh.store.governing_delivery import (
    GoverningDeliveryReplayError,
    project_governing_delivery_evidence,
)

# Bump this whenever replay semantics change in a way that requires existing
# SQLite projections to be regenerated. Event-log equality alone cannot detect
# a package upgrade that changes how historical events are interpreted.
PROJECTION_VERSION = "41"
_TRACE_HUMAN_RESPONSE_REBUILD: ContextVar[bool] = ContextVar(
    "agent_mesh_human_response_rebuild_trace", default=False
)

DECISION_PARENT_MISSING = "DECISION_PARENT_MISSING"
DECISION_SUPERSEDE_TARGET_INVALID = "DECISION_SUPERSEDE_TARGET_INVALID"
DECISION_SUPERSEDE_CYCLE = "DECISION_SUPERSEDE_CYCLE"
DECISION_HUMAN_ID_COLLISION = "DECISION_HUMAN_ID_COLLISION"
DECISION_ALIAS_FORK = "DECISION_ALIAS_FORK"
DECISION_IDENTITY_MISMATCH = "DECISION_IDENTITY_MISMATCH"
DECISION_TRANSITION_INVALID = "DECISION_TRANSITION_INVALID"
DECISION_METADATA_INVALID = "DECISION_METADATA_INVALID"
DECISION_BODY_PROJECTION_DIVERGENCE = "DECISION_BODY_PROJECTION_DIVERGENCE"

BACKLOG_ID_COLLISION = "BACKLOG_ID_COLLISION"
BACKLOG_ITEM_MISSING = "BACKLOG_ITEM_MISSING"

DECISION_STOP_LINE_CODES = {
    DECISION_PARENT_MISSING,
    DECISION_SUPERSEDE_TARGET_INVALID,
    DECISION_SUPERSEDE_CYCLE,
    DECISION_HUMAN_ID_COLLISION,
    DECISION_ALIAS_FORK,
    DECISION_IDENTITY_MISMATCH,
    DECISION_TRANSITION_INVALID,
    DECISION_METADATA_INVALID,
}

DECISION_TERMINAL_STATUSES = frozenset({"superseded", "retired", "rejected"})
DECISION_MUTATING_EVENT_KINDS = frozenset(
    {
        "decision_accepted",
        "decision_superseded",
        "decision_retired",
        "decision_rejected",
        "decision_metadata_updated",
    }
)

DISPATCH_BODY_LEAK = "DISPATCH_BODY_LEAK"
DISPATCH_LEASE_DUPLICATE = "DISPATCH_LEASE_DUPLICATE"
DISPATCH_LEASE_UNKNOWN_RUN = "DISPATCH_LEASE_UNKNOWN_RUN"
DISPATCH_LEASE_RELEASE_INVALID = "DISPATCH_LEASE_RELEASE_INVALID"
DISPATCH_RUN_UNKNOWN_MESSAGE = "DISPATCH_RUN_UNKNOWN_MESSAGE"
DISPATCH_RUN_WITHOUT_LEASE = "DISPATCH_RUN_WITHOUT_LEASE"
DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE = "DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE"
DISPATCH_SUPERSEDE_INVALID = "DISPATCH_SUPERSEDE_INVALID"
DISPATCH_OUTPUT_MESSAGE_INVALID = "DISPATCH_OUTPUT_MESSAGE_INVALID"
DISPATCH_OUTPUT_THREAD_MISMATCH = "DISPATCH_OUTPUT_THREAD_MISMATCH"
DISPATCH_OUTPUT_INSTANCE_MISMATCH = "DISPATCH_OUTPUT_INSTANCE_MISMATCH"
DISPATCH_OUTPUT_ORDER_INVALID = "DISPATCH_OUTPUT_ORDER_INVALID"
DISPATCH_RESPONSE_RUN_INVALID = "DISPATCH_RESPONSE_RUN_INVALID"
DISPATCH_RESPONSE_INSTANCE_MISMATCH = "DISPATCH_RESPONSE_INSTANCE_MISMATCH"
DISPATCH_RESPONSE_ORDER_INVALID = "DISPATCH_RESPONSE_ORDER_INVALID"

DISPATCH_STOP_LINE_CODES = {
    DISPATCH_BODY_LEAK,
    DISPATCH_LEASE_DUPLICATE,
    DISPATCH_LEASE_UNKNOWN_RUN,
    DISPATCH_LEASE_RELEASE_INVALID,
    DISPATCH_RUN_UNKNOWN_MESSAGE,
    DISPATCH_RUN_WITHOUT_LEASE,
    DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE,
    DISPATCH_SUPERSEDE_INVALID,
    DISPATCH_OUTPUT_MESSAGE_INVALID,
    DISPATCH_OUTPUT_THREAD_MISMATCH,
    DISPATCH_OUTPUT_INSTANCE_MISMATCH,
    DISPATCH_OUTPUT_ORDER_INVALID,
    DISPATCH_RESPONSE_RUN_INVALID,
    DISPATCH_RESPONSE_INSTANCE_MISMATCH,
    DISPATCH_RESPONSE_ORDER_INVALID,
}

# Hierarchical decisions use numbered S/B slices (D038-S1, D067-B2).
# Existing projects also use single-letter variant gates (D076-B, D076-E).
DECISION_SUFFIX_PATTERN = r"(?:[SB]\d+|[A-Z])"
DECISION_ID_RE = re.compile(rf"^D(\d+)(?:-({DECISION_SUFFIX_PATTERN}))?$")
SECTION_REF_RE = re.compile(rf"^D(\d+)(?:-{DECISION_SUFFIX_PATTERN})?-§(.+)$")

DECISION_EVENT_KINDS = {
    "decision_proposed",
    "decision_accepted",
    "decision_revisited",
    "decision_superseded",
    "decision_retired",
    "decision_rejected",
    "decision_metadata_updated",
    "decision_assumption_violated",
    "decision_check_failed",
    "decision_drift_detected",
    "decision_verification_recorded",
    DECISION_INVARIANT_ACTIVATION_EVENT,
}


class DecisionStopLine(RuntimeError):
    """Raised when a decision event violates a v1.1 STOP-LINE."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class BacklogStopLine(RuntimeError):
    """Raised when a create-only or update-only backlog write is invalid."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class AgentInstanceStopLine(RuntimeError):
    """Raised when replay encounters invalid instance lifecycle or attribution."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def validate_backlog_write(conn: sqlite3.Connection, item_id: str, intent: str) -> None:
    """Validate explicit backlog create/update intent against the projection."""
    if intent not in {"create", "update", "upsert"}:
        raise ValueError(f"invalid backlog write_intent: {intent}")
    if intent == "upsert":
        return
    existing = conn.execute(
        "SELECT 1 FROM backlog_items WHERE id=?",
        (item_id,),
    ).fetchone()
    if intent == "create" and existing is not None:
        raise BacklogStopLine(BACKLOG_ID_COLLISION, item_id)
    if intent == "update" and existing is None:
        raise BacklogStopLine(BACKLOG_ITEM_MISSING, item_id)


def validate_decision_proposal_identity(
    conn: sqlite3.Connection,
    human_id: str,
    *,
    dec_ulid: str | None = None,
    aliases: Iterable[str] = (),
) -> None:
    """Validate a proposed decision ID against the current projection.

    Semantic decision writers call this while holding the mesh write lock and
    before writing a body or appending an event. Replay uses the same check so
    live writes and historical projection enforce one collision rule.
    """
    if not DECISION_ID_RE.fullmatch(human_id):
        raise ValueError(f"invalid decision human_id: {human_id}")
    existing = resolve_decision(conn, human_id)
    if existing is not None:
        raise DecisionStopLine(DECISION_HUMAN_ID_COLLISION, human_id)
    if dec_ulid is not None:
        existing_entity = conn.execute(
            "SELECT human_id FROM decisions WHERE dec_ulid=?",
            (dec_ulid,),
        ).fetchone()
        if existing_entity is not None:
            raise DecisionStopLine(
                DECISION_HUMAN_ID_COLLISION,
                f"{human_id} reuses {dec_ulid}",
            )
    for alias in aliases:
        existing_alias = conn.execute(
            "SELECT dec_ulid FROM decision_aliases WHERE human_id=?",
            (alias,),
        ).fetchone()
        if existing_alias is not None:
            raise DecisionStopLine(DECISION_ALIAS_FORK, alias)


def _decision_contract_version(payload: dict[str, Any]) -> int:
    try:
        return parse_decision_contract_version(payload.get("decision_contract_version"))
    except ValueError as exc:
        raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc


_V8_PROPOSAL_FIELDS = frozenset(
    {
        "decision_contract_version",
        "contract_documents",
        "human_id",
        "aliases",
        "title",
        "tier",
        "applicability_scope",
        "context",
        "decision",
        "rejected_alternatives",
        "consequences",
        "affected_code_globs",
        "exemptions",
        "generated_artifact_paths",
        "assumptions",
        "invariants",
        "evidence",
        "supersedes",
        "owner",
        "review_policy",
        "required_checks",
        "verification",
        "tags",
        "body_sha",
        "body_path",
        "body_bytes",
        "body_format",
        "import_batch_id",
        "legacy_markdown_body",
        "legacy_body_source",
        "enforcement_mode",
        "write_operation",
    }
)
_V8_UPDATE_PAYLOAD_FIELDS = frozenset(
    {
        "decision_contract_version",
        "decision_id",
        "reason",
        "change_kind",
        "fields_changed",
        "write_operation",
    }
)
_V8_UPDATE_FIELDS = frozenset(
    {
        "human_id",
        "title",
        "tier",
        "applicability_scope",
        "owner",
        "context",
        "decision",
        "body_sha",
        "body_path",
        "body_bytes",
        "body_format",
        "affected_code_globs",
        "exemptions",
        "generated_artifact_paths",
        "required_checks",
        "verification",
        "tags",
        "assumptions",
        "evidence",
        "review_policy",
        "invariants",
        "contract_documents",
        "status",
        "rejected_alternatives",
        "consequences",
    }
)
_V8_ACCEPTANCE_FIELDS = frozenset(
    {
        "decision_contract_version",
        "decision_id",
        "accepted_by",
        "notes",
        "approval_source",
        "approved_utc",
        "approved_body_sha",
        "approved_revision_sha",
        "approval_authority_mode",
        "approval_authority_revision",
        "review_gate",
        "workbench_command",
    }
)


def _reject_unknown_v8_fields(values: Mapping[str, Any], allowed: frozenset[str]) -> None:
    unknown = sorted(set(values) - allowed)
    if unknown:
        raise DecisionStopLine(
            DECISION_METADATA_INVALID, "unknown V8 fields: " + ", ".join(unknown)
        )


def _validate_v5_string_arrays(
    values: dict[str, Any],
    *,
    required: bool,
) -> None:
    for field_name in (
        "affected_code_globs",
        "exemptions",
        "generated_artifact_paths",
        "required_checks",
        "tags",
    ):
        if field_name not in values:
            if required:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID, f"{field_name} must be a string array"
                )
            continue
        value = values[field_name]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID, f"{field_name} must be a string array"
            )
    if "verification" not in values:
        if required:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID, "verification must be an object array"
            )
    else:
        verification = values["verification"]
        if not isinstance(verification, list) or not all(
            isinstance(item, dict) for item in verification
        ):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID, "verification must be an object array"
            )


def validate_decision_event(
    conn: sqlite3.Connection,
    *,
    kind: str,
    entity_id: str,
    thread_id: str,
    actor: str,
    occurred_utc: str,
    payload: dict[str, Any],
    participants: Iterable[str] | None = None,
    approval_authority_mode: str | None = None,
    approval_authority_revision: str | None = None,
) -> str:
    """Validate one decision event against the current projection.

    Durable append calls this before journaling; replay calls the same validator
    before projection so the store remains a defense-in-depth boundary.
    """

    if kind not in DECISION_EVENT_KINDS:
        raise ValueError(f"not a decision lifecycle event: {kind}")
    if kind == DECISION_INVARIANT_ACTIVATION_EVENT:
        try:
            activation = normalize_invariant_activation_payload(payload)
        except DecisionInvariantError as exc:
            raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        if entity_id != DECISION_INVARIANT_SCHEMA or thread_id != DECISION_INVARIANT_SCHEMA:
            raise DecisionStopLine(
                DECISION_IDENTITY_MISMATCH,
                "invariant activation must use the invariant schema as entity and thread",
            )
        if activation["activated_by"] != actor or activation["activated_utc"] != occurred_utc:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "invariant activation actor and timestamp must match the event envelope",
            )
        if participants is not None and actor not in set(participants):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                f"invariant activation actor {actor!r} is not direct human authority",
            )
        if (
            participants is not None
            and activation["contract_check_sha256"] != invariant_contract_self_check()
        ):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "invariant activation does not bind the installed contract self-check",
            )
        if invariant_contract_activation(conn) is not None:
            raise DecisionStopLine(
                DECISION_TRANSITION_INVALID, "decision invariant V1 is already activated"
            )
        return DECISION_INVARIANT_SCHEMA
    if kind == "decision_proposed":
        contract_version = _decision_contract_version(payload)
        if contract_version == 8:
            _reject_unknown_v8_fields(payload, _V8_PROPOSAL_FIELDS)
            if "contract_documents" not in payload:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "contract_documents is required for agent-mesh.decision.v8",
                )
            try:
                normalize_decision_contract_documents(payload["contract_documents"])
            except ValueError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        elif "contract_documents" in payload:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "contract_documents requires agent-mesh.decision.v8",
            )
        human_id = str(payload.get("human_id") or "")
        if entity_id != thread_id or not entity_id.startswith("dec_"):
            raise DecisionStopLine(
                DECISION_IDENTITY_MISMATCH,
                f"{kind} requires matching canonical dec_ entity_id and thread_id",
            )
        raw_aliases = payload.get("aliases", [])
        if not isinstance(raw_aliases, list) or not all(
            isinstance(alias, str) for alias in raw_aliases
        ):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID, "decision aliases must be a string array"
            )
        aliases = tuple(raw_aliases)
        invalid_alias = next(
            (alias for alias in aliases if not DECISION_ID_RE.fullmatch(alias)),
            None,
        )
        if invalid_alias is not None:
            raise DecisionStopLine(DECISION_METADATA_INVALID, f"invalid alias: {invalid_alias}")
        if human_id in aliases or len(set(aliases)) != len(aliases):
            raise DecisionStopLine(
                DECISION_ALIAS_FORK, f"aliases for {human_id} must be unique and non-primary"
            )
        try:
            validate_decision_proposal_identity(
                conn,
                human_id,
                dec_ulid=entity_id,
                aliases=aliases,
            )
        except ValueError as exc:
            raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        supersedes = payload.get("supersedes")
        if supersedes:
            predecessor = resolve_decision(conn, str(supersedes))
            if predecessor is None:
                raise DecisionStopLine(DECISION_SUPERSEDE_TARGET_INVALID, str(supersedes))
            _ensure_supersede_target_valid(conn, predecessor)
            _ensure_no_supersede_cycle(conn, predecessor, entity_id)
        if contract_version >= 5:
            _validate_v5_string_arrays(payload, required=True)
            for field_name in ("assumptions", "evidence", "review_policy"):
                if field_name not in payload:
                    raise DecisionStopLine(
                        DECISION_METADATA_INVALID,
                        f"{field_name} is required for decision_contract_version=5",
                    )
            try:
                normalize_decision_assumptions(payload.get("assumptions", []))
                normalize_decision_evidence(
                    payload.get("evidence", {}),
                    allow_extensions=participants is None,
                    require_bound_file_evidence=_decision_contract_version(payload) >= 7,
                )
                normalize_decision_review_policy(
                    payload.get("review_policy", {}),
                    participants=participants,
                    allow_extensions=participants is None,
                )
            except ValueError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
            issues = decision_applicability_issues(
                applicability_scope=payload.get("applicability_scope"),
                tier=str(payload.get("tier") or ""),
                affected_code_globs=payload.get("affected_code_globs", []),
                exemptions=payload.get("exemptions", []),
                generated_artifact_paths=payload.get("generated_artifact_paths", []),
            )
            if issues:
                raise DecisionStopLine(DECISION_METADATA_INVALID, "; ".join(issues))
        if contract_version >= 6:
            if "invariants" not in payload:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "invariants is required for decision_contract_version=6",
                )
            try:
                normalize_decision_invariants(payload.get("invariants", []))
            except DecisionInvariantError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        if "import_batch_id" in payload and _decision_contract_version(payload) >= 5:
            try:
                normalize_import_batch_id(payload.get("import_batch_id"))
            except DecisionImportTriageError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        return entity_id

    dec_ulid = resolve_decision(conn, entity_id)
    payload_identifier = str(payload.get("decision_id") or "")
    payload_dec_ulid = resolve_decision(conn, payload_identifier)
    if dec_ulid is None or payload_dec_ulid is None:
        raise DecisionStopLine(DECISION_PARENT_MISSING, entity_id or payload_identifier)
    if entity_id != dec_ulid or thread_id != dec_ulid or payload_dec_ulid != dec_ulid:
        raise DecisionStopLine(
            DECISION_IDENTITY_MISMATCH,
            f"{kind} must use {dec_ulid} for entity_id, thread_id, and decision_id",
        )

    row = conn.execute(
        "SELECT dec_ulid, human_id, title, status, tier, contract_version, "
        "applicability_scope, owner, body_sha, meta_json "
        "FROM decisions WHERE dec_ulid=?",
        (dec_ulid,),
    ).fetchone()
    if row is None:
        raise DecisionStopLine(DECISION_PARENT_MISSING, dec_ulid)
    status = str(row["status"])
    event_contract_version = _decision_contract_version(payload)
    current_contract_version = int(row["contract_version"] or 0)
    if event_contract_version == 8:
        if kind == "decision_accepted":
            _reject_unknown_v8_fields(payload, _V8_ACCEPTANCE_FIELDS)
        elif kind not in {"decision_metadata_updated"}:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                f"agent-mesh.decision.v8 is unsupported for {kind}",
            )
    if kind in {"decision_accepted", "decision_metadata_updated"}:
        if current_contract_version == 8 and event_contract_version != 8:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "agent-mesh.decision.v8 is required for this decision revision",
            )
    if status in DECISION_TERMINAL_STATUSES and kind in DECISION_MUTATING_EVENT_KINDS:
        raise DecisionStopLine(
            DECISION_TRANSITION_INVALID, f"{kind} cannot mutate {dec_ulid} while {status}"
        )

    if kind == "decision_accepted":
        contract_version = event_contract_version
        if int(row["contract_version"] or 0) >= 5 and contract_version < 5:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "decision_contract_version=5 is required to accept this decision revision",
            )
        if int(row["contract_version"] or 0) >= 6 and contract_version < 6:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "decision_contract_version=6 is required to accept this decision revision",
            )
        if int(row["contract_version"] or 0) >= 7 and contract_version < 7:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "decision_contract_version=7 is required to accept this decision revision",
            )
        if contract_version >= 5:
            accepted_by = str(payload.get("accepted_by") or "").strip()
            notes = str(payload.get("notes") or "").strip()
            approval_source = str(payload.get("approval_source") or "")
            approved_utc = str(payload.get("approved_utc") or "")
            approved_body_sha = str(payload.get("approved_body_sha") or "")
            approved_revision_sha = str(payload.get("approved_revision_sha") or "")
            recorded_authority_mode = str(payload.get("approval_authority_mode") or "")
            recorded_authority_revision = str(payload.get("approval_authority_revision") or "")
            current_revision_sha = decision_revision_sha_from_projection(conn, row)
            if not accepted_by or accepted_by != actor:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "accepted_by must match the decision_accepted event actor",
                )
            if not notes:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID, "decision acceptance notes must not be empty"
                )
            if approval_source not in {"workbench", "interactive_cli"}:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approval_source must be workbench or interactive_cli",
                )
            if not approved_utc or approved_utc != occurred_utc:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approved_utc must match the decision_accepted event timestamp",
                )
            if approved_body_sha != str(row["body_sha"]):
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approved_body_sha does not match the current decision body",
                )
            if bool(recorded_authority_mode) != bool(recorded_authority_revision):
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approval authority mode and revision must be recorded together",
                )
            if recorded_authority_mode and recorded_authority_mode not in {
                "legacy_participants",
                "explicit_human_approvers",
            }:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approval_authority_mode is invalid",
                )
            if recorded_authority_revision and not re.fullmatch(
                r"[0-9a-f]{64}", recorded_authority_revision
            ):
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approval_authority_revision must be a SHA-256 digest",
                )
            if approval_authority_mode is not None:
                if not recorded_authority_mode or not recorded_authority_revision:
                    raise DecisionStopLine(
                        DECISION_METADATA_INVALID,
                        "new acceptance must bind its approval authority",
                    )
                if (
                    recorded_authority_mode != approval_authority_mode
                    or recorded_authority_revision != approval_authority_revision
                ):
                    raise DecisionStopLine(
                        DECISION_METADATA_INVALID,
                        "approval authority binding does not match current configuration",
                    )
            legacy_revision_sha = ""
            if participants is None and current_contract_version < 8:
                legacy_revision_sha = decision_revision_sha_from_projection(
                    conn,
                    row,
                    include_authored_review_metadata=False,
                )
            legacy_matches = participants is None and approved_revision_sha == legacy_revision_sha
            if approved_revision_sha != current_revision_sha and not legacy_matches:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "approved_revision_sha does not match the current decision revision",
                )
            raw_meta = json_loads(row["meta_json"], {})
            if not isinstance(raw_meta, dict):
                raw_meta = {}
            try:
                review_policy = normalize_decision_review_policy(
                    raw_meta.get("review_policy", {}),
                    participants=participants,
                    allow_extensions=participants is None,
                )
            except ValueError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
            required_reviewers = review_policy.get("required_reviewers", [])
            if not legacy_matches and required_reviewers and accepted_by not in required_reviewers:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    f"accepted_by {accepted_by!r} is not a required reviewer",
                )
            if not legacy_matches and any(
                isinstance(item, dict)
                and item.get("kind") == "decision_accepted"
                and isinstance(item.get("payload"), dict)
                and item["payload"].get("accepted_by") == accepted_by
                and item["payload"].get("approved_revision_sha") == approved_revision_sha
                for item in decision_current_revision_events(raw_meta)
            ):
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    f"reviewer {accepted_by!r} already approved this revision",
                )
        if invariant_contract_activation(conn) is not None and str(row["tier"]) in {
            "production_invariant",
            "compliance_security",
        }:
            invariant_count = conn.execute(
                "SELECT COUNT(*) AS count FROM decision_invariants WHERE dec_ulid=?",
                (dec_ulid,),
            ).fetchone()
            if invariant_count is None or int(invariant_count["count"] or 0) < 1:
                raise DecisionStopLine(
                    DECISION_METADATA_INVALID,
                    "post-activation production_invariant and compliance_security approvals "
                    "require at least one structured invariant",
                )
        if status != "proposed":
            raise DecisionStopLine(
                DECISION_TRANSITION_INVALID, f"cannot accept {dec_ulid} while {status}"
            )
    if kind == "decision_rejected" and _decision_contract_version(payload) >= 5:
        rejected_by = str(payload.get("rejected_by") or "").strip()
        reason = str(payload.get("reason") or "").strip()
        rejection_source = str(payload.get("rejection_source") or "")
        rejected_utc = str(payload.get("rejected_utc") or "")
        rejected_body_sha = str(payload.get("rejected_body_sha") or "")
        rejected_revision_sha = str(payload.get("rejected_revision_sha") or "")
        recorded_authority_mode = str(payload.get("rejection_authority_mode") or "")
        recorded_authority_revision = str(payload.get("rejection_authority_revision") or "")
        current_revision_sha = decision_revision_sha_from_projection(conn, row)
        if not rejected_by or rejected_by != actor:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejected_by must match the decision_rejected event actor",
            )
        if participants is not None and rejected_by not in set(participants):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                f"rejected_by {rejected_by!r} is not in the direct-human authority",
            )
        if not reason:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID, "decision rejection reason must not be empty"
            )
        if rejection_source != "workbench":
            raise DecisionStopLine(DECISION_METADATA_INVALID, "rejection_source must be workbench")
        if not rejected_utc or rejected_utc != occurred_utc:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejected_utc must match the decision_rejected event timestamp",
            )
        if rejected_body_sha != str(row["body_sha"]):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejected_body_sha does not match the current decision body",
            )
        if rejected_revision_sha != current_revision_sha:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejected_revision_sha does not match the current decision revision",
            )
        if recorded_authority_mode not in {
            "legacy_participants",
            "explicit_human_approvers",
        }:
            raise DecisionStopLine(DECISION_METADATA_INVALID, "rejection authority mode is invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", recorded_authority_revision):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejection authority revision must be a SHA-256 digest",
            )
        if approval_authority_mode is not None and (
            recorded_authority_mode != approval_authority_mode
            or recorded_authority_revision != approval_authority_revision
        ):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "rejection authority binding does not match current configuration",
            )
    if kind == "decision_superseded":
        successor = resolve_decision(conn, str(payload.get("superseded_by") or ""))
        if successor is None:
            raise DecisionStopLine(
                DECISION_SUPERSEDE_TARGET_INVALID, str(payload.get("superseded_by") or "")
            )
        _ensure_supersede_target_valid(conn, successor)
        _ensure_no_supersede_cycle(conn, dec_ulid, successor)
        if status not in {"accepted", "in_force"}:
            raise DecisionStopLine(
                DECISION_TRANSITION_INVALID, f"cannot supersede {dec_ulid} while {status}"
            )
    elif kind == "decision_retired" and status not in {"accepted", "in_force"}:
        raise DecisionStopLine(
            DECISION_TRANSITION_INVALID, f"cannot retire {dec_ulid} while {status}"
        )
    elif kind == "decision_rejected" and status != "proposed":
        raise DecisionStopLine(
            DECISION_TRANSITION_INVALID, f"cannot reject {dec_ulid} while {status}"
        )
    elif kind == "decision_revisited":
        new_id = payload.get("new_decision_id")
        if new_id and resolve_decision(conn, str(new_id)) is None:
            raise DecisionStopLine(DECISION_PARENT_MISSING, str(new_id))
    elif kind == "decision_metadata_updated":
        _validate_decision_metadata_update(conn, dec_ulid, row, payload, participants=participants)
    elif kind == "decision_verification_recorded":
        outcome = str(payload.get("outcome") or "")
        if outcome not in {"pass", "fail"}:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                f"invalid decision verification outcome: {outcome}",
            )
    return dec_ulid


def _validate_decision_metadata_update(
    conn: sqlite3.Connection,
    dec_ulid: str,
    row: sqlite3.Row,
    payload: dict[str, Any],
    *,
    participants: Iterable[str] | None = None,
) -> None:
    contract_version = _decision_contract_version(payload)
    if contract_version == 8:
        _reject_unknown_v8_fields(payload, _V8_UPDATE_PAYLOAD_FIELDS)
    fields = payload.get("fields_changed")
    if not isinstance(fields, dict) or not fields:
        raise DecisionStopLine(
            DECISION_METADATA_INVALID, "fields_changed must be a non-empty object"
        )
    malformed = next(
        (
            field_name
            for field_name, old_new in fields.items()
            if not isinstance(old_new, list) or len(old_new) != 2
        ),
        None,
    )
    if malformed is not None:
        raise DecisionStopLine(
            DECISION_METADATA_INVALID, f"{malformed} must contain [old, new] values"
        )
    if contract_version == 8:
        _reject_unknown_v8_fields(fields, _V8_UPDATE_FIELDS)
        current_version = int(row["contract_version"] or 0)
        if current_version < 8 and "contract_documents" not in fields:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "upgrading to agent-mesh.decision.v8 requires contract_documents",
            )
        if "contract_documents" in fields:
            try:
                normalize_decision_contract_documents(fields["contract_documents"][1])
            except ValueError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
    elif "contract_documents" in fields:
        raise DecisionStopLine(
            DECISION_METADATA_INVALID,
            "contract_documents requires agent-mesh.decision.v8",
        )

    status = str(row["status"])
    status_change = fields.get("status")
    if status_change is not None:
        old_status, new_status = (str(status_change[0]), str(status_change[1]))
        allowed = {
            ("accepted", "in_force"),
            ("accepted", "proposed"),
            ("in_force", "proposed"),
        }
        if old_status != status or (old_status, new_status) not in allowed:
            raise DecisionStopLine(
                DECISION_TRANSITION_INVALID,
                f"invalid metadata status transition {old_status}->{new_status} from {status}",
            )
    if status in {"accepted", "in_force"} and set(fields) != {"status"}:
        if not isinstance(status_change, list) or str(status_change[1]) != "proposed":
            raise DecisionStopLine(
                DECISION_TRANSITION_INVALID,
                f"editing {dec_ulid} while {status} must return it to proposed",
            )
    if status == "proposed" and status_change is not None:
        raise DecisionStopLine(
            DECISION_TRANSITION_INVALID,
            "proposed decision metadata cannot set lifecycle status directly",
        )

    human_id_change = fields.get("human_id")
    if human_id_change is not None:
        old_human_id, new_human_id = map(str, human_id_change)
        if old_human_id != str(row["human_id"]) or not DECISION_ID_RE.fullmatch(new_human_id):
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                f"invalid human_id change {old_human_id}->{new_human_id}",
            )
        existing = resolve_decision(conn, new_human_id)
        if existing is not None and existing != dec_ulid:
            raise DecisionStopLine(DECISION_ALIAS_FORK, new_human_id)

    tier_change = fields.get("tier")
    if tier_change is not None and not str(tier_change[1]).strip():
        raise DecisionStopLine(DECISION_METADATA_INVALID, "tier must not be empty")

    if contract_version >= 5:
        changed_values = {
            field_name: old_new[1]
            for field_name, old_new in fields.items()
            if isinstance(old_new, list) and len(old_new) == 2
        }
        _validate_v5_string_arrays(changed_values, required=False)
        try:
            if "assumptions" in changed_values:
                normalize_decision_assumptions(changed_values["assumptions"])
            if "evidence" in changed_values:
                normalize_decision_evidence(
                    changed_values["evidence"],
                    allow_extensions=participants is None,
                    require_bound_file_evidence=_decision_contract_version(payload) >= 7,
                )
            if "review_policy" in changed_values:
                normalize_decision_review_policy(
                    changed_values["review_policy"],
                    participants=participants,
                    allow_extensions=participants is None,
                )
        except ValueError as exc:
            raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        affected = [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='affected' ORDER BY pattern",
                (dec_ulid,),
            )
        ]
        if "affected_code_globs" in fields:
            raw_affected = fields["affected_code_globs"][1]
            affected = list(raw_affected) if isinstance(raw_affected, list) else []
        meta = json_loads(row["meta_json"], {})
        if not isinstance(meta, dict):
            meta = {}
        exemptions = meta.get("exemptions", [])
        generated = meta.get("generated_artifact_paths", [])
        if "exemptions" in fields:
            exemptions = fields["exemptions"][1]
        if "generated_artifact_paths" in fields:
            generated = fields["generated_artifact_paths"][1]
        scope = (
            fields["applicability_scope"][1]
            if "applicability_scope" in fields
            else row["applicability_scope"]
        )
        tier = fields["tier"][1] if "tier" in fields else row["tier"]
        issues = decision_applicability_issues(
            applicability_scope=scope,
            tier=str(tier),
            affected_code_globs=affected,
            exemptions=exemptions if isinstance(exemptions, list) else [],
            generated_artifact_paths=generated if isinstance(generated, list) else [],
        )
        if issues:
            raise DecisionStopLine(DECISION_METADATA_INVALID, "; ".join(issues))
        if _decision_contract_version(payload) >= 7:
            current_evidence: dict[str, list[str]] = {}
            for item in conn.execute(
                "SELECT evidence_kind, ref_value FROM decision_evidence "
                "WHERE dec_ulid=? ORDER BY evidence_kind, ref_value",
                (dec_ulid,),
            ):
                current_evidence.setdefault(str(item["evidence_kind"]), []).append(
                    str(item["ref_value"])
                )
            effective_evidence = changed_values.get("evidence", current_evidence)
            try:
                normalize_decision_evidence(
                    effective_evidence,
                    allow_extensions=True,
                    require_bound_file_evidence=True,
                )
                validate_decision_file_evidence_revision_reason(
                    current_evidence,
                    effective_evidence,
                    str(payload.get("reason") or ""),
                )
            except ValueError as exc:
                raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
    if _decision_contract_version(payload) >= 6 and "invariants" in changed_values:
        try:
            next_invariants = normalize_decision_invariants(changed_values["invariants"])
        except DecisionInvariantError as exc:
            raise DecisionStopLine(DECISION_METADATA_INVALID, str(exc)) from exc
        current_ids = {
            str(item["invariant_id"])
            for item in conn.execute(
                "SELECT invariant_id FROM decision_invariants WHERE dec_ulid=?", (dec_ulid,)
            )
        }
        historical_ids = {
            str(item["invariant_id"])
            for item in conn.execute(
                "SELECT invariant_id FROM decision_invariant_identities WHERE dec_ulid=?",
                (dec_ulid,),
            )
        }
        reused = sorted(
            item["invariant_id"]
            for item in next_invariants
            if item["invariant_id"] in historical_ids and item["invariant_id"] not in current_ids
        )
        if reused:
            raise DecisionStopLine(
                DECISION_METADATA_INVALID,
                "removed invariant IDs may not be reused: " + ", ".join(reused),
            )


class DispatchStopLine(RuntimeError):
    """Raised when a dispatch event violates a dispatch-domain STOP-LINE at replay time."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class RebuildResult:
    event_count: int
    last_event_seq: int
    table_hashes: dict[str, str]
    schema_sha256: str


@dataclass(frozen=True)
class DecisionReplayDiagnostic:
    valid_events: int
    total_events: int
    event_seq: int | None = None
    event_id: str = ""
    kind: str = ""
    code: str = ""
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.event_seq is None


def diagnose_decision_replay(
    config: AgentMeshConfig,
    *,
    records: Iterable[dict[str, Any]],
) -> DecisionReplayDiagnostic:
    """Replay in memory and identify the first supported stop-line without mutations."""

    replay_records = list(records)
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for index, record in enumerate(replay_records):
            try:
                apply_record(record, config, conn=conn, require_next=True)
            except (DecisionStopLine, HandoffStopLine) as exc:
                return DecisionReplayDiagnostic(
                    valid_events=index,
                    total_events=len(replay_records),
                    event_seq=int(record["event_seq"]),
                    event_id=str(record["event_id"]),
                    kind=str(record["kind"]),
                    code=exc.code,
                    detail=exc.detail,
                )
        records_by_seq = {int(record["event_seq"]): record for record in replay_records}
        for row in conn.execute("SELECT * FROM decisions ORDER BY human_id"):
            body_path = str(row["body_path"] or "")
            body_bytes = int(row["body_bytes"] or 0)
            # Historical/imported decisions may preserve a byte count without
            # a repository body object. Existing approval completeness checks
            # already surface that legacy condition; this diagnostic targets
            # divergence in bodies that can actually be verified and parsed.
            if not body_path or Path(body_path).parts[:1] != ("bodies",):
                continue
            try:
                body = read_verified_decision_body(
                    config.agent_dir,
                    body_path=body_path,
                    body_sha=str(row["body_sha"] or ""),
                    body_bytes=body_bytes,
                ).decode("utf-8", errors="strict")
            except (DecisionBodyIntegrityError, UnicodeDecodeError) as exc:
                source = records_by_seq.get(int(row["event_seq"]), {})
                return DecisionReplayDiagnostic(
                    valid_events=len(replay_records),
                    total_events=len(replay_records),
                    event_seq=int(row["event_seq"]),
                    event_id=str(source.get("event_id") or ""),
                    kind=str(source.get("kind") or "decision_projection"),
                    code=DECISION_BODY_PROJECTION_DIVERGENCE,
                    detail=f"{row['human_id']} canonical body integrity failed: {exc}",
                )
            meta = json_loads(row["meta_json"], {})
            if not isinstance(meta, dict):
                meta = {}
            if meta.get("body_format") != DECISION_BODY_FORMAT_GENERATED_V1:
                continue
            parsed = parse_generated_decision_body(body, human_id=str(row["human_id"]))
            if parsed is None:
                source = records_by_seq.get(int(row["event_seq"]), {})
                return DecisionReplayDiagnostic(
                    valid_events=len(replay_records),
                    total_events=len(replay_records),
                    event_seq=int(row["event_seq"]),
                    event_id=str(source.get("event_id") or ""),
                    kind=str(source.get("kind") or "decision_projection"),
                    code=DECISION_BODY_PROJECTION_DIVERGENCE,
                    detail=f"{row['human_id']} generated canonical body has invalid structure",
                )
            projected = {
                "title": str(row["title"] or ""),
                "context": str(meta.get("context") or ""),
                "decision": str(meta.get("decision") or ""),
            }
            mismatched = sorted(
                field_name for field_name, value in parsed.items() if value != projected[field_name]
            )
            if mismatched:
                source = records_by_seq.get(int(row["event_seq"]), {})
                return DecisionReplayDiagnostic(
                    valid_events=len(replay_records),
                    total_events=len(replay_records),
                    event_seq=int(row["event_seq"]),
                    event_id=str(source.get("event_id") or ""),
                    kind=str(source.get("kind") or "decision_projection"),
                    code=DECISION_BODY_PROJECTION_DIVERGENCE,
                    detail=(
                        f"{row['human_id']} generated canonical body disagrees with projected "
                        f"metadata fields: {', '.join(mismatched)}"
                    ),
                )
        return DecisionReplayDiagnostic(
            valid_events=len(replay_records), total_events=len(replay_records)
        )
    finally:
        conn.close()


def rebuild_all(
    config: AgentMeshConfig | None = None,
    *,
    start: str | Path | None = None,
) -> RebuildResult:
    trace_response = _TRACE_HUMAN_RESPONSE_REBUILD.get()
    started_at = time.monotonic() if trace_response else 0.0
    cfg = config or load_config(start)
    captured = cfg.events_path.read_bytes() if cfg.events_path.exists() else b""
    records = _records_from_bytes(captured)
    parsed_at = time.monotonic() if trace_response else 0.0
    try:
        reduce_backlog_tracking(records)
    except BacklogTrackingError as exc:
        raise ValueError(str(exc)) from exc
    has_governing_v2 = any(
        record.get("kind") == "dispatch_policy_frozen"
        and isinstance(record.get("payload"), dict)
        and (
            record["payload"].get("contract_version") == "dispatch.v2"
            or any(str(key).startswith("governing_") for key in record["payload"])
        )
        for record in records
    )
    if has_governing_v2:
        chain = verify_chain_bytes(captured)
        if not chain.ok:
            raise DispatchStopLine(
                "GOVERNING_DELIVERY_CHAIN_INVALID", chain.error or "canonical chain invalid"
            )
    validated_at = time.monotonic() if trace_response else 0.0
    ensure_project_dirs(cfg)
    conn = connect(cfg.db_path)
    try:
        connected_at = time.monotonic() if trace_response else 0.0
        conn.execute("BEGIN IMMEDIATE")
        transaction_started_at = time.monotonic() if trace_response else 0.0
        event_count = 0
        last_seq = 0
        try:
            reset_schema(conn, preserve_transaction=True)
            reset_at = time.monotonic() if trace_response else 0.0
            for record in records:
                apply_record(
                    record,
                    cfg,
                    conn=conn,
                    require_next=True,
                    manage_transaction=False,
                )
                event_count += 1
                last_seq = int(record["event_seq"])
            replayed_at = time.monotonic() if trace_response else 0.0
            source_log_sha256 = (
                hashlib.sha256(captured).hexdigest()
                if has_governing_v2
                else file_sha256(cfg.events_path)
            )
            set_meta(conn, "events_jsonl_sha", source_log_sha256)
            set_meta(conn, "projection_version", PROJECTION_VERSION)
            table_hashes = table_hashes_for_connection(conn)
            schema_sha256 = schema_sha256_for_connection(conn)
            hashed_at = time.monotonic() if trace_response else 0.0
            conn.commit()
            if trace_response:
                committed_at = time.monotonic()
                print(
                    "workbench-human-response-rebuild "
                    f"parse_ms={(parsed_at - started_at) * 1000:.1f} "
                    f"validate_ms={(validated_at - parsed_at) * 1000:.1f} "
                    f"connect_ms={(connected_at - validated_at) * 1000:.1f} "
                    f"begin_ms={(transaction_started_at - connected_at) * 1000:.1f} "
                    f"reset_ms={(reset_at - transaction_started_at) * 1000:.1f} "
                    f"replay_ms={(replayed_at - reset_at) * 1000:.1f} "
                    f"hash_ms={(hashed_at - replayed_at) * 1000:.1f} "
                    f"commit_ms={(committed_at - hashed_at) * 1000:.1f} "
                    f"events={event_count}",
                    file=sys.stderr,
                )
        except BaseException:
            conn.rollback()
            raise
        return RebuildResult(
            event_count=event_count,
            last_event_seq=last_seq,
            table_hashes=table_hashes,
            schema_sha256=schema_sha256,
        )
    finally:
        conn.close()


def validated_memory_projection(config: AgentMeshConfig) -> tuple[sqlite3.Connection, RebuildResult]:
    """Replay canonical history without holding a write transaction on the live DB.

    The caller owns the project mail lock and must compare the returned hashes
    with the durable projection before using it for append validation.
    """
    captured = config.events_path.read_bytes() if config.events_path.exists() else b""
    records = _records_from_bytes(captured)
    try:
        reduce_backlog_tracking(records)
    except BacklogTrackingError as exc:
        raise ValueError(str(exc)) from exc
    has_governing_v2 = any(
        record.get("kind") == "dispatch_policy_frozen"
        and isinstance(record.get("payload"), dict)
        and (
            record["payload"].get("contract_version") == "dispatch.v2"
            or any(str(key).startswith("governing_") for key in record["payload"])
        )
        for record in records
    )
    if has_governing_v2:
        chain = verify_chain_bytes(captured)
        if not chain.ok:
            raise DispatchStopLine(
                "GOVERNING_DELIVERY_CHAIN_INVALID", chain.error or "canonical chain invalid"
            )
    # The validated projection may be retained by the process cache and advanced
    # by a different HTTP worker. The per-project RLock serializes all cache use.
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        last_seq = 0
        for record in records:
            apply_record(record, config, conn=conn, require_next=True, manage_transaction=False)
            last_seq = int(record["event_seq"])
        set_meta(conn, "events_jsonl_sha", hashlib.sha256(captured).hexdigest())
        set_meta(conn, "projection_version", PROJECTION_VERSION)
        result = RebuildResult(
            event_count=len(records),
            last_event_seq=last_seq,
            table_hashes=table_hashes_for_connection(conn),
            schema_sha256=schema_sha256_for_connection(conn),
        )
        conn.commit()
        return conn, result
    except BaseException:
        conn.rollback()
        conn.close()
        raise


@dataclass
class _VerifiedMemoryProjection:
    config_sha256: str
    source_size: int
    source_sha256: str
    conn: sqlite3.Connection
    result: RebuildResult


_MEMORY_PROJECTION_CACHE: dict[Path, _VerifiedMemoryProjection] = {}
_MEMORY_PROJECTION_LOCKS: dict[Path, threading.RLock] = {}
_MEMORY_PROJECTION_GUARD = threading.Lock()
_MEMORY_PROJECTION_CACHE_LIMIT = 8


def validated_memory_projection_cached(config: AgentMeshConfig) -> RebuildResult:
    """Advance a process-trusted canonical replay under the caller's project lock.

    A cached prefix is reused only when its bytes and configuration are exact.
    New canonical records pass through the same projector as a full replay.
    The caller must still compare all table and schema hashes with live SQLite.
    """
    started_at = time.monotonic() if _TRACE_HUMAN_RESPONSE_REBUILD.get() else 0.0
    key = config.events_path.resolve()
    with _MEMORY_PROJECTION_GUARD:
        project_lock = _MEMORY_PROJECTION_LOCKS.setdefault(key, threading.RLock())
    with project_lock:
        captured = config.events_path.read_bytes() if config.events_path.exists() else b""
        config_sha = hashlib.sha256(repr(config).encode("utf-8")).hexdigest()
        cached = _MEMORY_PROJECTION_CACHE.get(key)
        if (
            cached is None
            or cached.config_sha256 != config_sha
            or len(captured) < cached.source_size
            or hashlib.sha256(captured[: cached.source_size]).hexdigest()
            != cached.source_sha256
            or (cached.source_size and captured[cached.source_size - 1] != 10)
        ):
            if cached is not None:
                cached.conn.close()
            conn, result = validated_memory_projection(config)
            _MEMORY_PROJECTION_CACHE[key] = _VerifiedMemoryProjection(
                config_sha256=config_sha,
                source_size=len(captured),
                source_sha256=hashlib.sha256(captured).hexdigest(),
                conn=conn,
                result=result,
            )
            if len(_MEMORY_PROJECTION_CACHE) > _MEMORY_PROJECTION_CACHE_LIMIT:
                with _MEMORY_PROJECTION_GUARD:
                    for old_key in list(_MEMORY_PROJECTION_CACHE):
                        if len(_MEMORY_PROJECTION_CACHE) <= _MEMORY_PROJECTION_CACHE_LIMIT:
                            break
                        if old_key == key:
                            continue
                        old_lock = _MEMORY_PROJECTION_LOCKS[old_key]
                        if old_lock.acquire(blocking=False):
                            try:
                                old = _MEMORY_PROJECTION_CACHE.pop(old_key, None)
                                if old is not None:
                                    old.conn.close()
                            finally:
                                old_lock.release()
            if started_at:
                print(
                    "workbench-human-response-cache mode=full "
                    f"duration_ms={(time.monotonic() - started_at) * 1000:.1f} "
                    f"events={result.event_count}",
                    file=sys.stderr,
                )
            return result
        if len(captured) == cached.source_size:
            if started_at:
                print(
                    "workbench-human-response-cache mode=hit "
                    f"duration_ms={(time.monotonic() - started_at) * 1000:.1f} "
                    f"events={cached.result.event_count}",
                    file=sys.stderr,
                )
            return cached.result

        records = _records_from_bytes(captured)
        try:
            reduce_backlog_tracking(records)
        except BacklogTrackingError as exc:
            raise ValueError(str(exc)) from exc
        has_governing_v2 = any(
            record.get("kind") == "dispatch_policy_frozen"
            and isinstance(record.get("payload"), dict)
            and (
                record["payload"].get("contract_version") == "dispatch.v2"
                or any(str(part).startswith("governing_") for part in record["payload"])
            )
            for record in records
        )
        if has_governing_v2:
            chain = verify_chain_bytes(captured)
            if not chain.ok:
                raise DispatchStopLine(
                    "GOVERNING_DELIVERY_CHAIN_INVALID", chain.error or "canonical chain invalid"
                )
        conn = cached.conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            new_records = [
                record for record in records
                if int(record["event_seq"]) > cached.result.last_event_seq
            ]
            for record in new_records:
                apply_record(record, config, conn=conn, require_next=True, manage_transaction=False)
            set_meta(conn, "events_jsonl_sha", hashlib.sha256(captured).hexdigest())
            result = RebuildResult(
                event_count=len(records),
                last_event_seq=int(records[-1]["event_seq"]) if records else 0,
                table_hashes=table_hashes_for_connection(conn),
                schema_sha256=schema_sha256_for_connection(conn),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        cached.source_size = len(captured)
        cached.source_sha256 = hashlib.sha256(captured).hexdigest()
        cached.result = result
        if started_at:
            print(
                "workbench-human-response-cache mode=incremental "
                f"duration_ms={(time.monotonic() - started_at) * 1000:.1f} "
                f"new_events={len(new_records)} events={result.event_count}",
                file=sys.stderr,
            )
        return result


def apply_event(event: Event | dict[str, Any], agent_dir: str | Path | None = None) -> None:
    """Project a single event after it has been durably appended."""
    record = event.to_dict() if isinstance(event, Event) else event
    cfg = _config_from_agent_dir(agent_dir)
    ensure_project_dirs(cfg)
    conn = connect(cfg.db_path)
    try:
        apply_record(record, cfg, conn=conn, require_next=True)
        with conn:
            set_meta(conn, "events_jsonl_sha", file_sha256(cfg.events_path))
    finally:
        conn.close()


def apply_record(
    record: dict[str, Any],
    config: AgentMeshConfig,
    *,
    conn,
    require_next: bool,
    manage_transaction: bool = True,
) -> None:
    if manage_transaction:
        initialize_schema(conn)
    event_seq = int(record["event_seq"])
    if manage_transaction:
        last_seq = get_last_event_seq(conn)
    else:
        row = conn.execute("SELECT last_event_seq FROM events_seen LIMIT 1").fetchone()
        last_seq = int(row["last_event_seq"]) if row else 0
    if event_seq <= last_seq:
        return
    if require_next and event_seq != last_seq + 1:
        raise RuntimeError(
            f"projection gap: next event_seq must be {last_seq + 1}, got {event_seq}"
        )

    if not manage_transaction:
        _project_record(conn, record, config)
        set_last_event_seq(conn, event_seq, str(record.get("occurred_utc", utc_now())))
        return

    with conn:
        _project_record(conn, record, config)
        set_last_event_seq(conn, event_seq, str(record.get("occurred_utc", utc_now())))


def read_event_records(events_path: str | Path) -> list[dict[str, Any]]:
    path = Path(events_path)
    if not path.exists():
        return []
    records = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                record = json.loads(line)
                require_supported_mail_schema(record)
                records.append(record)
    return sorted(records, key=lambda item: int(item["event_seq"]))


def _records_from_bytes(data: bytes) -> list[dict[str, Any]]:
    records = []
    for line in data.splitlines():
        if line.strip():
            record = json.loads(line)
            require_supported_mail_schema(record)
            records.append(record)
    return sorted(records, key=lambda item: int(item["event_seq"]))


def table_hashes_for(config: AgentMeshConfig) -> dict[str, str]:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        return table_hashes_for_connection(conn)
    finally:
        conn.close()


def table_hashes_for_connection(conn: sqlite3.Connection) -> dict[str, str]:
    """Fingerprint every projection table through the caller's SQLite snapshot."""

    from agent_mesh.store.sqlite import canonical_table_dump

    hashes: dict[str, str] = {}
    for table in ALL_TABLES:
        payload = json_dumps(canonical_table_dump(conn, table)).encode("utf-8")
        hashes[table] = hashlib.sha256(payload).hexdigest()
    return hashes


def schema_sha256_for_connection(conn: sqlite3.Connection) -> str:
    """Fingerprint every non-internal object in the disposable projection schema."""

    rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    payload = json_dumps([dict(row) for row in rows]).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def file_sha256(path: str | Path) -> str:
    file_path = Path(path)
    if not file_path.exists():
        return hashlib.sha256(b"").hexdigest()
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def projection_is_current(config: AgentMeshConfig) -> bool:
    """Return whether SQLite exactly projects the current event log and code contract.

    Callers that use this result to skip a rebuild must hold the project mail
    lock while checking it, so an append cannot race between the SHA comparison
    and the subsequent read.
    """
    if not config.db_path.exists():
        return False
    expected_sha = file_sha256(config.events_path)
    try:
        conn = connect(config.db_path)
        try:
            return (
                get_meta(conn, "projection_version") == PROJECTION_VERSION
                and get_meta(conn, "events_jsonl_sha") == expected_sha
            )
        finally:
            conn.close()
    except sqlite3.DatabaseError:
        return False


def _project_record(conn, record: dict[str, Any], config: AgentMeshConfig) -> None:
    kind = str(record["kind"])
    validate_event_provenance(kind, record.get("payload", {}), str(record.get("entity_id", "")))
    try:
        validate_actor_shadow(kind, str(record.get("actor", "")), record.get("payload", {}))
    except AgentInstanceError as exc:
        code, _, detail = str(exc).partition(": ")
        raise AgentInstanceStopLine(code, detail or str(exc)) from exc
    _validate_projected_instance_attribution(conn, record, config)
    try:
        project_governing_delivery_evidence(conn, record, store_id=config.store_id)
    except GoverningDeliveryReplayError as exc:
        raise DispatchStopLine("GOVERNING_DELIVERY_INVALID", str(exc)) from exc
    if kind in INSTANCE_EVENT_KINDS:
        _project_agent_instance_event(conn, record, config)
        if kind == "agent_instance_bound":
            conn.execute(
                "INSERT INTO external_native_attribution_handshakes VALUES (?,?,?,?,?)",
                (record["event_id"], record["event_seq"], record["entity_id"], kind,
                 json_dumps(record["payload"])),
            )
    elif kind == "req_created":
        _project_req_created(conn, record, config)
    elif kind == "res_posted":
        _project_res_posted(conn, record)
    elif kind == "req_status_changed":
        _project_req_status_changed(conn, record)
    elif kind == "req_hygiene_changed":
        _project_req_hygiene_changed(conn, record)
    elif kind == "req_claimed":
        conn.execute(
            "UPDATE messages SET claimed_by=?, claimed_utc=?, updated_utc=?, event_seq=? "
            "WHERE id=? AND kind='request'",
            (
                record["payload"].get("claimed_by"),
                record["occurred_utc"],
                record["occurred_utc"],
                record["event_seq"],
                record["entity_id"],
            ),
        )
    elif kind == "req_unclaimed":
        conn.execute(
            "UPDATE messages SET claimed_by=NULL, claimed_utc=NULL, updated_utc=?, event_seq=? "
            "WHERE id=? AND kind='request'",
            (record["occurred_utc"], record["event_seq"], record["entity_id"]),
        )
    elif kind == "message_ref_added":
        payload = record["payload"]
        message_id = payload.get("source_message_id") or record["entity_id"]
        conn.execute(
            "INSERT OR IGNORE INTO message_refs(message_id, ref_type, ref_value) VALUES (?, ?, ?)",
            (
                message_id,
                payload["ref_type"],
                payload["ref_value"],
            ),
        )
        if payload.get("ref_type") == "origin":
            row = conn.execute(
                "SELECT workflow_origin, workflow_origin_source FROM messages WHERE id=?",
                (message_id,),
            ).fetchone()
            value = str(payload.get("ref_value") or "").strip()
            if row is not None and not row["workflow_origin"]:
                conn.execute(
                    "UPDATE messages SET workflow_origin=?, workflow_origin_valid=1, "
                    "workflow_origin_source='legacy_ref' WHERE id=?",
                    (value, message_id),
                )
            elif row is not None and row["workflow_origin"] != value:
                conn.execute(
                    "UPDATE messages SET workflow_origin_valid=0, "
                    "workflow_origin_source='conflict' WHERE id=?",
                    (message_id,),
                )
    elif kind in DECISION_EVENT_KINDS:
        _project_decision_event(conn, record, config)
    elif kind in AGENT_RULING_EVENT_KINDS:
        _project_agent_ruling_event(conn, record)
    elif kind == "human_action_writer_capability_changed":
        from agent_mesh.core.human_action_writer import project_writer_capability_event
        project_writer_capability_event(conn, record, config)
    elif kind in HUMAN_ACTION_EVENT_KINDS:
        _project_human_action_event(conn, record, config)
    elif kind in AGENT_OUTCOME_NOTIFICATION_EVENT_KINDS:
        _project_agent_outcome_notification_event(conn, record, config)
    elif kind in HANDOFF_EVENT_KINDS:
        _project_handoff_event(conn, record, config)
    elif kind in DISPATCH_EVENT_KINDS:
        _project_dispatch_event(conn, record, config)
    elif kind in EXTERNAL_NATIVE_ATTRIBUTION_EVENT_KINDS:
        _project_external_native_attribution(conn, record, config)
    elif kind == "backlog_item_upserted":
        _project_backlog_item_upserted(conn, record, config)
    elif kind == "backlog_link_added":
        _project_backlog_link_added(conn, record)
    elif kind == "backlog_event_recorded":
        _project_backlog_event_recorded(conn, record)
    elif kind in BACKLOG_REFERRAL_V2_EVENT_KINDS:
        _project_backlog_referral_v2(conn, record, config)
    elif kind == BACKLOG_TRACKING_EVENT_KIND:
        try:
            tracking = normalize_backlog_tracking_payload(record.get("payload"))
        except BacklogTrackingError as exc:
            raise ValueError(str(exc)) from exc
        if (
            str(record.get("entity_id") or "") != tracking["item_id"]
            or str(record.get("thread_id") or "") != tracking["item_id"]
            or str(record.get("actor") or "") != tracking["recipient"]
            or str(record.get("actor_instance_id") or "")
        ):
            raise ValueError("backlog tracking event envelope does not match its receipt")
        backlog_row = conn.execute(
            "SELECT * FROM backlog_items WHERE id=?", (tracking["item_id"],)
        ).fetchone()
        if backlog_row is None:
            raise ValueError("backlog tracking replay target is unavailable")
        authority = conn.execute(
            "SELECT enabled, recipients_json, revision_sha256 "
            "FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        authority_recipients = (
            json_loads(authority["recipients_json"], []) if authority is not None else []
        )
        if (
            authority is None
            or not bool(authority["enabled"])
            or tracking["recipient"] not in authority_recipients
            or str(authority["revision_sha256"]) != tracking["configuration_revision_sha256"]
            or str(authority["revision_sha256"]) != tracking["human_authority_revision"]
        ):
            raise ValueError("backlog tracking replay human authority binding is invalid")
    elif kind in {
        "decision_reference_observed",
        "decision_reference_resolved",
        "decision_scanner_run_completed",
        "projection_regenerated",
        "index_rebuilt",
        "projection_stale_detected",
        "projection_size_exceeded",
        "message_backfilled",
        "backfill_batch_completed",
        "message_body_stored",
    }:
        _project_ops_event(conn, record)
    _project_instance_last_seen(conn, record)


def _validate_projected_instance_attribution(
    conn, record: dict[str, Any], config: AgentMeshConfig
) -> None:
    actor = str(record.get("actor", ""))
    instance_id = str(record.get("actor_instance_id", "")).strip()
    kind = str(record.get("kind", ""))
    payload = record.get("payload", {})
    if not isinstance(payload, dict):
        payload = {}
    if kind in AGENT_OUTCOME_NOTIFICATION_EVENT_KINDS:
        if actor not in config.identity.integration_registrars or instance_id:
            raise AgentInstanceStopLine(
                "AGENT_NOTIFICATION_RECEIPT_AUTHORITY_INVALID",
                "receipt events require a configured integration registrar",
            )
        return
    direct_human_control = is_direct_human_control_event(kind, payload)
    direct_human_authorized = has_persisted_direct_human_authority(
        kind=kind,
        actor=actor,
        payload=payload,
    )
    if instance_id:
        if direct_human_control:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_FORBIDDEN_FOR_HUMAN_EVENT",
                f"{kind} must record direct human authority without an AI-agent instance",
            )
        row = conn.execute(
            "SELECT participant, status FROM agent_instances WHERE id=?", (instance_id,)
        ).fetchone()
        if row is None:
            raise AgentInstanceStopLine("AGENT_INSTANCE_UNKNOWN", instance_id)
        if row["status"] == "terminal":
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL", instance_id)
        if row["status"] != "active":
            raise AgentInstanceStopLine("AGENT_INSTANCE_RETIRED", instance_id)
        if row["participant"] != actor:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_ACTOR_MISMATCH",
                f"{instance_id} belongs to {row['participant']!r}, not {actor!r}",
            )
        return
    manual_registration_bootstrap = (
        record.get("kind") == "agent_instance_registered"
        and isinstance(payload, dict)
        and str(payload.get("registration_origin", "")).strip().lower() == "manual"
        and str(payload.get("registrar", "")).strip() == actor
    )
    active = conn.execute(
        "SELECT id FROM agent_instances WHERE participant=? AND status='active' LIMIT 1",
        (actor,),
    ).fetchone()
    if active is not None and not direct_human_authorized and not manual_registration_bootstrap:
        raise AgentInstanceStopLine(
            "AGENT_INSTANCE_REQUIRED", f"participant {actor!r} has active registered instances"
        )


def validate_event_projection(config: AgentMeshConfig, records: Iterable[dict[str, Any]]) -> None:
    """Run the exact full projector against an isolated database before canonical append."""

    ordered_records = sorted(records, key=lambda item: int(item.get("event_seq", 0)))
    try:
        reduce_backlog_tracking(ordered_records)
    except BacklogTrackingError as exc:
        raise ValueError(str(exc)) from exc
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in ordered_records:
            apply_record(record, config, conn=conn, require_next=True)
    finally:
        conn.close()


def validate_agent_instance_projection(
    config: AgentMeshConfig, records: Iterable[dict[str, Any]]
) -> None:
    """Backward-compatible name for full candidate projection of instance events."""

    validate_event_projection(config, records)


def _project_agent_instance_event(conn, record: dict[str, Any], config: AgentMeshConfig) -> None:
    kind = str(record["kind"])
    payload = record.get("payload", {})
    identifier = str(payload.get("id") or record["entity_id"])
    event_seq = int(record["event_seq"])
    if kind == "agent_instance_registered":
        if not INSTANCE_ID_RE.fullmatch(identifier):
            raise AgentInstanceStopLine("AGENT_INSTANCE_ID_INVALID", identifier)
        participant = str(payload.get("participant", "")).strip()
        provider = str(payload.get("provider", "")).strip().lower()
        contract_version = payload.get("instance_contract_version", 1)
        if (
            isinstance(contract_version, bool)
            or not isinstance(contract_version, int)
            or contract_version < 1
        ):
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_CONTRACT_VERSION_INVALID", str(contract_version)
            )
        try:
            label = (
                normalize_new_instance_handle(
                    str(payload.get("label", "")), participant=participant
                )
                if contract_version >= INSTANCE_CONTRACT_VERSION
                else normalize_instance_label(str(payload.get("label", "")))
            )
            session_digest = validate_external_session_ref_digest(
                str(payload.get("external_session_ref_digest", ""))
            )
            launch_digest = validate_external_session_ref_digest(
                str(payload.get("launch_attempt_digest", ""))
            )
        except ValueError as exc:
            raise AgentInstanceStopLine("AGENT_INSTANCE_METADATA_INVALID", str(exc)) from exc
        if not participant or not provider:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_METADATA_INVALID",
                "participant and provider must be non-empty",
            )
        if conn.execute("SELECT 1 FROM agent_instances WHERE id=?", (identifier,)).fetchone():
            raise AgentInstanceStopLine("AGENT_INSTANCE_ID_COLLISION", identifier)
        if conn.execute("SELECT 1 FROM agent_instance_aliases WHERE label=?", (label,)).fetchone():
            raise AgentInstanceStopLine("AGENT_INSTANCE_LABEL_COLLISION", label)
        capabilities = payload.get("capabilities", [])
        if not isinstance(capabilities, list) or not all(
            isinstance(item, str) and item.strip() for item in capabilities
        ):
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_METADATA_INVALID", "capabilities must be strings"
            )
        if len(set(capabilities)) != len(capabilities):
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_METADATA_INVALID", "capabilities must be unique"
            )
        resumable = payload.get("resumable", False)
        concurrent_attachment = payload.get("concurrent_attachment", False)
        if not isinstance(resumable, bool) or not isinstance(concurrent_attachment, bool):
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_METADATA_INVALID", "lifecycle flags must be booleans"
            )
        adapter_trust = str(payload.get("adapter_trust", "legacy")).strip().lower()
        session_identity_mode = str(payload.get("session_identity_mode", "legacy")).strip().lower()
        terminal_observation = str(payload.get("terminal_observation", "legacy")).strip().lower()
        registration_origin = str(payload.get("registration_origin", "legacy")).strip().lower()
        registrar = str(payload.get("registrar", record.get("actor", ""))).strip()
        parent_instance_id = str(payload.get("parent_instance_id", "")).strip()
        originating_run_id = str(payload.get("originating_run_id", "")).strip()
        if contract_version >= INSTANCE_CONTRACT_VERSION:
            runtime_profile = str(payload.get("runtime_profile", "")).strip()
            profile = config.runtime_profiles.get(runtime_profile)
            # Disabled profiles remain authoritative for immutable historical
            # instance events. Launch-time resolution still rejects them.
            if profile is None:
                raise AgentInstanceStopLine("RUNTIME_PROFILE_UNKNOWN", runtime_profile)
            expected_profile = {
                "participant": profile.target,
                "provider": profile.provider,
                "durable_role": profile.durable_role,
                "role": profile.role,
                "capabilities": list(profile.required_capabilities),
                "permission_mode": profile.permission_mode,
                "authentication_mode": profile.authentication_mode,
                "billing_mode": profile.billing_mode,
                "adapter_trust": profile.adapter_trust,
                "session_identity_mode": profile.session_identity_mode,
                "resumable": profile.resumable,
                "concurrent_attachment": profile.concurrent_attachment,
                "terminal_observation": profile.terminal_observation,
            }
            actual_profile = {
                "participant": participant,
                **{name: payload.get(name) for name in expected_profile if name != "participant"},
            }
            mismatches = [
                name for name, value in expected_profile.items() if actual_profile[name] != value
            ]
            if mismatches:
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_PROFILE_MISMATCH",
                    ", ".join(sorted(mismatches)),
                )
            if adapter_trust not in INSTANCE_ADAPTER_TRUST_SOURCES - {"legacy", "unmanaged"}:
                raise AgentInstanceStopLine("AGENT_INSTANCE_ADAPTER_UNTRUSTED", adapter_trust)
            if session_identity_mode not in INSTANCE_SESSION_IDENTITY_MODES - {"legacy"}:
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_SESSION_MODE_INVALID", session_identity_mode
                )
            if terminal_observation not in INSTANCE_TERMINAL_OBSERVATION_MODES - {"legacy"}:
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_TERMINAL_OBSERVATION_INVALID", terminal_observation
                )
            if registration_origin not in INSTANCE_REGISTRATION_ORIGINS - {"legacy", "manual"}:
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_REGISTRATION_ORIGIN_INVALID", registration_origin
                )
            if registrar != str(record.get("actor", "")).strip():
                raise AgentInstanceStopLine("AGENT_INSTANCE_REGISTRAR_MISMATCH", registrar)
            if registration_origin == "integration":
                if registrar not in config.identity.integration_registrars:
                    raise AgentInstanceStopLine("AGENT_INSTANCE_REGISTRAR_UNAUTHORIZED", registrar)
                if parent_instance_id or originating_run_id or record.get("actor_instance_id"):
                    raise AgentInstanceStopLine(
                        "AGENT_INSTANCE_INTEGRATION_LINEAGE_INVALID", identifier
                    )
            else:
                if not parent_instance_id:
                    if (
                        registrar not in config.decision_approval_identities
                        or record.get("actor_instance_id")
                        or not originating_run_id
                    ):
                        raise AgentInstanceStopLine(
                            "AGENT_INSTANCE_HUMAN_DISPATCH_AUTHORITY_INVALID", registrar
                        )
                else:
                    parent = conn.execute(
                        "SELECT participant, status FROM agent_instances WHERE id=?",
                        (parent_instance_id,),
                    ).fetchone()
                    if parent is None:
                        raise AgentInstanceStopLine(
                            "AGENT_INSTANCE_PARENT_UNKNOWN", parent_instance_id
                        )
                    if parent["status"] != "active":
                        raise AgentInstanceStopLine(
                            "AGENT_INSTANCE_PARENT_NOT_ACTIVE", parent_instance_id
                        )
                    if (
                        record.get("actor_instance_id") != parent_instance_id
                        or parent["participant"] != registrar
                        or not originating_run_id
                    ):
                        raise AgentInstanceStopLine("AGENT_INSTANCE_REGISTRAR_MISMATCH", registrar)
                dispatch_run = conn.execute(
                    "SELECT target_agent FROM dispatch_runs WHERE run_id=?",
                    (originating_run_id,),
                ).fetchone()
                if dispatch_run is None or dispatch_run["target_agent"] != participant:
                    raise AgentInstanceStopLine(
                        "AGENT_INSTANCE_ORIGINATING_RUN_INVALID",
                        originating_run_id,
                    )
            required_metadata = (
                "durable_role",
                "role",
                "permission_mode",
                "authentication_mode",
                "billing_mode",
            )
            if any(not str(payload.get(name, "")).strip() for name in required_metadata):
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_METADATA_INVALID", "required runtime metadata is missing"
                )
            if session_identity_mode == "exact" and not session_digest:
                raise AgentInstanceStopLine("AGENT_INSTANCE_EXACT_SESSION_REQUIRED", identifier)
            if session_identity_mode == "none" and session_digest:
                raise AgentInstanceStopLine("AGENT_INSTANCE_SESSION_MODE_CONFLICT", identifier)
            if resumable and session_identity_mode != "exact":
                raise AgentInstanceStopLine("AGENT_INSTANCE_RESUME_UNSUPPORTED", identifier)
            lifecycle_disposition = str(payload.get("lifecycle_disposition", "")).strip()
            if lifecycle_disposition not in INSTANCE_LIFECYCLE_DISPOSITIONS:
                raise AgentInstanceStopLine(
                    "AGENT_INSTANCE_DISPOSITION_INVALID", lifecycle_disposition
                )
        try:
            conn.execute(
                """
            INSERT INTO agent_instances(
              id, participant, provider, label, workstream, runtime_profile,
              external_session_ref_digest, instance_contract_version, durable_role,
              role, capabilities_json, permission_mode, authentication_mode, billing_mode,
              adapter_trust, session_identity_mode, resumable, concurrent_attachment,
              terminal_observation, registrar, registration_origin, parent_instance_id,
              originating_run_id, launch_attempt_digest, last_binding_source,
              active_launch_run_ids_json, terminal_outcome, terminal_utc,
              status, created_utc, updated_utc,
              created_event_seq, event_seq
            ) VALUES (
              :id, :participant, :provider, :label, :workstream, :runtime_profile,
              :session_digest, :contract_version, :durable_role, :role, :capabilities,
              :permission_mode, :authentication_mode, :billing_mode, :adapter_trust,
              :session_identity_mode, :resumable, :concurrent_attachment,
              :terminal_observation, :registrar, :registration_origin,
              :parent_instance_id, :originating_run_id, :launch_attempt_digest, '',
              '[]', '', NULL, 'active', :occurred_utc, :occurred_utc,
              :event_seq, :event_seq
            )
            """,
                {
                    "id": identifier,
                    "participant": participant,
                    "provider": provider,
                    "label": label,
                    "workstream": str(payload.get("workstream", "")).strip(),
                    "runtime_profile": str(payload.get("runtime_profile", "")).strip(),
                    "session_digest": session_digest,
                    "contract_version": contract_version,
                    "durable_role": str(payload.get("durable_role", "")).strip(),
                    "role": str(payload.get("role", "")).strip(),
                    "capabilities": json_dumps(capabilities),
                    "permission_mode": str(payload.get("permission_mode", "")).strip(),
                    "authentication_mode": str(payload.get("authentication_mode", "")).strip(),
                    "billing_mode": str(payload.get("billing_mode", "")).strip(),
                    "adapter_trust": adapter_trust,
                    "session_identity_mode": session_identity_mode,
                    "resumable": int(resumable),
                    "concurrent_attachment": int(concurrent_attachment),
                    "terminal_observation": terminal_observation,
                    "registrar": registrar,
                    "registration_origin": registration_origin,
                    "parent_instance_id": parent_instance_id,
                    "originating_run_id": originating_run_id,
                    "launch_attempt_digest": launch_digest,
                    "occurred_utc": record["occurred_utc"],
                    "event_seq": event_seq,
                },
            )
        except sqlite3.IntegrityError as exc:
            raise AgentInstanceStopLine("AGENT_INSTANCE_IDENTITY_COLLISION", identifier) from exc
        conn.execute(
            "INSERT INTO agent_instance_aliases(label, instance_id, is_primary, event_seq) "
            "VALUES (?, ?, 1, ?)",
            (label, identifier, event_seq),
        )
        if launch_digest:
            conn.execute(
                "INSERT INTO agent_instance_launch_attempts("
                "digest, instance_id, lifecycle_disposition, event_seq) "
                "VALUES (?, ?, ?, ?)",
                (
                    launch_digest,
                    identifier,
                    str(payload.get("lifecycle_disposition", "")).strip(),
                    event_seq,
                ),
            )
        return

    current = conn.execute("SELECT * FROM agent_instances WHERE id=?", (identifier,)).fetchone()
    if current is None:
        raise AgentInstanceStopLine("AGENT_INSTANCE_UNKNOWN", identifier)
    if current["status"] == "terminal":
        raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL", identifier)
    if current["status"] != "active":
        raise AgentInstanceStopLine("AGENT_INSTANCE_RETIRED", identifier)
    if kind == "agent_instance_bound":
        _validate_projected_lifecycle_actor(current, record, identifier)
        binding_source = str(payload.get("binding_source", "")).strip()
        if not binding_source:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_BINDING_INVALID", "binding_source must be non-empty"
            )
        expected = {
            "runtime_profile": str(current["runtime_profile"] or ""),
            "external_session_ref_digest": str(current["external_session_ref_digest"] or ""),
        }
        if any(str(payload.get(name, "")).strip() != value for name, value in expected.items()):
            raise AgentInstanceStopLine("AGENT_INSTANCE_BINDING_MISMATCH", identifier)
        launch_digest = str(payload.get("launch_attempt_digest", "")).strip()
        try:
            launch_digest = validate_external_session_ref_digest(launch_digest)
        except ValueError as exc:
            raise AgentInstanceStopLine("AGENT_INSTANCE_BINDING_INVALID", str(exc)) from exc
        launch_owner = (
            conn.execute(
                "SELECT instance_id, lifecycle_disposition "
                "FROM agent_instance_launch_attempts WHERE digest=?",
                (launch_digest,),
            ).fetchone()
            if launch_digest
            else None
        )
        if launch_owner is not None and launch_owner["instance_id"] != identifier:
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_KEY_COLLISION", identifier)
        if binding_source == "launch-attempt-retry" and launch_owner is None:
            raise AgentInstanceStopLine("AGENT_INSTANCE_BINDING_LAUNCH_MISMATCH", identifier)
        lifecycle_disposition = str(payload.get("lifecycle_disposition", "")).strip()
        if lifecycle_disposition not in INSTANCE_LIFECYCLE_DISPOSITIONS:
            raise AgentInstanceStopLine("AGENT_INSTANCE_DISPOSITION_INVALID", lifecycle_disposition)
        if (
            launch_owner is not None
            and launch_owner["lifecycle_disposition"]
            and launch_owner["lifecycle_disposition"] != lifecycle_disposition
        ):
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_KEY_METADATA_CONFLICT", identifier)
        resumed = payload.get("provider_context_resumed")
        if not isinstance(resumed, bool):
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_BINDING_INVALID", "provider_context_resumed must be boolean"
            )
        expected_resumed = (
            binding_source in {"session-digest", "launch-attempt-retry"}
            and bool(current["resumable"])
            and current["session_identity_mode"] == "exact"
            and expected["external_session_ref_digest"]
            == str(payload.get("external_session_ref_digest", "")).strip()
        )
        if resumed != expected_resumed:
            raise AgentInstanceStopLine("AGENT_INSTANCE_BINDING_RESUME_MISMATCH", identifier)
        if launch_digest and launch_owner is None:
            conn.execute(
                "INSERT INTO agent_instance_launch_attempts("
                "digest, instance_id, lifecycle_disposition, event_seq) "
                "VALUES (?, ?, ?, ?)",
                (launch_digest, identifier, lifecycle_disposition, event_seq),
            )
        conn.execute(
            "UPDATE agent_instances SET last_binding_source=?, updated_utc=?, event_seq=? "
            "WHERE id=?",
            (binding_source, record["occurred_utc"], event_seq, identifier),
        )
        return
    if kind == "agent_instance_launch_bound":
        _validate_projected_lifecycle_actor(current, record, identifier)
        run_id = str(payload.get("run_id", "")).strip()
        if not run_id:
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_INVALID", "run_id must be non-empty")
        prior_launch = conn.execute(
            "SELECT 1 FROM agent_instance_launch_runs WHERE instance_id=? LIMIT 1",
            (identifier,),
        ).fetchone()
        if (
            current["registration_origin"] == "dispatch"
            and prior_launch is None
            and run_id != current["originating_run_id"]
        ):
            raise AgentInstanceStopLine("AGENT_INSTANCE_ORIGINATING_RUN_MISMATCH", run_id)
        active_runs = json_loads(current["active_launch_run_ids_json"], [])
        if not isinstance(active_runs, list):
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_STATE_INVALID", identifier)
        if active_runs and run_id not in active_runs and not current["concurrent_attachment"]:
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_CONFLICT", identifier)
        run = conn.execute(
            "SELECT instance_id, status FROM agent_instance_launch_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if run is not None and run["instance_id"] != identifier:
            raise AgentInstanceStopLine("AGENT_INSTANCE_RUN_BINDING_COLLISION", run_id)
        if run is not None and run["status"] != "active":
            raise AgentInstanceStopLine("AGENT_INSTANCE_RUN_BINDING_TERMINAL", run_id)
        if run_id not in active_runs:
            active_runs.append(run_id)
        if run is None:
            conn.execute(
                "INSERT INTO agent_instance_launch_runs("
                "run_id, instance_id, status, outcome, bound_event_seq, released_event_seq"
                ") VALUES (?, ?, 'active', NULL, ?, NULL)",
                (run_id, identifier, event_seq),
            )
        conn.execute(
            "UPDATE agent_instances SET active_launch_run_ids_json=?, updated_utc=?, "
            "event_seq=? WHERE id=?",
            (json_dumps(active_runs), record["occurred_utc"], event_seq, identifier),
        )
        return
    if kind == "agent_instance_launch_released":
        _validate_projected_lifecycle_actor(current, record, identifier)
        run_id = str(payload.get("run_id", "")).strip()
        outcome = str(payload.get("outcome", "")).strip()
        if outcome not in INSTANCE_TERMINAL_OUTCOMES:
            raise AgentInstanceStopLine("AGENT_INSTANCE_RELEASE_OUTCOME_INVALID", outcome)
        active_runs = json_loads(current["active_launch_run_ids_json"], [])
        if not isinstance(active_runs, list) or run_id not in active_runs:
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_RELEASE_INVALID", identifier)
        launch = conn.execute(
            "SELECT instance_id, status FROM agent_instance_launch_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if launch is None or launch["instance_id"] != identifier or launch["status"] != "active":
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_RELEASE_INVALID", identifier)
        _validate_projected_dispatch_suffix(
            conn,
            run_id=run_id,
            outcome=outcome,
            event_seq=event_seq,
        )
        active_runs = [active for active in active_runs if active != run_id]
        conn.execute(
            "UPDATE agent_instance_launch_runs SET status='released', outcome=?, "
            "released_event_seq=? WHERE run_id=?",
            (outcome, event_seq, run_id),
        )
        conn.execute(
            "UPDATE agent_instances SET active_launch_run_ids_json=?, updated_utc=?, "
            "event_seq=? WHERE id=?",
            (json_dumps(active_runs), record["occurred_utc"], event_seq, identifier),
        )
        return
    if kind == "agent_instance_terminal":
        _validate_projected_lifecycle_actor(current, record, identifier)
        active_runs = json_loads(current["active_launch_run_ids_json"], [])
        if active_runs:
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL_WITH_ACTIVE_LAUNCH", identifier)
        outcome = str(payload.get("outcome", "")).strip()
        if outcome not in INSTANCE_TERMINAL_OUTCOMES:
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL_INVALID", outcome)
        run_id = str(payload.get("run_id", "")).strip()
        launch = conn.execute(
            "SELECT instance_id, status, outcome FROM agent_instance_launch_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if (
            launch is None
            or launch["instance_id"] != identifier
            or launch["status"] != "released"
            or launch["outcome"] != outcome
        ):
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL_SUFFIX_INVALID", identifier)
        _validate_projected_dispatch_suffix(
            conn,
            run_id=run_id,
            outcome=outcome,
            event_seq=event_seq,
        )
        conn.execute(
            "UPDATE agent_instances SET status='terminal', terminal_outcome=?, "
            "terminal_utc=?, updated_utc=?, event_seq=? WHERE id=?",
            (
                outcome,
                record["occurred_utc"],
                record["occurred_utc"],
                event_seq,
                identifier,
            ),
        )
        _mark_agent_outcome_notifications_retired(conn, identifier)
        return
    if kind == "agent_instance_retired":
        if not str(payload.get("reason", "")).strip():
            raise AgentInstanceStopLine("AGENT_INSTANCE_RETIRE_INVALID", "reason must be non-empty")
        conn.execute(
            "UPDATE agent_instances SET status='retired', retired_utc=?, updated_utc=?, "
            "event_seq=? WHERE id=?",
            (record["occurred_utc"], record["occurred_utc"], event_seq, identifier),
        )
        _mark_agent_outcome_notifications_retired(conn, identifier)
        return

    if not str(payload.get("reason", "")).strip():
        raise AgentInstanceStopLine("AGENT_INSTANCE_UPDATE_INVALID", "reason must be non-empty")
    fields = payload.get("fields_changed", {})
    if not isinstance(fields, dict) or not fields:
        raise AgentInstanceStopLine(
            "AGENT_INSTANCE_UPDATE_INVALID", "fields_changed must be non-empty"
        )
    unsupported = set(fields) - set(MUTABLE_INSTANCE_FIELDS)
    if unsupported:
        raise AgentInstanceStopLine(
            "AGENT_INSTANCE_UPDATE_INVALID",
            "immutable or unknown fields: " + ", ".join(sorted(unsupported)),
        )
    updates: dict[str, str] = {}
    for field_name in MUTABLE_INSTANCE_FIELDS:
        if field_name not in fields:
            continue
        old_new = fields[field_name]
        if not isinstance(old_new, list) or len(old_new) != 2:
            raise AgentInstanceStopLine("AGENT_INSTANCE_UPDATE_INVALID", field_name)
        old_value = str(old_new[0]).strip()
        current_value = str(current[field_name] or "").strip()
        if old_value != current_value:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_UPDATE_INVALID",
                f"{field_name} old value does not match current state",
            )
        value = str(old_new[1]).strip()
        if field_name == "label":
            try:
                value = normalize_new_instance_handle(
                    value, participant=str(current["participant"])
                )
            except ValueError as exc:
                raise AgentInstanceStopLine("AGENT_INSTANCE_LABEL_INVALID", str(exc)) from exc
            collision = conn.execute(
                "SELECT instance_id FROM agent_instance_aliases WHERE label=?", (value,)
            ).fetchone()
            if collision is not None and collision["instance_id"] != identifier:
                raise AgentInstanceStopLine("AGENT_INSTANCE_LABEL_COLLISION", value)
            conn.execute(
                "UPDATE agent_instance_aliases SET is_primary=0 WHERE instance_id=?",
                (identifier,),
            )
            conn.execute(
                "INSERT INTO agent_instance_aliases(label, instance_id, is_primary, event_seq) "
                "VALUES (?, ?, 1, ?) ON CONFLICT(label) DO UPDATE SET "
                "is_primary=1, event_seq=excluded.event_seq",
                (value, identifier, event_seq),
            )
        elif field_name == "external_session_ref_digest":
            try:
                value = validate_external_session_ref_digest(value)
            except ValueError as exc:
                raise AgentInstanceStopLine("AGENT_INSTANCE_METADATA_INVALID", str(exc)) from exc
        if value == current_value:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_UPDATE_INVALID", f"{field_name} does not change"
            )
        updates[field_name] = value
    if updates:
        assignments = ", ".join(f"{name}=?" for name in updates)
        conn.execute(
            f"UPDATE agent_instances SET {assignments}, updated_utc=?, event_seq=? WHERE id=?",
            (*updates.values(), record["occurred_utc"], event_seq, identifier),
        )
        if "label" in updates:
            conn.execute(
                "UPDATE agent_outcome_notifications SET target_instance_handle=? "
                "WHERE target_instance_id=?",
                (updates["label"], identifier),
            )


def _validate_projected_lifecycle_actor(current, record: dict[str, Any], identifier: str) -> None:
    actor = str(record.get("actor", "")).strip()
    actor_instance_id = str(record.get("actor_instance_id", "")).strip()
    if current["registration_origin"] == "dispatch":
        if actor != current["registrar"] or actor_instance_id != current["parent_instance_id"]:
            raise AgentInstanceStopLine("AGENT_INSTANCE_LAUNCH_PARENT_MISMATCH", identifier)
        return
    if current["registration_origin"] == "integration" and (
        actor != current["registrar"] or actor_instance_id
    ):
        raise AgentInstanceStopLine("AGENT_INSTANCE_INTEGRATION_LIFECYCLE_MISMATCH", identifier)


def _validate_projected_dispatch_suffix(
    conn,
    *,
    run_id: str,
    outcome: str,
    event_seq: int,
) -> None:
    run = conn.execute(
        "SELECT r.status, r.error_class, r.event_seq, p.contract_version "
        "FROM dispatch_runs r LEFT JOIN dispatch_policies p ON p.policy_id=r.policy_id "
        "WHERE r.run_id=?",
        (run_id,),
    ).fetchone()
    run_status = str(run["status"]) if run is not None else ""
    error_class = str(run["error_class"] or "") if run is not None else ""
    if outcome == "completed":
        outcome_matches_run = run_status == "completed" and not error_class
        expected_release_reason = "completed"
    elif outcome == "timeout":
        outcome_matches_run = run_status == "timed_out" and error_class == "Timeout"
        expected_release_reason = "timeout"
    elif outcome == "cancelled":
        outcome_matches_run = run_status == "cancelled" and error_class == "Cancelled"
        expected_release_reason = "cancelled"
    elif outcome == "parent_loss":
        outcome_matches_run = run_status == "parent_lost" and error_class == "ParentLoss"
        expected_release_reason = "parent_loss"
    elif outcome == "launch_error":
        outcome_matches_run = run_status == "failed" and error_class == "LaunchError"
        expected_release_reason = "failed"
    elif outcome == "failed":
        outcome_matches_run = (
            run_status == "failed"
            and bool(error_class)
            and error_class not in {"Timeout", "LaunchError", "Cancelled", "ParentLoss"}
        )
        expected_release_reason = "failed"
    else:
        # Dispatch recovery preserves the observed run outcome. ``recovered`` remains a valid
        # integration lifecycle value, but it cannot replace a dispatch run's terminal fact.
        outcome_matches_run = False
        expected_release_reason = "failed"
    lease = conn.execute(
        "SELECT status, reason, event_seq FROM dispatch_leases WHERE run_id=? "
        "ORDER BY event_seq DESC LIMIT 1",
        (run_id,),
    ).fetchone()
    # V2 ordinary refusals deliberately release before failure so the unstarted
    # failure reducer sees no open lease. Permit that order only when the exact
    # terminal has already passed the governing evidence reader, never for v1.
    release_before_refusal = False
    if (
        run is not None
        and lease is not None
        and outcome == "failed"
        and run["contract_version"] == "dispatch.v2"
    ):
        terminal = conn.execute(
            "SELECT record_json FROM governing_delivery_evidence "
            "WHERE run_id=? AND kind='dispatch_run_failed' AND event_seq=?",
            (run_id, run["event_seq"]),
        ).fetchone()
        if terminal is not None:
            evidence = (
                json_loads(terminal["record_json"], {})
                .get("payload", {})
                .get("governing_outcome", {})
            )
            release_before_refusal = (
                evidence.get("phase") == "before_boundary"
                and evidence.get("closed_by") == "refusal"
                and int(lease["event_seq"]) < int(run["event_seq"])
            )
    if (
        run is None
        or not outcome_matches_run
        or int(run["event_seq"]) >= event_seq
        or lease is None
        or str(lease["status"]) != "released"
        or str(lease["reason"]) != expected_release_reason
        or (not release_before_refusal and int(lease["event_seq"]) <= int(run["event_seq"]))
        or int(lease["event_seq"]) >= event_seq
    ):
        raise AgentInstanceStopLine(
            "AGENT_INSTANCE_DISPATCH_SUFFIX_INVALID",
            run_id,
        )


def _project_instance_last_seen(conn, record: dict[str, Any]) -> None:
    instance_id = str(record.get("actor_instance_id", "")).strip()
    if not instance_id:
        return
    conn.execute(
        "UPDATE agent_instances SET last_seen_utc=?, last_seen_event_seq=? WHERE id=?",
        (record["occurred_utc"], record["event_seq"], instance_id),
    )


def _validate_instance_recipients(conn, recipients: list[str], instance_ids: list[Any]) -> None:
    recipient_set = {str(value) for value in recipients}
    seen: set[str] = set()
    for raw_id in instance_ids:
        instance_id = str(raw_id)
        if instance_id in seen:
            raise AgentInstanceStopLine("AGENT_INSTANCE_ADDRESS_DUPLICATE", instance_id)
        seen.add(instance_id)
        row = conn.execute(
            "SELECT participant, status FROM agent_instances WHERE id=?", (instance_id,)
        ).fetchone()
        if row is None:
            raise AgentInstanceStopLine("AGENT_INSTANCE_UNKNOWN", instance_id)
        if row["status"] == "terminal":
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL", instance_id)
        if row["status"] != "active":
            raise AgentInstanceStopLine("AGENT_INSTANCE_RETIRED", instance_id)
        if row["participant"] not in recipient_set:
            raise AgentInstanceStopLine(
                "AGENT_INSTANCE_RECIPIENT_MISMATCH",
                f"{instance_id} belongs to {row['participant']!r}",
            )


def _validate_instance_response(conn, record: dict[str, Any], request_id: str) -> None:
    request = conn.execute(
        "SELECT recipient_instance_ids_json FROM messages WHERE id=? AND kind='request'",
        (request_id,),
    ).fetchone()
    if request is None:
        return
    target_ids = json_loads(request["recipient_instance_ids_json"], [])
    if not isinstance(target_ids, list) or not target_ids:
        return
    placeholders = ",".join("?" for _ in target_ids)
    rows = conn.execute(
        f"SELECT id, participant FROM agent_instances WHERE id IN ({placeholders})",
        tuple(str(value) for value in target_ids),
    ).fetchall()
    actor = str(record.get("actor", ""))
    addressed_participants = {str(row["participant"]) for row in rows}
    if actor not in addressed_participants:
        return
    actor_instance_id = str(record.get("actor_instance_id", ""))
    if actor_instance_id not in {str(value) for value in target_ids}:
        raise AgentInstanceStopLine(
            "AGENT_INSTANCE_NOT_ADDRESSED",
            f"{actor_instance_id or actor} is not addressed by {request_id}",
        )


def _validate_human_action_delegation_request(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
    delegation: dict[str, Any],
    *,
    recipients: list[str],
    recipient_instance_ids: list[str],
) -> None:
    if not has_persisted_direct_human_authority(
        kind=str(record["kind"]),
        actor=str(record.get("actor") or ""),
        payload=record["payload"],
    ):
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_HUMAN_AUTHORITY_INVALID",
            "delegation requires a directly authenticated human",
        )
    generation = delegation["store_generation"]
    if str(generation["store_id"]) != str(config.store_id or ""):
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_STORE_MISMATCH", str(generation["store_id"])
        )
    if int(generation["event_seq"]) != int(record["event_seq"]) - 1:
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_GENERATION_STALE", str(delegation["action_id"])
        )
    if str(generation["tail_event_sha256"]) != str(record.get("prev_event_hash") or ""):
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_GENERATION_STALE", str(delegation["action_id"])
        )
    configuration = conn.execute(
        "SELECT revision_sha256, enabled FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    if (
        configuration is None
        or not bool(configuration["enabled"])
        or str(configuration["revision_sha256"]) != str(delegation["configuration_revision_sha256"])
    ):
        raise HumanActionStopLine(
            "HUMAN_ACTION_CONFIG_REVISION_STALE", str(delegation["action_id"])
        )
    action = conn.execute(
        "SELECT * FROM human_actions WHERE action_id=?", (delegation["action_id"],)
    ).fetchone()
    if action is None:
        raise HumanActionStopLine("HUMAN_ACTION_UNKNOWN", str(delegation["action_id"]))
    if str(action["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", str(delegation["action_id"]))
    if str(action["revision_sha256"]) != str(delegation["action_revision_sha256"]):
        raise HumanActionStopLine("HUMAN_ACTION_REVISION_STALE", str(delegation["action_id"]))
    if str(action["configuration_revision"]) != str(delegation["configuration_revision_sha256"]):
        raise HumanActionStopLine(
            "HUMAN_ACTION_CONFIG_REVISION_STALE", str(delegation["action_id"])
        )
    if str(record.get("actor") or "") != str(action["recipient"]):
        raise HumanActionStopLine(
            "HUMAN_ACTION_RECIPIENT_AUTHORITY_INVALID", str(record.get("actor") or "")
        )
    source_ref = json_loads(action["source_ref_json"], {})
    if source_ref != delegation["source_ref"]:
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_SOURCE_MISMATCH", str(delegation["action_id"])
        )
    _require_current_reference(conn, delegation["source_ref"], field="source_ref")
    target = resolve_agent_instance(conn, str(delegation["target_instance_handle"]))
    if target is None or str(target["status"]) != "active":
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_TARGET_UNAVAILABLE",
            str(delegation["target_instance_handle"]),
        )
    if recipient_instance_ids != [str(target["id"])] or recipients != [str(target["participant"])]:
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_TARGET_MISMATCH",
            str(delegation["target_instance_handle"]),
        )
    if conn.execute(
        "SELECT 1 FROM human_action_delegations WHERE operation_key=?",
        (delegation["operation_key"],),
    ).fetchone():
        raise HumanActionStopLine(
            "HUMAN_ACTION_DELEGATION_OPERATION_CONFLICT", str(delegation["operation_key"])
        )


def _project_req_created(conn, record: dict[str, Any], config: AgentMeshConfig) -> None:
    payload = record["payload"]
    body = str(payload.get("body", ""))
    recipients = payload.get("to", [])
    if isinstance(recipients, str):
        recipients = config.canonical_recipients(recipients)
    recipient_instance_ids = payload.get("to_instances", [])
    if not isinstance(recipient_instance_ids, list):
        raise AgentInstanceStopLine("AGENT_INSTANCE_ADDRESS_INVALID", "to_instances must be a list")
    _validate_instance_recipients(conn, recipients, recipient_instance_ids)
    meta: dict[str, Any] = {"body": body}
    if "original_to" in payload:
        meta["original_to"] = payload["original_to"]
    meta["response_mode"] = str(payload.get("response_mode") or "single")
    if payload.get("ruling_scope") is not None:
        try:
            ruling_scope = normalize_request_ruling_scope(payload["ruling_scope"])
        except AgentRulingSchemaError as exc:
            raise AgentRulingStopLine(exc.code, exc.detail) from exc
        target_instance = resolve_agent_instance(
            conn,
            str(ruling_scope["instance_handle"]),
        )
        if target_instance is None or str(target_instance["id"]) not in {
            str(value) for value in recipient_instance_ids
        }:
            raise AgentRulingStopLine(
                "AGENT_RULING_SCOPE_INSTANCE_NOT_ADDRESSED",
                str(ruling_scope["instance_handle"]),
            )
        if str(target_instance["status"]) != "active":
            raise AgentRulingStopLine(
                "AGENT_RULING_SCOPE_INSTANCE_INACTIVE",
                str(ruling_scope["instance_handle"]),
            )
        body_sha256 = hashlib.sha256(body.encode("utf-8")).hexdigest()
        authority_revision = request_ruling_scope_revision(
            request_id=str(record["entity_id"]),
            request_event_id=str(record["event_id"]),
            request_body_sha256=body_sha256,
            target_instance_id=str(target_instance["id"]),
            scope=ruling_scope,
        )
        meta["ruling_scope"] = ruling_scope
        meta["ruling_scope_revision_sha256"] = authority_revision
        meta["ruling_scope_target_instance_id"] = str(target_instance["id"])
    delegation = None
    if payload.get("human_action_delegation") is not None:
        try:
            delegation = normalize_human_action_delegation(payload["human_action_delegation"])
        except HumanActionSchemaError as exc:
            raise HumanActionStopLine(exc.code, exc.detail) from exc
        _validate_human_action_delegation_request(
            conn,
            record,
            config,
            delegation,
            recipients=[str(value) for value in recipients],
            recipient_instance_ids=[str(value) for value in recipient_instance_ids],
        )
        meta["human_action_delegation"] = delegation
    _add_provenance_to_meta(meta, payload)
    workflow_origin = project_workflow_origin(payload)
    _insert_message(
        conn,
        record=record,
        kind="request",
        request_id=None,
        parent_id=None,
        sender=str(record.get("actor", "")),
        sender_instance_id=str(record.get("actor_instance_id", "")),
        recipients=recipients,
        recipient_instance_ids=[str(value) for value in recipient_instance_ids],
        feature_id=str(payload.get("feature", "")),
        workflow_origin=workflow_origin,
        title=str(payload.get("title", "")),
        summary=None,
        body=body,
        body_authority=body_authority_for_payload(payload),
        body_fidelity=body_fidelity_for_payload(payload),
        status="open",
        meta=meta,
    )
    conn.execute(
        "INSERT INTO request_lifecycle("
        "request_id, lifecycle_state, opened_event_seq, opened_utc, "
        "activity_event_seq, activity_utc"
        ") VALUES (?, 'waiting_for_response', ?, ?, ?, ?)",
        (
            record["entity_id"],
            record["event_seq"],
            record["occurred_utc"],
            record["event_seq"],
            record["occurred_utc"],
        ),
    )
    if delegation is not None:
        generation = delegation["store_generation"]
        target_instance = resolve_agent_instance(conn, str(delegation["target_instance_handle"]))
        assert target_instance is not None
        conn.execute(
            """
            INSERT INTO human_action_delegations(
              request_id, action_id, action_revision_sha256, source_ref_json,
              store_id, store_event_seq, store_tail_event_sha256,
              target_instance_id, target_instance_handle, mandate, instructions,
              configuration_revision, delegation_revision_sha256, operation_key,
              actor, occurred_utc, event_seq
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(record["entity_id"]),
                str(delegation["action_id"]),
                str(delegation["action_revision_sha256"]),
                json_dumps(delegation["source_ref"]),
                str(generation["store_id"]),
                int(generation["event_seq"]),
                str(generation["tail_event_sha256"]),
                str(target_instance["id"]),
                str(delegation["target_instance_handle"]),
                str(delegation["mandate"]),
                str(delegation["instructions"]),
                str(delegation["configuration_revision_sha256"]),
                str(delegation["revision_sha256"]),
                str(delegation["operation_key"]),
                str(record.get("actor") or ""),
                str(record["occurred_utc"]),
                int(record["event_seq"]),
            ),
        )
    _insert_refs(conn, record["entity_id"], payload.get("refs", []))
    _project_message_provenance(conn, record, synthetic_edges=[])


def _project_agent_ruling_event(conn, record: dict[str, Any]) -> None:
    kind = str(record["kind"])
    ruling_id = str(record["entity_id"])
    raw_payload = record.get("payload", {})
    try:
        payload = validate_agent_ruling_event(
            kind,
            raw_payload,
            ruling_id=ruling_id,
        )
    except AgentRulingSchemaError as exc:
        raise AgentRulingStopLine(exc.code, exc.detail) from exc
    assert payload is not None
    if payload != raw_payload:
        raise AgentRulingStopLine(
            "AGENT_RULING_PAYLOAD_NONCANONICAL",
            ruling_id,
        )
    existing_operation = conn.execute(
        "SELECT ruling_id, event_kind, payload_json FROM agent_ruling_events WHERE operation_key=?",
        (str(payload["operation_key"]),),
    ).fetchone()
    if existing_operation is not None:
        raise AgentRulingStopLine(
            "AGENT_RULING_OPERATION_DUPLICATE",
            str(payload["operation_key"]),
        )
    current = conn.execute(
        "SELECT * FROM agent_rulings WHERE ruling_id=?",
        (ruling_id,),
    ).fetchone()
    if kind == "agent_ruling_recorded":
        if current is not None:
            raise AgentRulingStopLine("AGENT_RULING_ID_COLLISION", ruling_id)
        _validate_open_request_ruling_authority(conn, record, payload)
        _insert_agent_ruling_revision(conn, record, payload, revision_number=1)
        conn.execute(
            """
            INSERT INTO agent_rulings(
              ruling_id, contract_version, author, author_instance_id, request_id,
              question, ruling, targets_json, reversibility, disposition,
              assumptions_json, assumptions_none, authority_basis_json, work_ref_json,
              revisit_condition, alternatives_json, rationale, expected_consequence,
              verification, evidence_refs_json, revision_sha256, revision_number,
              lifecycle_state, requires_attention, acknowledged_utc, challenged_utc,
              created_utc, updated_utc, event_seq, meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                      1, 'active', 0, NULL, NULL, ?, ?, ?, '{}')
            """,
            _agent_ruling_row_values(record, payload),
        )
    elif kind == "agent_ruling_revised":
        if current is None:
            raise AgentRulingStopLine("AGENT_RULING_UNKNOWN", ruling_id)
        _require_current_ruling_revision(current, payload)
        _require_original_ruling_author(current, record)
        if str(current["lifecycle_state"]) == "withdrawn":
            raise AgentRulingStopLine("AGENT_RULING_WITHDRAWN", ruling_id)
        _validate_open_request_ruling_authority(conn, record, payload)
        revision_number = int(current["revision_number"]) + 1
        _insert_agent_ruling_revision(
            conn,
            record,
            payload,
            revision_number=revision_number,
        )
        conn.execute(
            """
            UPDATE agent_rulings SET
              request_id=?, question=?, ruling=?, targets_json=?, reversibility=?,
              disposition=?, assumptions_json=?, assumptions_none=?,
              authority_basis_json=?, work_ref_json=?, revisit_condition=?,
              alternatives_json=?, rationale=?, expected_consequence=?, verification=?,
              evidence_refs_json=?, revision_sha256=?, revision_number=?,
              updated_utc=?, event_seq=?
            WHERE ruling_id=?
            """,
            (
                str(payload["authority_basis"][0]["request_id"]),
                str(payload["question"]),
                str(payload["ruling"]),
                json_dumps(payload["targets"]),
                str(payload["reversibility"]),
                str(payload["disposition"]),
                json_dumps(payload["assumptions"]),
                int(bool(payload["assumptions_none"])),
                json_dumps(payload["authority_basis"]),
                json_dumps(payload["work_ref"]),
                str(payload.get("revisit_condition") or ""),
                json_dumps(payload.get("alternatives_considered", [])),
                str(payload.get("rationale") or ""),
                str(payload.get("expected_consequence") or ""),
                str(payload.get("verification") or ""),
                json_dumps(payload.get("evidence_refs", [])),
                str(payload["revision_sha256"]),
                revision_number,
                str(record["occurred_utc"]),
                int(record["event_seq"]),
                ruling_id,
            ),
        )
    else:
        if current is None:
            raise AgentRulingStopLine("AGENT_RULING_UNKNOWN", ruling_id)
        _require_current_ruling_revision(current, payload)
        if kind == "agent_ruling_withdrawn":
            _require_original_ruling_author(current, record)
            if str(current["lifecycle_state"]) == "withdrawn":
                raise AgentRulingStopLine("AGENT_RULING_WITHDRAWN", ruling_id)
            conn.execute(
                "UPDATE agent_rulings SET lifecycle_state='withdrawn', "
                "requires_attention=0, updated_utc=?, event_seq=? WHERE ruling_id=?",
                (record["occurred_utc"], record["event_seq"], ruling_id),
            )
        elif kind == "agent_ruling_acknowledged":
            if str(current["lifecycle_state"]) == "withdrawn":
                raise AgentRulingStopLine("AGENT_RULING_WITHDRAWN", ruling_id)
            conn.execute(
                "UPDATE agent_rulings SET acknowledged_utc=?, updated_utc=?, "
                "event_seq=? WHERE ruling_id=?",
                (
                    record["occurred_utc"],
                    record["occurred_utc"],
                    record["event_seq"],
                    ruling_id,
                ),
            )
        elif kind == "agent_ruling_challenged":
            if str(current["lifecycle_state"]) == "withdrawn":
                raise AgentRulingStopLine("AGENT_RULING_WITHDRAWN", ruling_id)
            conn.execute(
                "UPDATE agent_rulings SET challenged_utc=?, requires_attention=1, "
                "updated_utc=?, event_seq=? WHERE ruling_id=?",
                (
                    record["occurred_utc"],
                    record["occurred_utc"],
                    record["event_seq"],
                    ruling_id,
                ),
            )
    conn.execute(
        """
        INSERT INTO agent_ruling_events(
          event_id, ruling_id, event_kind, target_revision, operation_key,
          actor, actor_instance_id, reason, occurred_utc, payload_json, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(record["event_id"]),
            ruling_id,
            kind,
            str(payload.get("revision_sha256") or payload.get("expected_revision_sha256") or ""),
            str(payload["operation_key"]),
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(payload.get("reason") or payload.get("revision_reason") or ""),
            str(record["occurred_utc"]),
            json_dumps(payload),
            int(record["event_seq"]),
        ),
    )


def _project_human_action_event(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    """Project one configuration, action, lifecycle, or Attention event."""

    kind = str(record["kind"])
    action_id = str(record["entity_id"])
    raw_payload = record.get("payload", {})
    try:
        payload = validate_human_action_event(kind, raw_payload, action_id=action_id)
    except HumanActionSchemaError as exc:
        raise HumanActionStopLine(exc.code, exc.detail) from exc
    assert payload is not None
    if payload != raw_payload:
        raise HumanActionStopLine("HUMAN_ACTION_PAYLOAD_NONCANONICAL", action_id)
    if conn.execute(
        "SELECT 1 FROM human_action_events WHERE operation_key=?",
        (str(payload["operation_key"]),),
    ).fetchone():
        raise HumanActionStopLine("HUMAN_ACTION_OPERATION_DUPLICATE", str(payload["operation_key"]))

    if kind == "human_action_configuration_revised":
        _project_human_action_configuration(conn, record, payload, config)
    elif kind == "human_action_created":
        _project_human_action_created(conn, record, payload)
    else:
        current = conn.execute(
            "SELECT * FROM human_actions WHERE action_id=?", (action_id,)
        ).fetchone()
        if current is None:
            raise HumanActionStopLine("HUMAN_ACTION_UNKNOWN", action_id)
        _require_current_human_action_revision(current, payload)
        if kind == "human_action_revised":
            _project_human_action_revised(conn, record, payload, current)
        elif kind in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}:
            _project_human_action_maintenance(conn, record, payload, current, config)
        elif kind == "human_action_curated":
            _project_human_action_curated(conn, record, payload, current)
        elif kind == "human_action_human_pin_released":
            _project_human_action_pin_released(conn, record, payload, current)
        elif kind == "human_action_responded":
            _project_human_action_response(conn, record, payload, current)
        elif kind == "human_action_resolved":
            _project_human_action_resolution(conn, record, payload, current)
        elif kind == "human_action_withdrawn":
            _project_human_action_withdrawal(conn, record, payload, current)
        elif kind == "human_action_reopened":
            _project_human_action_reopen(conn, record, payload, current)

    conn.execute(
        """
        INSERT INTO human_action_events(
          event_id, action_id, event_kind, target_revision, operation_key,
          actor, actor_instance_id, reason, occurred_utc, payload_json, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(record["event_id"]),
            action_id,
            kind,
            str(
                payload.get("revision_sha256")
                or payload.get("curation_revision_sha256")
                or payload.get("expected_revision_sha256")
                or ""
            ),
            str(payload["operation_key"]),
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(payload.get("reason") or payload.get("revision_reason") or ""),
            str(record["occurred_utc"]),
            json_dumps(payload),
            int(record["event_seq"]),
        ),
    )
    _project_human_action_terminal_notification(conn, record, config)


def _project_human_action_terminal_notification(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    """Project an outcome intent when this event makes an action terminal."""

    kind = str(record["kind"])
    if kind not in {
        "human_action_created",
        "human_action_responded",
        "human_action_resolved",
    }:
        return
    action_id = str(record["entity_id"])
    action = conn.execute(
        "SELECT state, resolution_ref_json FROM human_actions WHERE action_id=?",
        (action_id,),
    ).fetchone()
    if action is None or str(action["state"]) != "resolved":
        return
    if kind == "human_action_responded":
        outcome = "answered"
        terminal_event_id = str(record["event_id"])
        terminal_event_seq = int(record["event_seq"])
        occurred_utc = str(record["occurred_utc"])
    elif kind == "human_action_resolved":
        outcome = "resolved"
        terminal_event_id = str(record["event_id"])
        terminal_event_seq = int(record["event_seq"])
        occurred_utc = str(record["occurred_utc"])
    else:
        resolution = json_loads(action["resolution_ref_json"], {})
        if not isinstance(resolution, dict) or resolution.get("kind") != (
            "decision_acceptance_event"
        ):
            return
        outcome = "resolved"
        terminal_event_id = str(resolution.get("event_id") or "")
        terminal_event_seq = int(resolution.get("event_seq") or 0)
        occurred_utc = str(resolution.get("occurred_utc") or "")
    _insert_agent_outcome_notification(
        conn,
        config,
        action_id=action_id,
        terminal_event_id=terminal_event_id,
        terminal_event_seq=terminal_event_seq,
        projected_event_seq=int(record["event_seq"]),
        outcome=outcome,
        occurred_utc=occurred_utc,
    )


def _insert_agent_outcome_notification(
    conn: sqlite3.Connection,
    config: AgentMeshConfig,
    *,
    action_id: str,
    terminal_event_id: str,
    terminal_event_seq: int,
    projected_event_seq: int,
    outcome: str,
    occurred_utc: str,
) -> None:
    original = conn.execute(
        "SELECT author_instance_id FROM human_action_revisions "
        "WHERE action_id=? AND revision_number=1",
        (action_id,),
    ).fetchone()
    if original is None:
        raise HumanActionStopLine("AGENT_NOTIFICATION_SOURCE_INVALID", action_id)
    creator_instance_id = str(original["author_instance_id"] or "").strip()
    target = (
        conn.execute(
            "SELECT id, participant, label, status FROM agent_instances WHERE id=?",
            (creator_instance_id,),
        ).fetchone()
        if creator_instance_id
        else None
    )
    try:
        notification = derive_agent_outcome_notification(
            store_id=str(config.store_id),
            action_id=action_id,
            terminal_event_id=terminal_event_id,
            terminal_event_seq=terminal_event_seq,
            projected_event_seq=projected_event_seq,
            outcome=outcome,
            occurred_utc=occurred_utc,
            creator_instance_id=creator_instance_id,
            target_instance=dict(target) if target is not None else None,
        )
    except AgentNotificationError as exc:
        raise HumanActionStopLine(exc.code, exc.detail) from exc
    if notification is None:
        return
    try:
        conn.execute(
            """
            INSERT INTO agent_outcome_notifications(
              notification_id, schema, source_action_id, terminal_event_id,
              terminal_event_seq, projected_event_seq, outcome, occurred_utc,
              target_instance_id, target_instance_handle, target_participant,
              state, reason_code, delivery_receipt_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                notification["notification_id"],
                notification["schema"],
                notification["source_action_id"],
                notification["terminal_event_id"],
                notification["terminal_event_seq"],
                notification["projected_event_seq"],
                notification["outcome"],
                notification["occurred_utc"],
                notification["target_instance_id"],
                notification["target_instance_handle"],
                notification["target_participant"],
                notification["state"],
                notification["reason_code"],
                notification["delivery_receipt_id"],
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise HumanActionStopLine(
            "AGENT_NOTIFICATION_ID_COLLISION",
            str(notification["notification_id"]),
        ) from exc


def _mark_agent_outcome_notifications_retired(conn: sqlite3.Connection, instance_id: str) -> None:
    """Apply explicit lifecycle evidence without overwriting any adapter receipt."""

    conn.execute(
        "UPDATE agent_outcome_notifications SET state='unsupported', "
        "reason_code='instance_retired' WHERE target_instance_id=? "
        "AND delivery_receipt_id IS NULL AND state='unavailable' "
        "AND reason_code='not_sent'",
        (instance_id,),
    )


def _project_agent_outcome_notification_event(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    payload = validate_agent_outcome_notification_receipt_event(
        str(record["kind"]),
        record.get("payload", {}),
        receipt_id=str(record["entity_id"]),
    )
    if payload is None:
        raise AgentNotificationError("AGENT_NOTIFICATION_RECEIPT_INVALID", str(record["kind"]))
    if str(record.get("actor") or "") not in config.identity.integration_registrars or str(
        record.get("actor_instance_id") or ""
    ):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_AUTHORITY_INVALID",
            "receipt events require a configured integration registrar",
        )
    notification_id = str(payload["notification_id"])
    if str(record.get("thread_id") or "") != notification_id:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID",
            "thread_id must identify the notification",
        )
    notification = conn.execute(
        "SELECT * FROM agent_outcome_notifications WHERE notification_id=?",
        (notification_id,),
    ).fetchone()
    if notification is None:
        raise AgentNotificationError("AGENT_NOTIFICATION_RECEIPT_SOURCE_UNKNOWN", notification_id)
    exact_bindings = {
        "source_terminal_event_id": str(notification["terminal_event_id"]),
        "target_instance_id": str(notification["target_instance_id"]),
    }
    mismatches = sorted(
        field for field, expected in exact_bindings.items() if str(payload[field]) != expected
    )
    if mismatches:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID",
            "mismatched fields: " + ", ".join(mismatches),
        )

    prior = conn.execute(
        "SELECT * FROM agent_outcome_notification_receipts "
        "WHERE notification_id=? ORDER BY event_seq, receipt_id",
        (notification_id,),
    ).fetchall()
    attempt_fields = (
        "target_instance_id",
        "target_instance_handle",
        "runtime_profile",
        "adapter_revision",
        "adapter_configuration_revision",
        "attempt_id",
        "idempotency_key",
        "digest_sha256",
        "digest_bytes",
    )
    if prior:
        first = prior[0]
        if (
            len(prior) != 1
            or str(first["outcome"]) != "accepted"
            or str(payload["outcome"]) == "accepted"
            or str(notification["state"]) != "queued"
            or str(notification["reason_code"]) != "adapter_accepted"
            or str(notification["delivery_receipt_id"] or "") != str(first["receipt_id"])
        ):
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_RECEIPT_TRANSITION_INVALID",
                notification_id,
            )
        mismatches = sorted(
            field for field in attempt_fields if str(payload[field]) != str(first[field])
        )
        if mismatches:
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_RECEIPT_BINDING_INVALID",
                "attempt changed fields: " + ", ".join(mismatches),
            )
    else:
        if (
            str(notification["state"]) != "unavailable"
            or str(notification["reason_code"]) != "not_sent"
            or notification["delivery_receipt_id"] is not None
            or str(payload["target_instance_handle"]) != str(notification["target_instance_handle"])
        ):
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_RECEIPT_TRANSITION_INVALID",
                notification_id,
            )
        target = conn.execute(
            "SELECT status FROM agent_instances WHERE id=?",
            (str(notification["target_instance_id"]),),
        ).fetchone()
        if target is None or str(target["status"]) != "active":
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_RECEIPT_TARGET_INACTIVE", notification_id
            )
        digest = build_agent_outcome_notification_delivery_digest(
            notification,
            project_key=str(config.project_key),
        )
        if str(payload["digest_sha256"]) != hashlib.sha256(digest).hexdigest() or int(
            payload["digest_bytes"]
        ) != len(digest):
            raise AgentNotificationError(
                "AGENT_NOTIFICATION_RECEIPT_DIGEST_INVALID", notification_id
            )

    outcome = str(payload["outcome"])
    state, reason_code = AGENT_OUTCOME_NOTIFICATION_RECEIPT_STATE[outcome]
    conn.execute(
        """
        INSERT INTO agent_outcome_notification_receipts(
          receipt_id, schema, notification_id, source_terminal_event_id,
          target_instance_id, target_instance_handle, runtime_profile,
          adapter_revision, adapter_configuration_revision, attempt_id,
          idempotency_key, digest_sha256, digest_bytes, outcome, state,
          reason_code, actor, event_id, occurred_utc, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            payload["receipt_id"],
            payload["schema"],
            notification_id,
            payload["source_terminal_event_id"],
            payload["target_instance_id"],
            payload["target_instance_handle"],
            payload["runtime_profile"],
            payload["adapter_revision"],
            payload["adapter_configuration_revision"],
            payload["attempt_id"],
            payload["idempotency_key"],
            payload["digest_sha256"],
            payload["digest_bytes"],
            outcome,
            state,
            reason_code,
            str(record["actor"]),
            str(record["event_id"]),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
        ),
    )
    conn.execute(
        "UPDATE agent_outcome_notifications SET state=?, reason_code=?, "
        "delivery_receipt_id=?, projected_event_seq=? WHERE notification_id=?",
        (
            state,
            reason_code,
            str(payload["receipt_id"]),
            int(record["event_seq"]),
            notification_id,
        ),
    )


def _project_human_action_configuration(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    if not has_persisted_direct_human_authority(
        kind=str(record["kind"]),
        actor=str(record.get("actor") or ""),
        payload=payload,
    ):
        raise HumanActionStopLine(
            "HUMAN_ACTION_HUMAN_AUTHORITY_INVALID", "configuration requires a human"
        )
    current = conn.execute(
        "SELECT revision_sha256 FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    expected = str(payload["expected_revision_sha256"])
    actual = str(current["revision_sha256"]) if current is not None else EMPTY_REVISION_SHA256
    if expected != actual:
        raise HumanActionStopLine(
            "HUMAN_ACTION_CONFIG_REVISION_STALE", f"expected={expected} current={actual}"
        )
    unknown_recipients = sorted(set(payload["recipients"]) - set(config.participants))
    if unknown_recipients:
        raise HumanActionStopLine(
            "HUMAN_ACTION_RECIPIENT_AUTHORITY_INVALID",
            "recipient must be an explicitly configured project participant: "
            + ", ".join(unknown_recipients),
        )
    for curator in payload["curators"]:
        instance = resolve_agent_instance(conn, str(curator["instance_handle"]))
        if instance is None or str(instance["status"]) != "active":
            raise HumanActionStopLine(
                "HUMAN_ACTION_CURATOR_INSTANCE_INVALID",
                str(curator["instance_handle"]),
            )
        if payload["wake"]["policy"] in {"wake_a0_a1", "wake_all"}:
            capabilities = set(json_loads(instance["capabilities_json"], []))
            if "addressed_instance_wake" not in capabilities:
                raise HumanActionStopLine(
                    "HUMAN_ACTION_CURATOR_WAKE_UNSUPPORTED",
                    str(curator["instance_handle"]),
                )
    conn.execute(
        """
        INSERT INTO human_action_configuration_revisions(
          revision_sha256, expected_revision_sha256, operation_key, payload_json,
          actor, event_id, occurred_utc, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(payload["revision_sha256"]),
            expected,
            str(payload["operation_key"]),
            json_dumps(payload),
            str(record.get("actor") or ""),
            str(record["event_id"]),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
        ),
    )
    conn.execute(
        """
        INSERT INTO human_action_configuration(
          singleton_id, revision_sha256, enabled, recipients_json, curators_json,
          wake_json, actor, occurred_utc, event_seq
        ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(singleton_id) DO UPDATE SET
          revision_sha256=excluded.revision_sha256,
          enabled=excluded.enabled,
          recipients_json=excluded.recipients_json,
          curators_json=excluded.curators_json,
          wake_json=excluded.wake_json,
          actor=excluded.actor,
          occurred_utc=excluded.occurred_utc,
          event_seq=excluded.event_seq
        """,
        (
            str(payload["revision_sha256"]),
            int(bool(payload["enabled"])),
            json_dumps(payload["recipients"]),
            json_dumps(payload["curators"]),
            json_dumps(payload["wake"]),
            str(record.get("actor") or ""),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
        ),
    )


def _project_human_action_created(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    action_id = str(record["entity_id"])
    if conn.execute("SELECT 1 FROM human_actions WHERE action_id=?", (action_id,)).fetchone():
        raise HumanActionStopLine("HUMAN_ACTION_ID_COLLISION", action_id)
    _require_current_human_action_configuration(conn, payload, recipient=str(payload["recipient"]))
    _require_current_reference(conn, payload["source_ref"], field="source_ref")
    for blocker in payload["blockers"]:
        _require_current_reference(conn, blocker["blocked_ref"], field="blocker")
    _validate_action_author(record, payload)
    _insert_human_action_revision(conn, record, payload, revision_number=1)
    attention = payload.get("initial_attention")
    human_authored = has_persisted_direct_human_authority(
        kind=str(record["kind"]),
        actor=str(record.get("actor") or ""),
        payload=payload,
    )
    curation_revision = EMPTY_REVISION_SHA256
    attention_code = None
    attention_reason = None
    attention_origin = None
    attention_actor = None
    attention_actor_instance_id = None
    human_pinned = 0
    if isinstance(attention, dict):
        attention_code = str(attention["code"])
        attention_reason = str(attention["reason"])
        attention_origin = "human_set" if human_authored else "suggested"
        attention_actor = str(record.get("actor") or "")
        attention_actor_instance_id = str(record.get("actor_instance_id") or "")
        human_pinned = int(human_authored)
        curation_material = {
            "expected_revision_sha256": str(payload["revision_sha256"]),
            "attention_code": attention_code,
            "relative_order": 0,
            "reason": attention_reason,
            "configuration_revision_sha256": str(payload["configuration_revision_sha256"]),
        }
        curation_revision = human_action_curation_revision_sha256(action_id, curation_material)
        _insert_human_action_curation(
            conn,
            record,
            action_revision=str(payload["revision_sha256"]),
            config_revision=str(payload["configuration_revision_sha256"]),
            attention_code=attention_code,
            reason=attention_reason,
            relative_order=0,
            origin=attention_origin,
            curation_revision=curation_revision,
            curation_number=1,
        )
    resolution = _qualifying_approval_resolution(conn, payload)
    state = "resolved" if resolution is not None else "pending"
    resolution_json = json_dumps(resolution) if resolution is not None else None
    resolved_by = str(resolution.get("actor") or "") if resolution is not None else None
    resolved_utc = str(resolution.get("occurred_utc") or "") if resolution is not None else None
    conn.execute(
        """
        INSERT INTO human_actions(
          action_id, contract_version, author, author_instance_id, recipient, kind,
          reason, ask, recommendation, choice_options_json, recommended_choice_id,
          consequence, source_ref_json,
          assumption_refs_json, local_assumptions_json, evidence_refs_json,
          blockers_json, urgency_json, configuration_revision, revision_sha256,
          revision_number, state, resolution_ref_json, resolved_by, resolved_utc,
          response_origin, response_text, response_ref_json, selected_choice_id,
          selected_choice_json, attention_code, attention_reason, attention_origin,
          attention_actor,
          attention_actor_instance_id, relative_order, curation_revision_sha256,
          human_pinned, created_utc, updated_utc, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1,
                  ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?, 0,
                  ?, ?, ?, ?, ?)
        """,
        (
            action_id,
            HUMAN_ACTION_SCHEMA,
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(payload["recipient"]),
            str(payload["kind"]),
            str(payload["reason"]),
            str(payload["ask"]),
            str(payload.get("recommendation") or ""),
            json_dumps(payload.get("choice_options", [])),
            str(payload.get("recommended_choice_id") or "") or None,
            str(payload["consequence"]),
            json_dumps(payload["source_ref"]),
            json_dumps(payload["assumption_refs"]),
            json_dumps(payload["local_assumptions"]),
            json_dumps(payload["evidence_refs"]),
            json_dumps(payload["blockers"]),
            json_dumps(payload["urgency"]),
            str(payload["configuration_revision_sha256"]),
            str(payload["revision_sha256"]),
            state,
            resolution_json,
            resolved_by,
            resolved_utc,
            attention_code,
            attention_reason,
            attention_origin,
            attention_actor,
            attention_actor_instance_id,
            curation_revision,
            human_pinned,
            str(record["occurred_utc"]),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
        ),
    )
    if payload["schema"] in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3}:
        conn.execute(
            "UPDATE human_actions SET contract_version=?, questions_json=?, ask_evidence_json=? WHERE action_id=?",
            (str(payload["schema"]), json_dumps(payload.get("questions", [])),
             json_dumps({key: payload[key] for key in ("media_refs", "text_diff_ref", "text_diff_assets") if key in payload}), action_id),
        )


def _project_human_action_revised(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", str(current["action_id"]))
    _require_original_human_action_author(current, record)
    _require_current_human_action_configuration(conn, payload, recipient=str(payload["recipient"]))
    _require_current_reference(conn, payload["source_ref"], field="source_ref")
    for blocker in payload["blockers"]:
        _require_current_reference(conn, blocker["blocked_ref"], field="blocker")
    revision_number = int(current["revision_number"]) + 1
    _insert_human_action_revision(conn, record, payload, revision_number=revision_number)
    conn.execute(
        """
        UPDATE human_actions SET recipient=?, kind=?, reason=?, ask=?, recommendation=?,
          choice_options_json=?, recommended_choice_id=?, consequence=?,
          source_ref_json=?, assumption_refs_json=?,
          local_assumptions_json=?, evidence_refs_json=?, blockers_json=?, urgency_json=?,
          configuration_revision=?, revision_sha256=?, revision_number=?, updated_utc=?,
          event_seq=? WHERE action_id=?
        """,
        (
            str(payload["recipient"]),
            str(payload["kind"]),
            str(payload["reason"]),
            str(payload["ask"]),
            str(payload.get("recommendation") or ""),
            json_dumps(payload.get("choice_options", [])),
            str(payload.get("recommended_choice_id") or "") or None,
            str(payload["consequence"]),
            json_dumps(payload["source_ref"]),
            json_dumps(payload["assumption_refs"]),
            json_dumps(payload["local_assumptions"]),
            json_dumps(payload["evidence_refs"]),
            json_dumps(payload["blockers"]),
            json_dumps(payload["urgency"]),
            str(payload["configuration_revision_sha256"]),
            str(payload["revision_sha256"]),
            revision_number,
            str(record["occurred_utc"]),
            int(record["event_seq"]),
            str(record["entity_id"]),
        ),
    )
    conn.execute(
        "UPDATE human_actions SET contract_version=?, questions_json=?, ask_evidence_json=? WHERE action_id=?",
        (str(payload["schema"]), json_dumps(payload.get("questions", [])),
         json_dumps({key: payload[key] for key in ("media_refs", "text_diff_ref", "text_diff_assets") if key in payload}), str(record["entity_id"])),
    )


def _project_human_action_maintenance(
    conn: sqlite3.Connection, record: dict[str, Any], payload: dict[str, Any],
    current: sqlite3.Row, config: AgentMeshConfig,
) -> None:
    """Replay maintenance against preceding canonical role and action state."""
    action_id = str(current["action_id"])
    if str(payload["expected_store_id"]) != str(config.store_id):
        raise HumanActionStopLine("HUMAN_ACTION_STORE_MISMATCH", action_id)
    if str(current["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", action_id)
    if bool(current["human_pinned"]):
        raise HumanActionStopLine("HUMAN_ACTION_ATTENTION_HUMAN_PINNED", action_id)
    if str(current["curation_revision_sha256"]) != str(payload["expected_curation_revision_sha256"]):
        raise HumanActionStopLine("HUMAN_ACTION_CURATION_REVISION_STALE", action_id)
    creator_id = str(current["author_instance_id"] or "")
    if not creator_id.startswith("AI-") or str(current["author"] or "") == str(current["recipient"]):
        raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_TARGET_INVALID", action_id)
    original = conn.execute(
        "SELECT event_kind,actor_instance_id,payload_json FROM human_action_events "
        "WHERE action_id=? ORDER BY event_seq LIMIT 1", (action_id,),
    ).fetchone()
    if (original is None or original["event_kind"] != "human_action_created"
            or str(original["actor_instance_id"] or "") != creator_id):
        raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_TARGET_INVALID", action_id)
    _require_current_human_action_configuration(
        conn, payload, recipient=str(current["recipient"]),
    )
    instance_id = str(record.get("actor_instance_id") or "")
    actor = str(record.get("actor") or "")
    instance = conn.execute(
        "SELECT participant FROM agent_instances WHERE id=?", (instance_id,),
    ).fetchone()
    if (instance is None or str(instance["participant"]) != actor
            or not maintenance_role_eligibility(
                conn, actor_instance_id=instance_id,
                recipient=str(current["recipient"]),
            )):
        raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_ROLE_REQUIRED", action_id)
    operation = (
        "maintain_revise" if record["kind"] == "human_action_maintain_revised"
        else "maintain_withdraw"
    )
    if operation == "maintain_withdraw":
        conn.execute(
            "UPDATE human_actions SET state='withdrawn',updated_utc=?,event_seq=? WHERE action_id=?",
            (str(record["occurred_utc"]), int(record["event_seq"]), action_id),
        )
        return
    if (str(current["kind"]) not in {"information", "action", "review"}
            or json_loads(current["choice_options_json"], [])
            or json_loads(current["questions_json"], [])
            or current["recommended_choice_id"]):
        raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_KIND_INVALID", action_id)
    previous = conn.execute(
        "SELECT payload_json FROM human_action_revisions WHERE action_id=? "
        "ORDER BY revision_number DESC LIMIT 1", (action_id,),
    ).fetchone()
    if previous is None:
        raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_TARGET_INVALID", action_id)
    content = json_loads(previous["payload_json"], {})
    _require_current_reference(conn, content["source_ref"], field="source_ref")
    for blocker in content["blockers"]:
        _require_current_reference(conn, blocker["blocked_ref"], field="blocker")
    changes = payload["changes"]
    try:
        suffix = maintenance_clarification_suffix(
            content["source_ref"], action_schema=content["schema"],
        )
    except HumanActionSchemaError as exc:
        raise HumanActionStopLine(exc.code, exc.detail) from exc
    for field, replacement in changes.items():
        prior = str(current[field] or "")
        if not prior or prior.endswith(suffix) or replacement != prior + suffix:
            raise HumanActionStopLine(
                "HUMAN_ACTION_MAINTENANCE_SEMANTIC_SCOPE",
                f"changes.{field}: only generated source clarification is permitted; "
                "substantive revisions must go to the original author",
            )
    # A maintenance event retains the authored action's contract and its byte
    # ceilings. Its own 4096-byte delta field is not permission to turn a v1
    # reason (2048 bytes) into an invalid v1 revision. Validate the complete
    # merged authored shape before retaining the distinct maintenance hash.
    from agent_mesh.core.human_actions import normalize_human_action_payload
    candidate = {key: value for key, value in content.items()
                 if key not in {"revision_sha256", "mcp_operation", "mcp_request",
                                "expected_revision_sha256", "revision_reason"}}
    candidate.update(changes)
    candidate["configuration_revision_sha256"] = payload["configuration_revision_sha256"]
    candidate["operation_key"] = payload["operation_key"]
    candidate["expected_revision_sha256"] = str(current["revision_sha256"])
    candidate["revision_reason"] = payload["reason"]
    try:
        normalize_human_action_payload(candidate, action_id=action_id,
                                       expected_kind="human_action_revised")
    except HumanActionSchemaError as exc:
        raise HumanActionStopLine(exc.code, exc.detail) from exc
    content.update(changes)
    content.pop("mcp_operation", None)
    content.pop("mcp_request", None)
    content["revision_sha256"] = payload["revision_sha256"]
    content["operation_key"] = payload["operation_key"]
    content["configuration_revision_sha256"] = payload["configuration_revision_sha256"]
    _insert_human_action_revision(
        conn, record, content, revision_number=int(current["revision_number"]) + 1,
    )
    assignments = ",".join(f"{field}=?" for field in sorted(changes))
    conn.execute(
        f"UPDATE human_actions SET {assignments},revision_sha256=?,revision_number=?,"
        "updated_utc=?,event_seq=? WHERE action_id=?",
        (*[changes[field] for field in sorted(changes)], payload["revision_sha256"],
         int(current["revision_number"]) + 1, str(record["occurred_utc"]),
         int(record["event_seq"]), action_id),
    )


def _project_human_action_curated(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", str(current["action_id"]))
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    expected_curation = str(payload["expected_curation_revision_sha256"])
    if expected_curation != str(current["curation_revision_sha256"]):
        raise HumanActionStopLine("HUMAN_ACTION_CURATION_REVISION_STALE", str(current["action_id"]))
    human_actor = has_persisted_direct_human_authority(
        kind=str(record["kind"]),
        actor=str(record.get("actor") or ""),
        payload=payload,
    )
    if human_actor:
        if str(record.get("actor") or "") != str(current["recipient"]):
            raise HumanActionStopLine(
                "HUMAN_ACTION_RECIPIENT_AUTHORITY_INVALID", str(record.get("actor") or "")
            )
        origin = "human_set"
        pinned = 1
    else:
        _require_curator_authority(conn, record, current)
        if bool(current["human_pinned"]):
            raise HumanActionStopLine(
                "HUMAN_ACTION_ATTENTION_HUMAN_PINNED", str(current["action_id"])
            )
        origin = "curated"
        pinned = 0
    if str(payload["attention_code"]) == "A1":
        blockers = json_loads(current["blockers_json"], [])
        if not blockers:
            author_instance = conn.execute(
                "SELECT label FROM agent_instances WHERE id=?",
                (str(current["author_instance_id"] or ""),),
            ).fetchone()
            author = (
                str(author_instance["label"])
                if author_instance is not None
                else str(current["author"])
            )
            raise HumanActionStopLine(
                "HUMAN_ACTION_ATTENTION_INVALID",
                "attention_code=A1 requires at least one validated blockers[] item on "
                f"the current action; accepted item shape: {HUMAN_ACTION_BLOCKER_ITEM_SHAPE}. "
                f"Ask original author {author} to revise {current['action_id']} with the "
                "exact blocker and urgency.value=blocking_now using "
                "agent-mesh human-action revise; curation cannot add blockers.",
            )
    count = int(
        conn.execute(
            "SELECT COUNT(*) FROM human_action_curations WHERE action_id=?",
            (str(current["action_id"]),),
        ).fetchone()[0]
    )
    _insert_human_action_curation(
        conn,
        record,
        action_revision=str(current["revision_sha256"]),
        config_revision=str(payload["configuration_revision_sha256"]),
        attention_code=str(payload["attention_code"]),
        reason=str(payload["reason"]),
        relative_order=int(payload["relative_order"]),
        origin=origin,
        curation_revision=str(payload["curation_revision_sha256"]),
        curation_number=count + 1,
    )
    conn.execute(
        """
        UPDATE human_actions SET attention_code=?, attention_reason=?, attention_origin=?,
          attention_actor=?, attention_actor_instance_id=?, relative_order=?,
          curation_revision_sha256=?, human_pinned=?, updated_utc=?, event_seq=?
        WHERE action_id=?
        """,
        (
            str(payload["attention_code"]),
            str(payload["reason"]),
            origin,
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            int(payload["relative_order"]),
            str(payload["curation_revision_sha256"]),
            pinned,
            str(record["occurred_utc"]),
            int(record["event_seq"]),
            str(current["action_id"]),
        ),
    )


def _project_human_action_pin_released(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    _require_direct_recipient(record, payload, current)
    if not bool(current["human_pinned"]):
        raise HumanActionStopLine("HUMAN_ACTION_ATTENTION_NOT_PINNED", str(current["action_id"]))
    conn.execute(
        "UPDATE human_actions SET human_pinned=0, attention_origin='human_released', "
        "updated_utc=?, event_seq=? WHERE action_id=?",
        (str(record["occurred_utc"]), int(record["event_seq"]), str(current["action_id"])),
    )


def _project_human_action_response(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", str(current["action_id"]))
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    questions = json_loads(current["questions_json"], [])
    if questions and payload["schema"] != HUMAN_ACTION_RESPONSE_SCHEMA_V3:
        raise HumanActionStopLine("HUMAN_ACTION_GROUPED_RESPONSE_REQUIRED", str(current["action_id"]))
    if payload["schema"] == HUMAN_ACTION_RESPONSE_SCHEMA_V3:
        if current["contract_version"] not in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3} or current["kind"] != "choice" or not questions:
            raise HumanActionStopLine("HUMAN_ACTION_GROUPED_REVISION_INVALID", str(current["action_id"]))
        if payload["response_origin"] != "direct_recipient":
            raise HumanActionStopLine("HUMAN_ACTION_GROUPED_DIRECT_RECIPIENT_REQUIRED", str(current["action_id"]))
        _require_direct_recipient(record, payload, current)
        _require_current_reference(conn, json_loads(current["source_ref_json"], {}), field="source_ref")
        answers = payload["selected_answers"]
        if len(answers) != len(questions):
            raise HumanActionStopLine("HUMAN_ACTION_GROUPED_ANSWERS_INCOMPLETE", str(current["action_id"]))
        for answer, question in zip(answers, questions):
            matching = next((option for option in question["options"] if option["id"] == answer["selected_choice_id"]), None)
            if answer["question_id"] != question["id"] or matching is None or answer["selected_option"] != matching:
                raise HumanActionStopLine("HUMAN_ACTION_CHOICE_REVISION_STALE", str(current["action_id"]))
        resolution = {"kind": "human_action_response_event", "event_id": str(record["event_id"])}
        conn.execute(
            "UPDATE human_actions SET state='resolved', resolution_ref_json=?, resolved_by=?, "
            "resolved_utc=?, response_origin='direct_recipient', response_text=NULL, response_ref_json=NULL, "
            "selected_choice_id=NULL, selected_choice_json=NULL, selected_answers_json=?, updated_utc=?, event_seq=? "
            "WHERE action_id=?",
            (json_dumps(resolution), str(record.get("actor") or ""), str(record["occurred_utc"]),
             json_dumps(answers), str(record["occurred_utc"]), int(record["event_seq"]), str(current["action_id"])),
        )
        return
    origin = str(payload["response_origin"])
    if origin == "direct_recipient":
        _require_direct_recipient(record, payload, current)
        if str(current["kind"]) == "approval":
            raise HumanActionStopLine(
                "HUMAN_ACTION_APPROVAL_NATIVE_EVIDENCE_REQUIRED",
                str(current["action_id"]),
            )
        selected_choice_id = str(payload.get("selected_choice_id") or "")
        selected_choice = payload.get("selected_choice")
        if selected_choice_id:
            if str(current["kind"]) != "choice":
                raise HumanActionStopLine(
                    "HUMAN_ACTION_CHOICE_RESPONSE_INVALID",
                    "typed selections are available only for choice actions",
                )
            options = json_loads(current["choice_options_json"], [])
            matching = next(
                (
                    option
                    for option in options
                    if isinstance(option, dict)
                    and str(option.get("id") or "") == selected_choice_id
                ),
                None,
            )
            if matching is None or selected_choice != matching:
                raise HumanActionStopLine(
                    "HUMAN_ACTION_CHOICE_REVISION_STALE",
                    "the selected option is not part of the exact current action revision",
                )
        resolution = {
            "kind": "human_action_response_event",
            "event_id": str(record["event_id"]),
        }
        conn.execute(
            """
            UPDATE human_actions SET state='resolved', resolution_ref_json=?,
              resolved_by=?, resolved_utc=?, response_origin=?, response_text=?,
              response_ref_json=NULL, selected_choice_id=?, selected_choice_json=?,
              updated_utc=?, event_seq=? WHERE action_id=?
            """,
            (
                json_dumps(resolution),
                str(record.get("actor") or ""),
                str(record["occurred_utc"]),
                origin,
                str(payload["response_text"]),
                selected_choice_id or None,
                json_dumps(selected_choice) if selected_choice_id else None,
                str(record["occurred_utc"]),
                int(record["event_seq"]),
                str(current["action_id"]),
            ),
        )
    else:
        _require_current_reference(conn, payload["response_ref"], field="response_ref")
        conn.execute(
            "UPDATE human_actions SET response_origin=?, response_text=NULL, "
            "response_ref_json=?, selected_choice_id=NULL, selected_choice_json=NULL, "
            "updated_utc=?, event_seq=? WHERE action_id=?",
            (
                origin,
                json_dumps(payload["response_ref"]),
                str(record["occurred_utc"]),
                int(record["event_seq"]),
                str(current["action_id"]),
            ),
        )


def _project_human_action_resolution(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) != "pending":
        raise HumanActionStopLine("HUMAN_ACTION_NOT_PENDING", str(current["action_id"]))
    if json_loads(current["questions_json"], []):
        raise HumanActionStopLine("HUMAN_ACTION_GROUPED_RESPONSE_REQUIRED", str(current["action_id"]))
    if str(current["kind"]) == "approval":
        raise HumanActionStopLine(
            "HUMAN_ACTION_APPROVAL_NATIVE_EVIDENCE_REQUIRED", str(current["action_id"])
        )
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    _require_direct_recipient(record, payload, current)
    _require_current_reference(conn, payload["resolution_ref"], field="resolution_ref")
    conn.execute(
        """
        UPDATE human_actions SET state='resolved', resolution_ref_json=?, resolved_by=?,
          resolved_utc=?, updated_utc=?, event_seq=? WHERE action_id=?
        """,
        (
            json_dumps(payload["resolution_ref"]),
            str(record.get("actor") or ""),
            str(record["occurred_utc"]),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
            str(current["action_id"]),
        ),
    )


def _project_human_action_withdrawal(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) == "withdrawn":
        raise HumanActionStopLine("HUMAN_ACTION_WITHDRAWN", str(current["action_id"]))
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    if has_persisted_direct_human_authority(
        kind=str(record["kind"]), actor=str(record.get("actor") or ""), payload=payload
    ):
        _require_direct_recipient(record, payload, current)
    else:
        _require_original_human_action_author(current, record)
    conn.execute(
        "UPDATE human_actions SET state='withdrawn', updated_utc=?, event_seq=? WHERE action_id=?",
        (str(record["occurred_utc"]), int(record["event_seq"]), str(current["action_id"])),
    )


def _project_human_action_reopen(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    current: sqlite3.Row,
) -> None:
    if str(current["state"]) == "pending":
        raise HumanActionStopLine("HUMAN_ACTION_ALREADY_PENDING", str(current["action_id"]))
    _require_current_human_action_configuration(conn, payload, recipient=str(current["recipient"]))
    if has_persisted_direct_human_authority(
        kind=str(record["kind"]), actor=str(record.get("actor") or ""), payload=payload
    ):
        _require_direct_recipient(record, payload, current)
    else:
        _require_original_human_action_author(current, record)
    action_payload = json_loads(
        conn.execute(
            "SELECT payload_json FROM human_action_revisions WHERE action_id=? "
            "ORDER BY revision_number DESC LIMIT 1",
            (str(current["action_id"]),),
        ).fetchone()[0],
        {},
    )
    if (
        str(current["kind"]) == "approval"
        and _qualifying_approval_resolution(conn, action_payload) is not None
    ):
        raise HumanActionStopLine(
            "HUMAN_ACTION_APPROVAL_ALREADY_SATISFIED", str(current["action_id"])
        )
    conn.execute(
        """
        UPDATE human_actions SET state='pending', resolution_ref_json=NULL,
          resolved_by=NULL, resolved_utc=NULL, response_origin=NULL,
          response_text=NULL, response_ref_json=NULL, selected_answers_json=NULL,
          updated_utc=?, event_seq=?
        WHERE action_id=?
        """,
        (str(record["occurred_utc"]), int(record["event_seq"]), str(current["action_id"])),
    )


def _project_handoff_event(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    try:
        payload = validate_handoff_event(
            str(record["kind"]), record.get("payload", {}), handoff_id=str(record["entity_id"])
        )
    except HandoffSchemaError as exc:
        raise HandoffStopLine(exc.code, exc.detail) from exc
    if payload is None:
        raise HandoffStopLine("HANDOFF_EVENT_INVALID", str(record["kind"]))
    handoff_id = str(record["entity_id"])
    if conn.execute("SELECT 1 FROM handoffs WHERE handoff_id=?", (handoff_id,)).fetchone():
        raise HandoffStopLine("HANDOFF_ID_COLLISION", handoff_id)
    if str(payload["project_key"]) != str(config.project_key) or str(payload["store_id"]) != str(
        config.store_id
    ):
        raise HandoffStopLine("HANDOFF_PROJECT_BINDING_INVALID", handoff_id)
    if int(payload["expected_event_seq"]) != int(record["event_seq"]) - 1 or str(
        payload["expected_tail_event_sha256"]
    ) != str(record.get("prev_event_hash") or ""):
        raise HandoffStopLine("HANDOFF_STORE_GENERATION_STALE", handoff_id)
    supersedes = str(payload.get("supersedes") or "")
    if supersedes:
        prior = conn.execute(
            "SELECT lane FROM handoffs WHERE handoff_id=?", (supersedes,)
        ).fetchone()
        if prior is None:
            raise HandoffStopLine("HANDOFF_SUPERSEDES_UNKNOWN", supersedes)
        if str(prior["lane"]) != str(payload["lane"]):
            raise HandoffStopLine("HANDOFF_LANE_MISMATCH", supersedes)
        if conn.execute("SELECT 1 FROM handoffs WHERE supersedes=?", (supersedes,)).fetchone():
            raise HandoffStopLine("HANDOFF_SUPERSEDES_FORK", supersedes)
    for index, reference in enumerate(payload["refs"]):
        _validate_handoff_reference(conn, reference, field=f"refs[{index}]")
    for claim_index, claim in enumerate(payload["verified_completed"]):
        for ref_index, reference in enumerate(claim["evidence_refs"]):
            _validate_handoff_reference(
                conn,
                reference,
                field=f"verified_completed[{claim_index}].evidence_refs[{ref_index}]",
            )
    for step_index, step in enumerate(payload.get("next_work", [])):
        reference = step.get("backlog_ref")
        if reference is not None:
            _validate_handoff_reference(
                conn,
                reference,
                field=f"next_work[{step_index}].backlog_ref",
            )
    content = {key: payload[key] for key in HANDOFF_CONTENT_FIELDS if key in payload}
    context = {key: payload[key] for key in HANDOFF_CONTEXT_FIELDS if key in payload}
    conn.execute(
        """
        INSERT INTO handoffs(
          handoff_id, contract_version, lane, objective, verified_completed_summary,
          verified_completed_json, stop_line, open_questions_json, next_safe_action, refs_json,
          assumptions_json, risks_json, unverified_notes_json, context_json, supersedes,
          git_snapshot_sha256, project_key, store_id, cursor_event_seq,
          cursor_event_sha256, revision_sha256, authored_sha256, operation_key,
          actor, actor_instance_id, event_id, created_utc, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            handoff_id,
            str(payload["schema"]),
            str(payload["lane"]),
            str(payload["objective"]),
            str(payload["verified_completed_summary"]),
            json_dumps(payload["verified_completed"]),
            str(payload["stop_line"]),
            json_dumps(payload["open_questions"]),
            str(payload["next_safe_action"]),
            json_dumps(payload["refs"]),
            json_dumps(payload["assumptions"]),
            json_dumps(payload["risks"]),
            json_dumps(payload["unverified_notes"]),
            json_dumps(context),
            supersedes,
            str(payload.get("git_snapshot_sha256") or ""),
            str(payload["project_key"]),
            str(payload["store_id"]),
            int(record["event_seq"]),
            hash_event_line(canonical_json(record) + b"\n"),
            str(payload["revision_sha256"]),
            handoff_authored_sha256(content),
            str(payload["operation_key"]),
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(record["event_id"]),
            str(record["occurred_utc"]),
            int(record["event_seq"]),
        ),
    )
    reference_rows: list[tuple[str, int, str, str]] = []
    reference_rows.extend(
        (handoff_id, index, "context", json_dumps(reference))
        for index, reference in enumerate(payload["refs"])
    )
    for claim_index, claim in enumerate(payload["verified_completed"]):
        reference_rows.extend(
            (
                handoff_id,
                ref_index,
                f"verified_completed:{claim_index}",
                json_dumps(reference),
            )
            for ref_index, reference in enumerate(claim["evidence_refs"])
        )
    reference_rows.extend(
        (handoff_id, step_index, "next_work", json_dumps(step["backlog_ref"]))
        for step_index, step in enumerate(payload.get("next_work", []))
        if step.get("backlog_ref") is not None
    )
    conn.executemany(
        "INSERT INTO handoff_references(handoff_id, ref_index, relation, ref_json) "
        "VALUES (?, ?, ?, ?)",
        reference_rows,
    )


def _validate_handoff_reference(
    conn: sqlite3.Connection,
    reference: dict[str, Any],
    *,
    field: str,
) -> None:
    if str(reference.get("kind") or "") == "canonical_reference":
        actual = _canonical_reference_revision(
            conn,
            str(reference.get("domain") or ""),
            str(reference.get("public_id") or ""),
        )
        if actual is None:
            raise HandoffStopLine("HANDOFF_REFERENCE_UNKNOWN", field)
        if actual != str(reference.get("revision_sha256") or ""):
            raise HandoffStopLine("HANDOFF_REFERENCE_REVISION_STALE", field)
    # Artifact syntax and its recorded digest were validated by the closed
    # schema. Present filesystem contents are admission/read concerns, never
    # requirements for replaying a historical event.


def _require_current_human_action_configuration(
    conn: sqlite3.Connection,
    payload: dict[str, Any],
    *,
    recipient: str,
) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM human_action_configuration WHERE singleton_id=1").fetchone()
    if row is None or not bool(row["enabled"]):
        raise HumanActionStopLine("HUMAN_ACTION_DOMAIN_DISABLED", recipient)
    supplied = str(payload["configuration_revision_sha256"])
    if supplied != str(row["revision_sha256"]):
        raise HumanActionStopLine("HUMAN_ACTION_CONFIG_REVISION_STALE", recipient)
    if recipient not in set(json_loads(row["recipients_json"], [])):
        raise HumanActionStopLine("HUMAN_ACTION_RECIPIENT_NOT_CONFIGURED", recipient)
    return row


def _validate_action_author(record: dict[str, Any], payload: dict[str, Any]) -> None:
    if has_persisted_direct_human_authority(
        kind=str(record["kind"]), actor=str(record.get("actor") or ""), payload=payload
    ):
        if str(record.get("actor") or "") != str(payload["recipient"]):
            raise HumanActionStopLine(
                "HUMAN_ACTION_RECIPIENT_AUTHORITY_INVALID", str(record.get("actor") or "")
            )
        return
    if not str(record.get("actor_instance_id") or ""):
        raise HumanActionStopLine(
            "HUMAN_ACTION_AUTHOR_INSTANCE_REQUIRED", str(record.get("actor") or "")
        )


def _require_original_human_action_author(current: sqlite3.Row, record: dict[str, Any]) -> None:
    if str(record.get("actor") or "") != str(current["author"]) or str(
        record.get("actor_instance_id") or ""
    ) != str(current["author_instance_id"] or ""):
        raise HumanActionStopLine("HUMAN_ACTION_AUTHOR_MISMATCH", str(current["action_id"]))


def _require_direct_recipient(
    record: dict[str, Any], payload: dict[str, Any], current: sqlite3.Row
) -> None:
    if not has_persisted_direct_human_authority(
        kind=str(record["kind"]), actor=str(record.get("actor") or ""), payload=payload
    ) or str(record.get("actor") or "") != str(current["recipient"]):
        raise HumanActionStopLine(
            "HUMAN_ACTION_RECIPIENT_AUTHORITY_INVALID", str(record.get("actor") or "")
        )


def _require_curator_authority(
    conn: sqlite3.Connection, record: dict[str, Any], current: sqlite3.Row
) -> None:
    instance_id = str(record.get("actor_instance_id") or "")
    instance = conn.execute(
        "SELECT label, status FROM agent_instances WHERE id=?", (instance_id,)
    ).fetchone()
    if instance is None or str(instance["status"]) != "active":
        raise HumanActionStopLine("HUMAN_ACTION_CURATOR_AUTHORITY_INVALID", instance_id)
    config_row = conn.execute(
        "SELECT curators_json FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    curators = json_loads(config_row["curators_json"], []) if config_row else []
    handle = str(instance["label"])
    authorized = any(
        str(item.get("instance_handle") or "") == handle
        and str(current["recipient"]) in set(item.get("recipients", []))
        for item in curators
        if isinstance(item, dict)
    )
    if not authorized:
        raise HumanActionStopLine("HUMAN_ACTION_CURATOR_AUTHORITY_INVALID", handle)


def _require_current_human_action_revision(current: sqlite3.Row, payload: dict[str, Any]) -> None:
    if str(payload["expected_revision_sha256"]) != str(current["revision_sha256"]):
        raise HumanActionStopLine("HUMAN_ACTION_REVISION_STALE", str(current["action_id"]))


def _insert_human_action_revision(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    payload: dict[str, Any],
    *,
    revision_number: int,
) -> None:
    conn.execute(
        """
        INSERT INTO human_action_revisions(
          action_id, revision_number, revision_sha256, operation_key, payload_json,
          authored_utc, author, author_instance_id, event_id, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(record["entity_id"]),
            revision_number,
            str(payload["revision_sha256"]),
            str(payload["operation_key"]),
            json_dumps(payload),
            str(record["occurred_utc"]),
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(record["event_id"]),
            int(record["event_seq"]),
        ),
    )


def _insert_human_action_curation(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    *,
    action_revision: str,
    config_revision: str,
    attention_code: str,
    reason: str,
    relative_order: int,
    origin: str,
    curation_revision: str,
    curation_number: int,
) -> None:
    if attention_code not in ATTENTION_CODES:
        raise HumanActionStopLine("HUMAN_ACTION_ATTENTION_INVALID", attention_code)
    conn.execute(
        """
        INSERT INTO human_action_curations(
          action_id, curation_number, curation_revision_sha256,
          action_revision_sha256, configuration_revision, attention_code,
          reason, relative_order, origin, actor, actor_instance_id,
          occurred_utc, event_id, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(record["entity_id"]),
            curation_number,
            curation_revision,
            action_revision,
            config_revision,
            attention_code,
            reason,
            relative_order,
            origin,
            str(record.get("actor") or ""),
            str(record.get("actor_instance_id") or ""),
            str(record["occurred_utc"]),
            str(record["event_id"]),
            int(record["event_seq"]),
        ),
    )


def _require_current_reference(
    conn: sqlite3.Connection, reference: dict[str, Any], *, field: str
) -> None:
    if str(reference.get("kind") or "") == "external_reference":
        return
    domain = str(reference.get("domain") or "")
    public_id = str(reference.get("public_id") or "")
    expected = str(reference.get("revision_sha256") or "")
    actual = _canonical_reference_revision(conn, domain, public_id)
    if actual is None:
        raise HumanActionStopLine("HUMAN_ACTION_REFERENCE_UNKNOWN", f"{field}:{domain}:{public_id}")
    if actual != expected:
        raise HumanActionStopLine(
            "HUMAN_ACTION_REFERENCE_REVISION_STALE", f"{field}:{domain}:{public_id}"
        )


def _canonical_reference_revision(
    conn: sqlite3.Connection, domain: str, public_id: str
) -> str | None:
    if domain == "decision":
        dec_ulid = resolve_decision(conn, public_id)
        row = (
            conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
            if dec_ulid
            else None
        )
        return decision_revision_sha_from_projection(conn, row) if row is not None else None
    if domain in {"request", "response"}:
        kind = "request" if domain == "request" else "response"
        row = conn.execute(
            "SELECT body_sha FROM messages WHERE id=? AND kind=?", (public_id, kind)
        ).fetchone()
        return str(row["body_sha"]) if row is not None else None
    if domain == "agent_ruling":
        row = conn.execute(
            "SELECT revision_sha256 FROM agent_rulings WHERE ruling_id=?", (public_id,)
        ).fetchone()
        return str(row["revision_sha256"]) if row is not None else None
    if domain == "human_action":
        row = conn.execute(
            "SELECT revision_sha256 FROM human_actions WHERE action_id=?", (public_id,)
        ).fetchone()
        return str(row["revision_sha256"]) if row is not None else None
    if domain == "handoff":
        row = conn.execute(
            "SELECT revision_sha256 FROM handoffs WHERE handoff_id=?", (public_id,)
        ).fetchone()
        return str(row["revision_sha256"]) if row is not None else None
    if domain == "backlog":
        row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (public_id,)).fetchone()
        return _row_revision("agent-mesh.backlog-projection-ref.v1", row)
    if domain == "review_assurance":
        row = conn.execute(
            "SELECT * FROM review_assurances WHERE assurance_id=?", (public_id,)
        ).fetchone()
        return _row_revision("agent-mesh.review-assurance-projection-ref.v1", row)
    return None


def _row_revision(domain: str, row: sqlite3.Row | None) -> str | None:
    if row is None:
        return None
    material = {key: row[key] for key in row.keys() if key not in {"event_seq", "updated_utc"}}
    digest = hashlib.sha256()
    digest.update(domain.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return digest.hexdigest()


def _qualifying_approval_resolution(
    conn: sqlite3.Connection, payload: dict[str, Any]
) -> dict[str, Any] | None:
    if str(payload.get("kind") or "") != "approval":
        return None
    source = payload.get("source_ref", {})
    if not isinstance(source, dict) or str(source.get("domain") or "") != "decision":
        return None
    dec_ulid = resolve_decision(conn, str(source.get("public_id") or ""))
    if dec_ulid is None:
        return None
    decision = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    if decision is None or str(decision["status"]) not in {"accepted", "in_force"}:
        return None
    if decision_revision_sha_from_projection(conn, decision) != str(
        source.get("revision_sha256") or ""
    ):
        return None
    meta = json_loads(decision["meta_json"], {})
    log = meta.get("event_log", []) if isinstance(meta, dict) else []
    matching = [
        item
        for item in log
        if isinstance(item, dict)
        and item.get("kind") == "decision_accepted"
        and isinstance(item.get("payload"), dict)
        and item["payload"].get("approved_revision_sha") == source.get("revision_sha256")
    ]
    if not matching:
        return None
    completion = matching[-1]
    acceptance_payload = completion["payload"]
    return {
        "kind": "decision_acceptance_event",
        "decision_id": str(source.get("public_id") or ""),
        "decision_revision_sha256": str(source.get("revision_sha256") or ""),
        "event_id": str(completion.get("event_id") or ""),
        "event_seq": int(completion.get("event_seq") or 0),
        "actor": str(acceptance_payload.get("accepted_by") or ""),
        "occurred_utc": str(completion.get("occurred_utc") or ""),
    }


def _resolve_matching_approval_actions(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    dec_ulid: str,
    config: AgentMeshConfig,
) -> None:
    decision = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    if decision is None or str(decision["status"]) not in {"accepted", "in_force"}:
        return
    revision = decision_revision_sha_from_projection(conn, decision)
    if not revision:
        return
    rows = conn.execute(
        "SELECT action_id, source_ref_json FROM human_actions "
        "WHERE state='pending' AND kind='approval' ORDER BY created_utc, action_id"
    ).fetchall()
    for row in rows:
        source = json_loads(row["source_ref_json"], {})
        if not isinstance(source, dict) or (
            str(source.get("domain") or "") != "decision"
            or str(source.get("public_id") or "") != str(decision["human_id"])
            or str(source.get("revision_sha256") or "") != revision
        ):
            continue
        resolution = {
            "kind": "decision_acceptance_event",
            "decision_id": str(decision["human_id"]),
            "decision_revision_sha256": revision,
            "event_id": str(record["event_id"]),
            "event_seq": int(record["event_seq"]),
            "actor": str(record["payload"].get("accepted_by") or ""),
            "occurred_utc": str(record["occurred_utc"]),
        }
        conn.execute(
            """
            UPDATE human_actions SET state='resolved', resolution_ref_json=?,
              resolved_by=?, resolved_utc=?, updated_utc=?, event_seq=?
            WHERE action_id=?
            """,
            (
                json_dumps(resolution),
                resolution["actor"],
                resolution["occurred_utc"],
                resolution["occurred_utc"],
                int(record["event_seq"]),
                str(row["action_id"]),
            ),
        )
        _insert_agent_outcome_notification(
            conn,
            config,
            action_id=str(row["action_id"]),
            terminal_event_id=str(record["event_id"]),
            terminal_event_seq=int(record["event_seq"]),
            projected_event_seq=int(record["event_seq"]),
            outcome="resolved",
            occurred_utc=str(record["occurred_utc"]),
        )


def _agent_ruling_row_values(
    record: dict[str, Any],
    payload: dict[str, Any],
) -> tuple[Any, ...]:
    return (
        str(record["entity_id"]),
        AGENT_RULING_SCHEMA,
        str(record.get("actor") or ""),
        str(record.get("actor_instance_id") or ""),
        str(payload["authority_basis"][0]["request_id"]),
        str(payload["question"]),
        str(payload["ruling"]),
        json_dumps(payload["targets"]),
        str(payload["reversibility"]),
        str(payload["disposition"]),
        json_dumps(payload["assumptions"]),
        int(bool(payload["assumptions_none"])),
        json_dumps(payload["authority_basis"]),
        json_dumps(payload["work_ref"]),
        str(payload.get("revisit_condition") or ""),
        json_dumps(payload.get("alternatives_considered", [])),
        str(payload.get("rationale") or ""),
        str(payload.get("expected_consequence") or ""),
        str(payload.get("verification") or ""),
        json_dumps(payload.get("evidence_refs", [])),
        str(payload["revision_sha256"]),
        str(record["occurred_utc"]),
        str(record["occurred_utc"]),
        int(record["event_seq"]),
    )


def _insert_agent_ruling_revision(
    conn,
    record: dict[str, Any],
    payload: dict[str, Any],
    *,
    revision_number: int,
) -> None:
    try:
        conn.execute(
            """
            INSERT INTO agent_ruling_revisions(
              ruling_id, revision_number, revision_sha256, operation_key,
              payload_json, authored_utc, author, author_instance_id, event_id, event_seq
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(record["entity_id"]),
                revision_number,
                str(payload["revision_sha256"]),
                str(payload["operation_key"]),
                json_dumps(payload),
                str(record["occurred_utc"]),
                str(record.get("actor") or ""),
                str(record.get("actor_instance_id") or ""),
                str(record["event_id"]),
                int(record["event_seq"]),
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise AgentRulingStopLine(
            "AGENT_RULING_OPERATION_DUPLICATE",
            str(payload["operation_key"]),
        ) from exc


def _validate_open_request_ruling_authority(
    conn,
    record: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    basis = payload["authority_basis"][0]
    request_id = str(basis["request_id"])
    request = conn.execute(
        "SELECT * FROM messages WHERE id=? AND kind='request'",
        (request_id,),
    ).fetchone()
    if request is None:
        raise AgentRulingStopLine("AGENT_RULING_AUTHORITY_REQUEST_UNKNOWN", request_id)
    if str(request["status"]) != "open":
        raise AgentRulingStopLine("AGENT_RULING_AUTHORITY_REQUEST_CLOSED", request_id)
    meta = json_loads(request["meta_json"], {})
    if not isinstance(meta, dict) or not isinstance(meta.get("ruling_scope"), dict):
        raise AgentRulingStopLine("AGENT_RULING_AUTHORITY_SCOPE_MISSING", request_id)
    authority_revision = str(meta.get("ruling_scope_revision_sha256") or "")
    if str(basis["authority_revision_sha256"]) != authority_revision:
        raise AgentRulingStopLine("AGENT_RULING_AUTHORITY_REVISION_STALE", request_id)
    work_ref = payload["work_ref"]
    if (
        str(work_ref["domain"]) != "request"
        or str(work_ref["public_id"]) != request_id
        or str(work_ref["revision_sha256"]) != authority_revision
    ):
        raise AgentRulingStopLine("AGENT_RULING_WORK_REFERENCE_INVALID", request_id)
    actor_instance_id = str(record.get("actor_instance_id") or "")
    target_instance_id = str(meta.get("ruling_scope_target_instance_id") or "")
    if not actor_instance_id or actor_instance_id != target_instance_id:
        raise AgentRulingStopLine(
            "AGENT_RULING_AUTHOR_INSTANCE_INVALID",
            actor_instance_id or "missing",
        )
    scope = meta["ruling_scope"]
    target_instance = resolve_agent_instance(conn, str(scope["instance_handle"]))
    if (
        target_instance is None
        or str(target_instance["id"]) != actor_instance_id
        or str(target_instance["status"]) != "active"
    ):
        raise AgentRulingStopLine(
            "AGENT_RULING_AUTHOR_INSTANCE_INVALID",
            str(scope["instance_handle"]),
        )
    disposition = str(payload["disposition"])
    if disposition == "action_already_completed":
        raise AgentRulingStopLine(
            "AGENT_RULING_EXECUTION_AUTHORITY_UNSUPPORTED",
            disposition,
        )
    if disposition not in set(scope["allowed_dispositions"]):
        raise AgentRulingStopLine(
            "AGENT_RULING_DISPOSITION_OUT_OF_SCOPE",
            disposition,
        )
    permitted_targets = {target_identity(target) for target in scope["targets"]}
    requested_targets = {target_identity(target) for target in payload["targets"]}
    if not requested_targets.issubset(permitted_targets):
        raise AgentRulingStopLine(
            "AGENT_RULING_TARGET_OUT_OF_SCOPE",
            request_id,
        )
    expires_utc = str(scope.get("expires_utc") or "")
    if expires_utc and utc_is_expired(
        expires_utc,
        at_utc=str(record["occurred_utc"]),
    ):
        raise AgentRulingStopLine("AGENT_RULING_AUTHORITY_EXPIRED", request_id)


def _require_current_ruling_revision(current, payload: dict[str, Any]) -> None:
    expected = str(payload.get("expected_revision_sha256") or "")
    if expected != str(current["revision_sha256"]):
        raise AgentRulingStopLine(
            "AGENT_RULING_REVISION_STALE",
            str(current["ruling_id"]),
        )


def _require_original_ruling_author(current, record: dict[str, Any]) -> None:
    if str(record.get("actor") or "") != str(current["author"]) or str(
        record.get("actor_instance_id") or ""
    ) != str(current["author_instance_id"]):
        raise AgentRulingStopLine(
            "AGENT_RULING_AUTHOR_MISMATCH",
            str(current["ruling_id"]),
        )


def _project_res_posted(conn, record: dict[str, Any]) -> None:
    payload = record["payload"]
    body = str(payload.get("body", ""))
    request_id = str(payload.get("request_id") or record["thread_id"])
    parent_id = str(payload.get("parent_id") or request_id)
    _validate_response_parent(conn, record, request_id, parent_id)
    _validate_instance_response(conn, record, request_id)
    _validate_dispatch_response(conn, record, request_id)
    meta = {"body": body}
    if parent_id:
        meta["parent_id"] = parent_id
    if payload.get("parent_kind"):
        meta["parent_kind"] = payload.get("parent_kind")
    if isinstance(payload.get("authorship_policy"), dict):
        meta["authorship_policy"] = payload["authorship_policy"]
    _add_provenance_to_meta(meta, payload)
    request = conn.execute(
        "SELECT workflow_origin, workflow_origin_valid FROM messages WHERE id=?",
        (request_id,),
    ).fetchone()
    inherited_origin = None
    if request is not None and request["workflow_origin"]:
        inherited_origin = ProjectedWorkflowOrigin(
            str(request["workflow_origin"]),
            bool(request["workflow_origin_valid"]),
            "inherited",
        )
    workflow_origin = project_workflow_origin(payload, inherited=inherited_origin)
    _insert_message(
        conn,
        record=record,
        kind="response",
        request_id=request_id,
        parent_id=parent_id,
        sender=str(record.get("actor", "")),
        sender_instance_id=str(record.get("actor_instance_id", "")),
        recipients=[],
        recipient_instance_ids=[],
        feature_id="",
        workflow_origin=workflow_origin,
        title=None,
        summary=str(payload.get("summary", "")),
        body=body,
        body_authority=body_authority_for_payload(payload),
        body_fidelity=body_fidelity_for_payload(payload),
        status="posted",
        meta=meta,
    )
    lifecycle = conn.execute(
        "SELECT lifecycle_state, opened_event_seq FROM request_lifecycle WHERE request_id=?",
        (request_id,),
    ).fetchone()
    if (
        lifecycle is not None
        and str(lifecycle["lifecycle_state"]) != "closed"
        and int(record["event_seq"]) > int(lifecycle["opened_event_seq"])
    ):
        conn.execute(
            "UPDATE request_lifecycle SET lifecycle_state='response_recorded', "
            "latest_response_id=?, latest_response_event_seq=?, latest_response_utc=?, "
            "activity_event_seq=?, activity_utc=?, hygiene_action=NULL, "
            "hygiene_until_utc=NULL, hygiene_reason=NULL, hygiene_actor=NULL, "
            "hygiene_event_seq=NULL, hygiene_utc=NULL WHERE request_id=?",
            (
                record["entity_id"],
                record["event_seq"],
                record["occurred_utc"],
                record["event_seq"],
                record["occurred_utc"],
                request_id,
            ),
        )
    _insert_refs(conn, record["entity_id"], payload.get("refs", []))
    _project_message_provenance(
        conn,
        record,
        synthetic_edges=[
            {
                "relation": "replied_to",
                "from_ref": record["entity_id"],
                "to_ref": parent_id,
                "synthetic": True,
                "source": "res_posted.parent_id",
            }
        ],
    )


def _validate_dispatch_response(
    conn,
    record: dict[str, Any],
    request_id: str,
) -> None:
    payload = record.get("payload", {})
    refs = payload.get("source_context_refs", []) if isinstance(payload, dict) else []
    run_ids = {
        str(ref.get("source_event_id", "")).strip()
        for ref in refs
        if isinstance(ref, dict) and str(ref.get("channel", "")).strip() == "agent-mesh-dispatch"
    }
    if not run_ids:
        return
    if len(run_ids) != 1 or not next(iter(run_ids)):
        raise DispatchStopLine(
            DISPATCH_RESPONSE_RUN_INVALID,
            f"{record['entity_id']} must reference exactly one dispatch run",
        )
    run_id = next(iter(run_ids))
    run = conn.execute(
        "SELECT status, input_message_id FROM dispatch_runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    launch = conn.execute(
        "SELECT instance_id, status, bound_event_seq, released_event_seq "
        "FROM agent_instance_launch_runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    lease = _open_lease_for_run(conn, run_id)
    if (
        run is None
        or str(run["status"]) != "started"
        or str(run["input_message_id"]) != request_id
        or lease is None
    ):
        raise DispatchStopLine(
            DISPATCH_RESPONSE_RUN_INVALID,
            f"{record['entity_id']} does not reference an active dispatch for its request",
        )
    if launch is None:
        if str(record.get("actor_instance_id", "")):
            raise DispatchStopLine(
                DISPATCH_RESPONSE_INSTANCE_MISMATCH,
                f"{run_id} has no bound child instance",
            )
        return
    if str(record.get("actor_instance_id", "")) != str(launch["instance_id"]):
        raise DispatchStopLine(
            DISPATCH_RESPONSE_INSTANCE_MISMATCH,
            f"{run_id} response was not authored by its bound child instance",
        )
    if (
        str(launch["status"]) != "active"
        or launch["released_event_seq"] is not None
        or int(launch["bound_event_seq"]) >= int(record["event_seq"])
    ):
        raise DispatchStopLine(
            DISPATCH_RESPONSE_ORDER_INVALID,
            f"{run_id} requires bound child < response < completion",
        )


def _validate_response_parent(
    conn, record: dict[str, Any], request_id: str, parent_id: str
) -> None:
    request = conn.execute(
        "SELECT kind, thread_id FROM messages WHERE id=?", (request_id,)
    ).fetchone()
    if request is None or request["kind"] != "request":
        raise RuntimeError(f"RES_REQUEST_MISSING: {record['entity_id']} request_id={request_id}")
    if str(record["thread_id"]) != request_id:
        raise RuntimeError(
            f"RES_THREAD_MISMATCH: {record['entity_id']} thread_id={record['thread_id']} request_id={request_id}"
        )
    parent = conn.execute(
        "SELECT kind, thread_id, request_id FROM messages WHERE id=?", (parent_id,)
    ).fetchone()
    if parent is None:
        raise RuntimeError(f"RES_PARENT_MISSING: {record['entity_id']} parent_id={parent_id}")
    declared_parent_kind = record.get("payload", {}).get("parent_kind")
    if declared_parent_kind is not None and str(declared_parent_kind) != str(parent["kind"]):
        raise RuntimeError(
            f"RES_PARENT_KIND_MISMATCH: {record['entity_id']} parent_id={parent_id} "
            f"declared={declared_parent_kind} actual={parent['kind']}"
        )
    if parent["kind"] == "request":
        if parent_id != request_id:
            raise RuntimeError(
                f"RES_PARENT_REQUEST_MISMATCH: {record['entity_id']} parent_id={parent_id} request_id={request_id}"
            )
        return
    if parent["kind"] == "response":
        if str(parent["thread_id"]) != request_id or str(parent["request_id"]) != request_id:
            raise RuntimeError(
                f"RES_PARENT_THREAD_MISMATCH: {record['entity_id']} parent_id={parent_id} request_id={request_id}"
            )
        return
    raise RuntimeError(f"RES_PARENT_INVALID_KIND: {record['entity_id']} parent_id={parent_id}")


def _project_req_status_changed(conn, record: dict[str, Any]) -> None:
    payload = record["payload"]
    to_status = str(payload.get("to_status", "open"))
    conn.execute(
        "UPDATE messages SET status=?, resolution=?, resolved_utc=?, updated_utc=?, event_seq=? "
        "WHERE id=? AND kind='request'",
        (
            to_status,
            payload.get("reason"),
            record["occurred_utc"] if to_status == "closed" else None,
            record["occurred_utc"],
            record["event_seq"],
            record["entity_id"],
        ),
    )
    if to_status == "closed":
        conn.execute(
            "UPDATE request_lifecycle SET lifecycle_state='closed', "
            "closed_event_seq=?, closed_utc=?, activity_event_seq=?, activity_utc=?, "
            "hygiene_action=NULL, hygiene_until_utc=NULL, hygiene_reason=NULL, "
            "hygiene_actor=NULL, hygiene_event_seq=NULL, hygiene_utc=NULL WHERE request_id=?",
            (
                record["event_seq"],
                record["occurred_utc"],
                record["event_seq"],
                record["occurred_utc"],
                record["entity_id"],
            ),
        )
    else:
        conn.execute(
            "UPDATE request_lifecycle SET lifecycle_state='waiting_for_response', "
            "opened_event_seq=?, opened_utc=?, latest_response_id=NULL, "
            "latest_response_event_seq=NULL, latest_response_utc=NULL, "
            "closed_event_seq=NULL, closed_utc=NULL, activity_event_seq=?, activity_utc=?, "
            "hygiene_action=NULL, hygiene_until_utc=NULL, hygiene_reason=NULL, "
            "hygiene_actor=NULL, hygiene_event_seq=NULL, hygiene_utc=NULL WHERE request_id=?",
            (
                record["event_seq"],
                record["occurred_utc"],
                record["event_seq"],
                record["occurred_utc"],
                record["entity_id"],
            ),
        )


def _project_req_hygiene_changed(conn, record: dict[str, Any]) -> None:
    request_id = str(record["entity_id"])
    payload = validate_request_hygiene_payload(record["payload"], request_id=request_id)
    row = conn.execute(
        "SELECT lifecycle_state FROM request_lifecycle WHERE request_id=?",
        (request_id,),
    ).fetchone()
    if row is None:
        raise RuntimeError(f"REQUEST_HYGIENE_UNKNOWN: {request_id}")
    if str(row["lifecycle_state"]) != "response_recorded":
        raise RuntimeError(f"REQUEST_HYGIENE_STATE_INVALID: {request_id}")
    latest = conn.execute(
        "SELECT latest_response_id FROM request_lifecycle WHERE request_id=?",
        (request_id,),
    ).fetchone()
    if (
        latest is None
        or str(latest["latest_response_id"] or "") != payload["expected_latest_response_id"]
    ):
        raise RuntimeError(f"REQUEST_HYGIENE_RESPONSE_STALE: {request_id}")
    conn.execute(
        "UPDATE request_lifecycle SET hygiene_action=?, hygiene_until_utc=?, "
        "hygiene_reason=?, hygiene_actor=?, hygiene_event_seq=?, hygiene_utc=?, "
        "activity_event_seq=?, activity_utc=? WHERE request_id=?",
        (
            payload["action"],
            payload["until_utc"] or None,
            payload["reason"],
            payload["actor"],
            record["event_seq"],
            record["occurred_utc"],
            record["event_seq"],
            record["occurred_utc"],
            request_id,
        ),
    )


def _insert_message(
    conn,
    *,
    record: dict[str, Any],
    kind: str,
    request_id: str | None,
    parent_id: str | None,
    sender: str,
    sender_instance_id: str,
    recipients: list[str],
    recipient_instance_ids: list[str],
    feature_id: str,
    workflow_origin: ProjectedWorkflowOrigin,
    title: str | None,
    summary: str | None,
    body: str,
    body_authority: str,
    body_fidelity: str | None,
    status: str,
    meta: dict[str, Any],
) -> None:
    from agent_mesh.core.assurance import (
        REVIEW_BEGIN,
        ReviewResponseError,
        parse_review_response,
    )

    body_bytes = body.encode("utf-8")
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    review_envelope_json = None
    if REVIEW_BEGIN in body:
        try:
            envelope = parse_review_response(body)
        except ReviewResponseError:
            pass
        else:
            projected_envelope: dict[str, Any] = {
                "policy_id": envelope.policy_id,
                "policy_digest": envelope.policy_digest,
                "subject_digest": envelope.subject_digest,
                "disposition": envelope.disposition,
                "finding_counts": envelope.finding_counts,
                "artifact_paths": list(envelope.artifact_paths),
            }
            if envelope.inline_findings:
                projected_envelope["inline_findings"] = [
                    dict(item) for item in envelope.inline_findings
                ]
            if envelope.replaces_response_id:
                projected_envelope["replaces_response_id"] = envelope.replaces_response_id
            review_envelope_json = json_dumps(projected_envelope)
    conn.execute(
        """
        INSERT INTO messages(
          id, kind, schema_version, thread_id, request_id, parent_id, sender,
          sender_instance_id, recipients_json, recipient_instance_ids_json, feature_id,
          workflow_origin, workflow_origin_valid, workflow_origin_source, title, summary,
          body_preview, body_sha, body_path,
          body_bytes, body_media_type, body_authority, body_fidelity,
          review_envelope_json, status, resolution,
          resolved_utc, claimed_by,
          claimed_utc, has_fenced_json, json_packet_type, created_utc, updated_utc,
          event_seq, source_file, source_line_start, source_line_end, import_batch_id, meta_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?,
          'text/markdown', ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?, NULL, NULL,
          NULL, NULL, ?)
        ON CONFLICT(id) DO UPDATE SET
          updated_utc=excluded.updated_utc,
          event_seq=excluded.event_seq,
          sender_instance_id=excluded.sender_instance_id,
          recipient_instance_ids_json=excluded.recipient_instance_ids_json,
          body_authority=excluded.body_authority,
          body_fidelity=excluded.body_fidelity,
          workflow_origin=excluded.workflow_origin,
          workflow_origin_valid=excluded.workflow_origin_valid,
          workflow_origin_source=excluded.workflow_origin_source,
          meta_json=excluded.meta_json
        """,
        (
            record["entity_id"],
            kind,
            int(record.get("schema_version", 1)),
            record["thread_id"],
            request_id,
            parent_id,
            sender,
            sender_instance_id or None,
            json_dumps(recipients),
            json_dumps(recipient_instance_ids),
            feature_id,
            workflow_origin.value,
            workflow_origin.valid,
            workflow_origin.source,
            title,
            summary,
            body[:500],
            body_sha,
            len(body_bytes),
            body_authority,
            body_fidelity,
            review_envelope_json,
            status,
            1 if "```json" in body else 0,
            _packet_type(body),
            record["occurred_utc"],
            record["occurred_utc"],
            record["event_seq"],
            json_dumps(meta),
        ),
    )


def _insert_refs(conn, message_id: str, refs: list[Any]) -> None:
    for ref in refs:
        if isinstance(ref, dict):
            ref_type = str(ref.get("type", "unknown"))
            ref_value = str(ref.get("value", ""))
        else:
            ref_value = str(ref)
            ref_type = _infer_ref_type(ref_value)
            if ref_type == "origin":
                ref_value = ref_value.partition(":")[2].strip()
        if ref_value:
            conn.execute(
                "INSERT OR IGNORE INTO message_refs(message_id, ref_type, ref_value) VALUES (?, ?, ?)",
                (message_id, ref_type, ref_value),
            )


def _add_provenance_to_meta(meta: dict[str, Any], payload: dict[str, Any]) -> None:
    for key in (
        "source_context_refs",
        "causal_edges",
        "body_authority",
        "body_fidelity",
        "source_context_status",
        "source_selection",
    ):
        if key in payload:
            meta[key] = payload[key]


def _project_message_provenance(
    conn,
    record: dict[str, Any],
    *,
    synthetic_edges: list[dict[str, Any]],
) -> None:
    payload = record["payload"]
    message_id = str(record["entity_id"])
    event_seq = int(record["event_seq"])
    conn.execute("DELETE FROM message_source_context_refs WHERE message_id=?", (message_id,))
    conn.execute("DELETE FROM message_causal_edges WHERE message_id=?", (message_id,))
    conn.execute("DELETE FROM message_source_selection WHERE message_id=?", (message_id,))

    for index, item in enumerate(payload.get("source_context_refs") or []):
        conn.execute(
            """
            INSERT INTO message_source_context_refs(
              message_id, ref_index, channel, source_kind, source_id, source_event_id,
              source_uri, role, observed_utc, confidence, event_seq, meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                message_id,
                index,
                _string_or_none(item.get("channel")),
                _string_or_none(item.get("source_kind") or item.get("source_type")),
                _first_string(item, "source_id", "turn_id", "message_id", "id"),
                _first_string(item, "source_event_id", "event_id"),
                _string_or_none(item.get("source_uri")),
                _string_or_none(item.get("role")),
                _string_or_none(item.get("observed_utc")),
                confidence_value(item.get("confidence")),
                event_seq,
                json_dumps(
                    _extra_fields(
                        item,
                        {
                            "channel",
                            "source_kind",
                            "source_type",
                            "source_id",
                            "turn_id",
                            "message_id",
                            "id",
                            "source_event_id",
                            "event_id",
                            "source_uri",
                            "role",
                            "observed_utc",
                            "confidence",
                        },
                    )
                ),
            ),
        )

    explicit_edges = [_normalized_edge(item, record) for item in payload.get("causal_edges") or []]
    seen = {(edge["relation"], edge.get("from_ref"), edge.get("to_ref")) for edge in explicit_edges}
    edges = list(explicit_edges)
    for item in synthetic_edges:
        edge = _normalized_edge(item, record)
        key = (edge["relation"], edge.get("from_ref"), edge.get("to_ref"))
        if key not in seen:
            edges.append(edge)
            seen.add(key)

    for index, edge in enumerate(edges):
        conn.execute(
            """
            INSERT INTO message_causal_edges(
              message_id, edge_index, relation, from_ref, to_ref, confidence, event_seq, meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                message_id,
                index,
                str(edge["relation"]),
                _string_or_none(edge.get("from_ref")),
                _string_or_none(edge.get("to_ref")),
                confidence_value(edge.get("confidence")),
                event_seq,
                json_dumps(
                    _extra_fields(
                        edge,
                        {"relation", "from_ref", "from_id", "to_ref", "to_id", "confidence"},
                    )
                ),
            ),
        )

    source_selection = payload.get("source_selection")
    if isinstance(source_selection, dict):
        conn.execute(
            """
            INSERT INTO message_source_selection(
              message_id, mode, confidence, selected_by, requires_review, event_seq, meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                message_id,
                str(source_selection["mode"]),
                float(source_selection["confidence"]),
                str(source_selection["selected_by"]),
                1 if source_selection["requires_review"] else 0,
                event_seq,
                json_dumps(
                    _extra_fields(
                        source_selection,
                        {"mode", "confidence", "selected_by", "requires_review"},
                    )
                ),
            ),
        )


def _normalized_edge(item: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    edge = dict(item)
    if "from_ref" not in edge:
        edge["from_ref"] = edge.get("from_id") or edge.get("source_ref") or edge.get("source_id")
    if "to_ref" not in edge:
        edge["to_ref"] = edge.get("to_id") or edge.get("target_ref") or record["entity_id"]
    return edge


def _first_string(item: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = _string_or_none(item.get(key))
        if value:
            return value
    return None


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _extra_fields(item: dict[str, Any], known: set[str]) -> dict[str, Any]:
    return {key: value for key, value in item.items() if key not in known}


def _project_backlog_item_upserted(conn, record: dict[str, Any], config: AgentMeshConfig) -> None:
    payload = record["payload"]
    item_id = str(payload.get("id") or record["entity_id"])
    write_intent = str(payload.get("write_intent") or "upsert")
    validate_backlog_write(conn, item_id, write_intent)
    current = conn.execute("SELECT status FROM backlog_items WHERE id=?", (item_id,)).fetchone()
    previous_status = str(current["status"] or "") if current is not None else "none"
    next_status = str(payload.get("status") or previous_status)
    binding = payload.get("review_gate")
    if binding is not None:
        from agent_mesh.core.assurance import (
            AssuranceResolutionError,
            validate_assurance_gate_binding,
        )

        try:
            validate_assurance_gate_binding(
                config,
                conn,
                binding,
                boundary_kind="backlog_transition",
                boundary_key=f"{previous_status}->{next_status}",
            )
        except AssuranceResolutionError as exc:
            raise DispatchStopLine(str(exc), item_id) from exc
    refs = payload.get("refs", [])
    if not isinstance(refs, list):
        refs = []
    workflow_origin = project_workflow_origin(payload)
    human_attention = None
    if "human_attention" in payload:
        try:
            human_attention = normalize_backlog_human_attention(payload["human_attention"])
        except BacklogAttentionError as exc:
            raise ValueError(str(exc)) from exc
        if human_attention["required"] and human_attention["recipient"] not in config.participants:
            raise ValueError("backlog human_attention recipient must be a configured participant")
    raw_owner_instance_id = payload.get("owner_instance_id")
    owner_instance_id = (
        str(raw_owner_instance_id).strip() if raw_owner_instance_id is not None else ""
    )
    if owner_instance_id:
        owner_instance = conn.execute(
            "SELECT status FROM agent_instances WHERE id=?", (owner_instance_id,)
        ).fetchone()
        if owner_instance is None:
            raise AgentInstanceStopLine("AGENT_INSTANCE_UNKNOWN", owner_instance_id)
        if owner_instance["status"] == "terminal":
            raise AgentInstanceStopLine("AGENT_INSTANCE_TERMINAL", owner_instance_id)
        if owner_instance["status"] != "active":
            raise AgentInstanceStopLine("AGENT_INSTANCE_RETIRED", owner_instance_id)
    meta = {
        key: value
        for key, value in payload.items()
        if key
        not in {
            "id",
            "title",
            "item_type",
            "summary",
            "root_cause_summary",
            "architectural_category",
            "status",
            "priority",
            "launch_scope",
            "release_phase",
            "production_state",
            "disposition",
            "owner_hint",
            "owner_instance_id",
            "lane",
            "notes",
            "workflow_origin",
            "refs",
            "review_gate",
        }
    }
    if backlog_status_is_terminal(next_status):
        meta.pop("human_attention", None)
    elif human_attention is not None:
        meta["human_attention"] = human_attention
    conn.execute(
        """
        INSERT INTO backlog_items(
          id, title, item_type, summary, root_cause_summary, architectural_category,
          status, priority, launch_scope, release_phase, production_state, disposition,
          owner_hint, owner_instance_id, lane, notes, workflow_origin, workflow_origin_valid,
          workflow_origin_source, refs_json, created_utc, updated_utc, event_seq, meta_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          title=excluded.title,
          item_type=excluded.item_type,
          summary=excluded.summary,
          root_cause_summary=excluded.root_cause_summary,
          architectural_category=excluded.architectural_category,
          status=excluded.status,
          priority=excluded.priority,
          launch_scope=excluded.launch_scope,
          release_phase=excluded.release_phase,
          production_state=excluded.production_state,
          disposition=excluded.disposition,
          owner_hint=excluded.owner_hint,
          owner_instance_id=excluded.owner_instance_id,
          lane=excluded.lane,
          notes=excluded.notes,
          workflow_origin=excluded.workflow_origin,
          workflow_origin_valid=excluded.workflow_origin_valid,
          workflow_origin_source=excluded.workflow_origin_source,
          refs_json=excluded.refs_json,
          updated_utc=excluded.updated_utc,
          event_seq=excluded.event_seq,
          meta_json=excluded.meta_json
        """,
        (
            item_id,
            str(payload.get("title", "")),
            payload.get("item_type"),
            payload.get("summary"),
            payload.get("root_cause_summary"),
            payload.get("architectural_category"),
            str(payload.get("status", "open")),
            payload.get("priority"),
            payload.get("launch_scope"),
            payload.get("release_phase"),
            payload.get("production_state"),
            payload.get("disposition"),
            payload.get("owner_hint"),
            owner_instance_id or None,
            payload.get("lane"),
            payload.get("notes"),
            workflow_origin.value,
            workflow_origin.valid,
            workflow_origin.source,
            json_dumps(refs),
            record["occurred_utc"],
            record["occurred_utc"],
            record["event_seq"],
            json_dumps(meta),
        ),
    )


def _project_backlog_link_added(conn, record: dict[str, Any]) -> None:
    payload = record["payload"]
    item_id = str(payload.get("item_id") or record["entity_id"])
    conn.execute(
        """
        INSERT OR REPLACE INTO backlog_item_links(link_event_id, item_id, ref_type, ref_value, created_utc, event_seq)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            record["event_id"],
            item_id,
            str(payload.get("ref_type", "unknown")),
            str(payload.get("ref_value", "")),
            record["occurred_utc"],
            record["event_seq"],
        ),
    )


def _project_backlog_event_recorded(conn, record: dict[str, Any]) -> None:
    payload = record["payload"]
    item_id = str(payload.get("item_id") or record["entity_id"])
    details = payload.get("details", {})
    if not isinstance(details, dict):
        details = {"value": details}
    conn.execute(
        """
        INSERT OR REPLACE INTO backlog_events(
          event_id, item_id, event_type, actor, actor_instance_id, created_utc,
          details_json, event_seq
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["event_id"],
            item_id,
            str(payload.get("event_type", record["kind"])),
            str(record.get("actor", "")),
            str(record.get("actor_instance_id", "")) or None,
            record["occurred_utc"],
            json_dumps(details),
            record["event_seq"],
        ),
    )


def _project_backlog_referral_v2(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    """Replay one D035 event without opening foreign state or mutable registries."""

    kind = str(record["kind"])
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError("backlog referral payload must be an object")
    try:
        if kind == SOURCE_INTENT_EVENT_KIND:
            intent = parse_source_intent(payload)
            if (
                str(record.get("entity_id") or "") != intent.source_backlog_id
                or str(record.get("thread_id") or "") != intent.source_backlog_id
                or str(record.get("actor") or "") != intent.source_participant
                or not str(record.get("actor_instance_id") or "")
                or config.store_id != intent.source_store_id
            ):
                raise BacklogReferralV2Error(
                    "BACKLOG_REFERRAL_SOURCE_ENVELOPE_MISMATCH",
                    "source intent envelope does not match its immutable authority",
                )
            # Source revision freshness is an append-time CAS under the source
            # lock. Historical replay binds the immutable intent and envelope;
            # later source-item edits must not invalidate the existing log.
            prior = conn.execute(
                "SELECT details_json FROM backlog_events WHERE event_type=? "
                "AND json_extract(details_json, '$.intent.operation_key')=?",
                (SOURCE_INTENT_EVENT_KIND, intent.operation_key),
            ).fetchone()
            if prior is not None:
                prior_details = json_loads(prior["details_json"], {})
                if prior_details.get("intent") != intent.as_dict():
                    raise BacklogReferralV2Error(
                        "BACKLOG_REFERRAL_INTENT_CONFLICT",
                        "operation key is already bound to different intent",
                    )
                return
            _project_backlog_event_recorded(
                conn,
                {
                    **record,
                    "payload": {
                        "item_id": intent.source_backlog_id,
                        "event_type": SOURCE_INTENT_EVENT_KIND,
                        "details": {
                            "intent": intent.as_dict(),
                            "event_sha256": hash_event_line(canonical_json(record) + b"\n"),
                        },
                    },
                },
            )
            return

        if kind == SOURCE_COMPLETION_EVENT_KIND:
            completion = parse_source_completion_receipt(payload)
            if (
                str(record.get("entity_id") or "") != completion.source_backlog_id
                or str(record.get("thread_id") or "") != completion.source_backlog_id
                or str(record.get("actor") or "") != completion.source_participant
                or not str(record.get("actor_instance_id") or "")
                or config.store_id != completion.source_store_id
            ):
                raise BacklogReferralV2Error(
                    "BACKLOG_REFERRAL_SOURCE_ENVELOPE_MISMATCH",
                    "source completion envelope does not match its receipt",
                )
            prior = conn.execute(
                "SELECT details_json FROM backlog_events WHERE event_id=? AND item_id=? "
                "AND event_type=?",
                (
                    completion.source_intent_event_id,
                    completion.source_backlog_id,
                    SOURCE_INTENT_EVENT_KIND,
                ),
            ).fetchone()
            prior_details = json_loads(prior["details_json"], {}) if prior is not None else {}
            raw_intent = prior_details.get("intent")
            if not isinstance(raw_intent, Mapping):
                raise BacklogReferralV2Error(
                    "BACKLOG_REFERRAL_SOURCE_INTENT_MISSING",
                    "completion has no exact source intent",
                )
            intent = parse_source_intent(raw_intent)
            if (
                prior_details.get("event_sha256") != completion.source_intent_event_sha256
                or completion.referral_id != intent.referral_id
                or completion.operation_digest != intent.operation_digest
                or completion.target_store_id != intent.target_store_id
                or completion.target_item_id != intent.target_item_id
            ):
                raise BacklogReferralV2Error(
                    "BACKLOG_REFERRAL_COMPLETION_CONFLICT",
                    "completion does not match its source intent",
                )
            existing = conn.execute(
                "SELECT details_json FROM backlog_events WHERE event_type=? "
                "AND json_extract(details_json, '$.completion.referral_id')=?",
                (SOURCE_COMPLETION_EVENT_KIND, completion.referral_id),
            ).fetchone()
            if existing is not None:
                details = json_loads(existing["details_json"], {})
                if details.get("completion") != completion.as_dict():
                    raise BacklogReferralV2Error(
                        "BACKLOG_REFERRAL_COMPLETION_CONFLICT",
                        "referral already has a different completion",
                    )
                return
            _project_backlog_event_recorded(
                conn,
                {
                    **record,
                    "payload": {
                        "item_id": completion.source_backlog_id,
                        "event_type": SOURCE_COMPLETION_EVENT_KIND,
                        "details": {"completion": completion.as_dict()},
                    },
                },
            )
            return

        receipt = validate_target_event_replay(
            payload,
            event_kind=kind,
            event_actor=str(record.get("actor") or ""),
            actor_instance_id=str(record.get("actor_instance_id") or ""),
            entity_id=str(record.get("entity_id") or ""),
            receiving_store_id=config.store_id,
        )
        if str(record.get("thread_id") or "") != receipt.target_item_id:
            raise BacklogReferralV2Error(
                "BACKLOG_REFERRAL_TARGET_ITEM_MISMATCH",
                "target event thread does not match its receipt",
            )
        if kind == TARGET_CREATE_EVENT_KIND:
            refs = [
                {"type": "referral", "value": receipt.referral_id},
                {"type": "source_project", "value": receipt.source_project_key},
                {"type": "source_store", "value": receipt.source_store_id},
                {
                    "type": "source_backlog",
                    "value": f"{receipt.source_project_key}:{receipt.source_backlog_id}",
                },
                {"type": "source_event", "value": receipt.source_intent_event_id},
                {"type": "origin", "value": "external-input"},
            ]
            _project_backlog_item_upserted(
                conn,
                {
                    **record,
                    "payload": {
                        "id": receipt.target_item_id,
                        "title": payload["title"],
                        "item_type": payload["item_type"],
                        "summary": payload["summary"],
                        "status": "triaged",
                        "disposition": "needs-investigation",
                        "lane": "triage",
                        "notes": receipt.ownership_reason,
                        "workflow_origin": "external-input",
                        "refs": refs,
                        "write_intent": "create",
                        "external_referral_validation_receipt": receipt.as_dict(),
                    },
                },
                config,
            )
            return

        if receipt.action != ACTION_LINK:
            raise BacklogReferralV2Error(
                "BACKLOG_REFERRAL_ACTION_MISMATCH", "target link receipt action is invalid"
            )
        row = conn.execute(
            "SELECT * FROM backlog_items WHERE id=?", (receipt.target_item_id,)
        ).fetchone()
        if row is None:
            raise BacklogReferralV2Error(
                "BACKLOG_REFERRAL_TARGET_ITEM_MISSING", "selected target item is unavailable"
            )
        # The selected row revision is an append-time compare-and-swap.  Replay
        # must not recompute it from today's projection recipe: a later derived
        # column or metadata change cannot invalidate an already committed
        # append-only link.  The target-local receipt remains immutable replay
        # evidence, while events.append_event enforces the CAS under the lock.
        refs = (
            ("referral", receipt.referral_id),
            ("source_project", receipt.source_project_key),
            ("source_store", receipt.source_store_id),
            (
                "source_backlog",
                f"{receipt.source_project_key}:{receipt.source_backlog_id}",
            ),
            ("source_event", receipt.source_intent_event_id),
        )
        for index, (ref_type, ref_value) in enumerate(refs):
            _project_backlog_link_added(
                conn,
                {
                    **record,
                    "event_id": f"{record['event_id']}:{index}",
                    "payload": {
                        "item_id": receipt.target_item_id,
                        "ref_type": ref_type,
                        "ref_value": ref_value,
                    },
                },
            )
    except BacklogReferralV2Error as exc:
        raise ValueError(str(exc)) from exc


def _project_external_native_attribution(conn, record, config) -> None:
    """Replay a closed binding using indexed conflict candidates, never inference."""
    binding_id = record["entity_id"]
    kind = record["kind"]
    occurred = record.get("occurred_utc", "")
    if (
        record.get("thread_id") != binding_id
        or not re.fullmatch(r"ev_[0-9A-HJKMNP-TV-Z]{26}", str(record.get("event_id", "")))
        or not isinstance(occurred, str)
        or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", occurred)
    ):
        raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_ENVELOPE_INVALID")
    try:
        datetime.fromisoformat(occurred.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_ENVELOPE_INVALID") from exc
    payload = validate_external_native_attribution_event(
        kind, record["payload"], binding_id=binding_id,
    )
    if payload != record["payload"]:
        raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_NONCANONICAL_PAYLOAD")
    if payload["authority_evidence"]["kind"] == "authenticated_workbench":
        if not has_persisted_direct_human_authority(
            kind=kind, actor=record.get("actor", ""), payload=payload,
        ):
            raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_WORKBENCH_AUTHORITY_UNBOUND")
    validate_external_native_attribution_actor_context(
        conn, kind=kind, payload=payload, event_actor=record.get("actor", ""),
        event_actor_instance_id=record.get("actor_instance_id"),
    )
    state = ExternalNativeAttributionProjection()
    # Reconstruct only this binding's history; unrelated history cannot affect it.
    for row in conn.execute(
        "SELECT * FROM external_native_attribution_events WHERE binding_id=? ORDER BY event_seq",
        (binding_id,),
    ):
        apply_external_native_attribution_event(
            state, kind=row["kind"], binding_id=binding_id,
            payload=json_loads(row["payload_json"], {}),
            event_id=row["event_id"], event_seq=row["event_seq"],
        )
    operation = conn.execute(
        "SELECT * FROM external_native_attribution_events WHERE operation_key=?",
        (payload["operation_key"],),
    ).fetchone()
    if operation is not None:
        # A retry returns the original receipt; a second canonical event is invalid.
        raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_DUPLICATE_OPERATION_EVENT")
    binding = payload.get("binding")
    if binding is not None:
        from agent_mesh.core.external_native_attribution import (
            validate_external_native_attribution_references,
        )
        validate_external_native_attribution_references(
            conn, binding, receiving_store_id=config.store_id,
        )
        native = binding["native_attribution"]
        clauses = ["(a.thread_ref_digest=? AND a.turn_ref_digest=?)"]
        args = [binding["store_id"], binding["provider_namespace"],
                native["thread_ref_digest"], native["turn_ref_digest"]]
        responses = native["response_ref_digests"]
        if responses:
            placeholders = ",".join("?" for _ in responses)
            clauses.append(
                "EXISTS (SELECT 1 FROM external_native_attribution_active_responses r "
                "WHERE r.binding_id=a.binding_id AND r.response_ref_digest IN ("
                + placeholders + "))"
            )
            args.extend(responses)
        rows = conn.execute(
            "SELECT a.record_json FROM external_native_attribution_active a "
            "WHERE a.store_id=? AND a.provider_namespace=? AND ("
            + " OR ".join(clauses) + ")", args,
        )
        for row in rows:
            revision = ExternalNativeAttributionRevision(**json_loads(row["record_json"], {}))
            state.active[revision.binding_id] = revision
    revision = apply_external_native_attribution_event(
        state, kind=kind, binding_id=binding_id, payload=payload,
        event_id=record["event_id"], event_seq=record["event_seq"],
    )
    binding = revision.binding
    if binding["store_id"] != config.store_id:
        raise ValueError("EXTERNAL_NATIVE_ATTRIBUTION_STORE_MISMATCH")
    conn.execute(
        "INSERT INTO external_native_attribution_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (record["event_id"], record["event_seq"], binding_id, kind, binding["work_id"],
         binding["contribution_id"], revision.revision_sha256, revision.state,
         json_dumps(payload), record["actor"], record.get("actor_instance_id") or "",
         record["occurred_utc"], payload["operation_key"]),
    )
    conn.execute("DELETE FROM external_native_attribution_active_responses WHERE binding_id=?", (binding_id,))
    conn.execute("DELETE FROM external_native_attribution_active WHERE binding_id=?", (binding_id,))
    if revision.state == "retired":
        return
    native = binding["native_attribution"]
    conn.execute(
        "INSERT INTO external_native_attribution_active VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (binding_id, binding["work_id"], binding["contribution_id"], binding["store_id"],
         binding["provider_namespace"], native["thread_ref_digest"], native["turn_ref_digest"],
         json_dumps(native["response_ref_digests"]), revision.revision_sha256,
         binding["source_kind"], json_dumps(asdict(revision)), record["event_seq"]),
    )
    conn.executemany(
        "INSERT INTO external_native_attribution_active_responses VALUES (?,?,?,?,?)",
        [(binding["store_id"], binding["provider_namespace"], digest, binding_id,
          revision.revision_sha256) for digest in native["response_ref_digests"]],
    )


def _project_dispatch_event(conn, record: dict[str, Any], config: AgentMeshConfig) -> None:
    """Project one dispatch-domain event, folding lifecycle state into dispatch_runs/dispatch_leases.

    Re-enforces the strict allow-list at replay (a hand-edited or imported log must not smuggle a
    body in), then applies the per-kind projection + replay-time STOP-LINE checks (see
    ``docs/domains/dispatch.md`` §6). Raises ``DispatchStopLine`` on any violation; the surrounding
    ``apply_record`` transaction rolls back so no partial state is committed.
    """
    kind = str(record["kind"])
    payload = record.get("payload", {}) or {}
    try:
        governing_fields = {str(key) for key in payload if str(key).startswith("governing_")}
        if governing_fields or (
            kind == "dispatch_policy_frozen" and payload.get("contract_version") == "dispatch.v2"
        ):
            validate_governing_delivery_payload(kind, payload)
        else:
            validate_dispatch_payload(kind, payload)
    except (DispatchSchemaError, GoverningDeliveryError) as exc:
        code = getattr(exc, "code", "GOVERNING_DELIVERY_INVALID")
        detail = getattr(exc, "detail", str(exc))
        raise DispatchStopLine(code, detail) from exc
    event_seq = int(record["event_seq"])
    if kind == "mcp_dispatch_operation_admitted":
        _project_mcp_dispatch_operation_admitted(conn, record, payload, event_seq, config)
    elif kind == "dispatch_policy_frozen":
        _project_dispatch_policy_frozen(conn, record, payload, event_seq)
    elif kind == "review_assurance_recorded":
        _project_review_assurance_recorded(conn, record, payload, event_seq, config)
    elif kind == "review_assurance_flagged":
        _project_review_assurance_lifecycle(conn, record, payload, event_seq, state="flagged")
    elif kind == "review_assurance_retired":
        _project_review_assurance_lifecycle(conn, record, payload, event_seq, state="retired")
    elif kind == "dispatch_run_planned":
        _project_dispatch_run_planned(conn, record, payload, event_seq)
    elif kind == "dispatch_run_blocked":
        _project_dispatch_run_blocked(conn, record, payload, event_seq)
    elif kind == "dispatch_lease_acquired":
        _project_dispatch_lease_acquired(conn, payload, event_seq)
    elif kind == "dispatch_lease_released":
        _project_dispatch_lease_released(conn, payload, event_seq)
    elif kind == "dispatch_run_started":
        _project_dispatch_run_started(conn, payload, event_seq)
    elif kind in ("dispatch_run_completed", "dispatch_run_failed"):
        _project_dispatch_run_terminal(conn, kind, payload, event_seq)
    elif kind == "dispatch_run_terminated":
        _project_dispatch_run_terminated(conn, payload, event_seq)
    elif kind == "dispatch_retry_exhausted":
        _project_dispatch_retry_exhausted(conn, record, payload, event_seq)


def _project_mcp_dispatch_operation_admitted(conn, record, payload, event_seq: int,
                                             config: AgentMeshConfig) -> None:
    """Accept only a uniquely attributed admission; this never authorizes launch."""
    if (record.get("entity_id") != payload["parent_id"]
            or record.get("thread_id") != payload["request_id"]
            or not record.get("actor_instance_id")
            or record["actor_instance_id"] != payload["actor_instance_id"]
            or payload["store_id"] != config.store_id
            or payload["project_key"] != config.project_key):
        raise DispatchStopLine("MCP_DISPATCH_PARENT_IDENTITY_MISMATCH", "admission envelope")
    request = conn.execute(
        "SELECT 1 FROM messages WHERE id=? AND kind='request'", (payload["request_id"],)
    ).fetchone()
    if request is None:
        raise DispatchStopLine("MCP_DISPATCH_PARENT_REQUEST_MISSING", "admission request")
    if conn.execute("SELECT 1 FROM dispatch_policies WHERE policy_id=?",
                    (payload["policy_id"],)).fetchone() is not None:
        raise DispatchStopLine("MCP_DISPATCH_PARENT_POLICY_ALREADY_EXISTS", "admission policy")
    if conn.execute("SELECT 1 FROM dispatch_runs WHERE run_id=?",
                    (payload["run_id"],)).fetchone() is not None:
        raise DispatchStopLine("MCP_DISPATCH_PARENT_RUN_ALREADY_EXISTS", "admission run")
    try:
        conn.execute(
            "INSERT INTO mcp_dispatch_start_operations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (payload["parent_id"], payload["project_key"], payload["store_id"],
             record["actor"], payload["actor_instance_id"], payload["authority_sha256"],
             payload["operation_key"], payload["normalized_input_sha256"],
             payload["request_id"], payload["expected_request_revision_sha256"],
             payload["runtime_profile"], payload["expected_profile_sha256"],
             payload["policy_id"], payload["run_id"], payload["grant_revision_sha256"],
             record["event_id"], event_seq),
        )
    except sqlite3.IntegrityError:
        raise DispatchStopLine("MCP_DISPATCH_PARENT_DUPLICATE", "admission uniqueness") from None


def _require_known_request(conn, input_message_id: str, run_id: str) -> None:
    row = conn.execute(
        "SELECT 1 FROM messages WHERE id=? AND kind='request'", (input_message_id,)
    ).fetchone()
    if row is None:
        raise DispatchStopLine(
            DISPATCH_RUN_UNKNOWN_MESSAGE, f"{run_id} input_message_id={input_message_id}"
        )


def _project_dispatch_policy_frozen(conn, record, payload, event_seq: int) -> None:
    """Project an immutable dispatch.v1 policy after validating its response slot."""

    policy_id = str(payload["policy_id"])
    request_id = str(payload["request_id"])
    if str(record.get("entity_id") or "") != policy_id:
        raise DispatchStopLine(
            "DISPATCH_POLICY_IDENTITY_MISMATCH",
            f"event entity does not match policy {policy_id}",
        )
    request = conn.execute(
        "SELECT thread_id, recipients_json, recipient_instance_ids_json, meta_json "
        "FROM messages WHERE id=? AND kind='request'",
        (request_id,),
    ).fetchone()
    if request is None:
        raise DispatchStopLine("DISPATCH_POLICY_UNKNOWN_REQUEST", request_id)
    if str(record.get("thread_id") or "") != str(request["thread_id"]):
        raise DispatchStopLine(
            "DISPATCH_POLICY_THREAD_MISMATCH", f"policy={policy_id} request={request_id}"
        )

    slot = payload["response_slot"]
    slot_kind = str(slot["kind"])
    slot_key = str(slot["key"])
    meta = json_loads(request["meta_json"], {})
    response_mode = (
        str(meta.get("response_mode") or "single") if isinstance(meta, dict) else "single"
    )
    recipients = {str(item) for item in json_loads(request["recipients_json"], [])}
    recipient_instances = {
        str(item) for item in json_loads(request["recipient_instance_ids_json"], [])
    }
    target = payload["target"]
    valid_slot = False
    if response_mode == "single":
        valid_slot = slot_kind == "single" and slot_key == request_id
    elif response_mode == "multi" and slot_kind == "participant":
        valid_slot = slot_key in recipients and slot_key == str(target["participant"])
    elif response_mode == "multi" and slot_kind == "instance":
        valid_slot = slot_key in recipient_instances and slot_key == str(
            target.get("instance_id") or ""
        )
    if not valid_slot:
        raise DispatchStopLine(
            "DISPATCH_POLICY_RESPONSE_SLOT_INVALID",
            f"request={request_id} mode={response_mode} slot={slot_kind}",
        )

    try:
        conn.execute(
            """
            INSERT INTO dispatch_policies(
              policy_id, request_id, contract_version, policy_digest, purpose, role,
              required_capabilities_json, permission_ceiling, response_contract_json,
              artifact_contract_json, provenance_requirements_json, retry_json,
              response_slot_kind, response_slot_key, target_json,
              runtime_profile_revision_json, management_level,
              subject_json, assurance_policy_json, frozen_utc, event_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                policy_id,
                request_id,
                payload["contract_version"],
                payload["policy_digest"],
                payload["purpose"],
                payload["role"],
                json_dumps(payload["required_capabilities"]),
                payload["permission_ceiling"],
                json_dumps(payload["response_contract"]),
                json_dumps(payload["artifact_contract"]),
                json_dumps(payload["provenance_requirements"]),
                json_dumps(payload["retry"]),
                slot_kind,
                slot_key,
                json_dumps(target),
                json_dumps(payload["runtime_profile_revision"]),
                payload["management_level"],
                json_dumps(payload["subject"]) if "subject" in payload else None,
                (
                    json_dumps(payload["assurance_policy"])
                    if "assurance_policy" in payload
                    else None
                ),
                payload["frozen_utc"],
                event_seq,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise DispatchStopLine(
            "DISPATCH_POLICY_DUPLICATE",
            f"request={request_id} slot={slot_kind}:{slot_key}",
        ) from exc


def _project_review_assurance_recorded(
    conn,
    record,
    payload,
    event_seq: int,
    config: AgentMeshConfig,
) -> None:
    """Project review.v1 evidence only when its frozen subject and outcome bind."""

    assurance_id = str(payload["assurance_id"])
    if str(record.get("entity_id") or "") != assurance_id:
        raise DispatchStopLine("REVIEW_ASSURANCE_IDENTITY_MISMATCH", assurance_id)
    policy_id = str(payload.get("policy_id") or "")
    policy = (
        conn.execute("SELECT * FROM dispatch_policies WHERE policy_id=?", (policy_id,)).fetchone()
        if policy_id
        else None
    )
    bound = bool(payload["bound"])
    authoritative = bool(payload["authoritative"])
    supersedes_assurance_id = str(payload.get("supersedes_assurance_id") or "")
    supersedes_expected_version = payload.get("supersedes_expected_version")
    superseded_lifecycle = None
    if bound and policy is None:
        raise DispatchStopLine("REVIEW_ASSURANCE_POLICY_MISSING", policy_id)
    if bound:
        assert policy is not None
        if str(policy["request_id"]) != str(payload["request_id"]):
            raise DispatchStopLine("REVIEW_ASSURANCE_REQUEST_MISMATCH", assurance_id)
        if str(policy["policy_digest"]) != str(payload.get("policy_digest") or ""):
            raise DispatchStopLine("REVIEW_ASSURANCE_POLICY_MISMATCH", assurance_id)
        expected_subject = json_loads(policy["subject_json"], None)
        if expected_subject is None or expected_subject != payload["subject"]:
            raise DispatchStopLine("REVIEW_ASSURANCE_SUBJECT_MISMATCH", assurance_id)
        expected_assurance = json_loads(policy["assurance_policy_json"], None)
        if (
            not isinstance(expected_assurance, dict)
            or expected_assurance.get("revision") != payload["policy_revision"]
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_POLICY_REVISION_MISMATCH", assurance_id)
        reviewer = payload["reviewer"]
        reviewer_roles = expected_assurance.get("reviewer_roles", [])
        if reviewer.get("role") != policy["role"] or (
            reviewer_roles and reviewer.get("role") not in reviewer_roles
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_ROLE_MISMATCH", assurance_id)
        subject = payload["subject"]
        author_provenance = subject.get("author_provenance")
        if not isinstance(author_provenance, dict):
            author_provenance = {}
        author_instance = str(author_provenance.get("instance_id") or "")
        author_context = str(author_provenance.get("context_digest") or "")
        reviewer_instance = str(reviewer.get("instance_id") or "")
        reviewer_context = str(reviewer.get("context_digest") or "")
        required_independence = str(expected_assurance.get("independence") or "")
        independence = classify_review_independence(
            required_independence=required_independence,
            author_instance=author_instance,
            author_context=author_context,
            reviewer_instance=reviewer_instance,
            reviewer_context=reviewer_context,
        )
        if str(reviewer.get("independence_class") or "") != independence.independence_class:
            raise DispatchStopLine("REVIEW_ASSURANCE_INDEPENDENCE_CLASS_MISMATCH", assurance_id)
        independence_ok = {
            "distinct_instance": independence.distinct_instance,
            "distinct_context": independence.distinct_context,
            "distinct_instance_and_context": (
                independence.distinct_instance and independence.distinct_context
            ),
        }.get(required_independence, False)
        if not independence_ok and str(expected_assurance.get("enforcement") or "") == "blocking":
            raise DispatchStopLine("REVIEW_ASSURANCE_INDEPENDENCE_MISMATCH", assurance_id)
        run = conn.execute(
            "SELECT policy_id, input_message_id, status, output_message_id, "
            "management_level, capability_receipt_json "
            "FROM dispatch_runs WHERE run_id=?",
            (payload["attempt_id"],),
        ).fetchone()
        if (
            run is None
            or str(run["policy_id"] or "") != policy_id
            or str(run["input_message_id"]) != str(payload["request_id"])
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_ATTEMPT_MISMATCH", assurance_id)
        response_id = str(payload.get("originating_response_id") or "")
        if (
            str(run["status"]) != "completed"
            or not response_id
            or response_id != str(run["output_message_id"] or "")
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_OUTCOME_NOT_CURRENT", assurance_id)
        response = conn.execute(
            "SELECT sender, sender_instance_id, review_envelope_json "
            "FROM messages WHERE id=? AND kind='response'",
            (response_id,),
        ).fetchone()
        if (
            response is None
            or str(response["sender"]) != str(reviewer.get("participant") or "")
            or str(response["sender_instance_id"] or "") != reviewer_instance
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_REVIEWER_MISMATCH", assurance_id)
        envelope = json_loads(response["review_envelope_json"], None)
        expected_envelope = {
            "policy_id": policy_id,
            "policy_digest": str(policy["policy_digest"]),
            "subject_digest": str(payload["subject"].get("digest") or ""),
            "disposition": payload["disposition"],
            "finding_counts": payload["finding_counts"],
            "artifact_paths": [
                str(item.get("location") or "") for item in payload["artifact_refs"]
            ],
        }
        if payload.get("inline_findings"):
            expected_envelope["inline_findings"] = payload["inline_findings"]
        if supersedes_assurance_id:
            superseded = conn.execute(
                "SELECT * FROM review_assurances WHERE assurance_id=?",
                (supersedes_assurance_id,),
            ).fetchone()
            superseded_lifecycle = _current_review_assurance_lifecycle(
                conn, supersedes_assurance_id
            )
            if superseded is None or superseded_lifecycle is None:
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_SUPERSESSION_TARGET_MISSING", supersedes_assurance_id
                )
            if supersedes_assurance_id == assurance_id:
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_SUPERSESSION_SELF", supersedes_assurance_id
                )
            if str(superseded["subject_json"]) != json_dumps(payload["subject"]):
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_SUPERSESSION_SUBJECT_MISMATCH", supersedes_assurance_id
                )
            if str(superseded_lifecycle["state"]) != "flagged":
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_SUPERSESSION_TARGET_NOT_FLAGGED",
                    supersedes_assurance_id,
                )
            if isinstance(supersedes_expected_version, bool) or int(
                supersedes_expected_version or 0
            ) != int(superseded_lifecycle["lifecycle_version"]):
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_LIFECYCLE_VERSION_STALE", supersedes_assurance_id
                )
            replaced_response_id = str(superseded["originating_response_id"] or "")
            if not replaced_response_id:
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_SUPERSESSION_RESPONSE_MISSING", supersedes_assurance_id
                )
            expected_envelope["replaces_response_id"] = replaced_response_id
        if envelope != expected_envelope:
            raise DispatchStopLine("REVIEW_ASSURANCE_RESPONSE_ENVELOPE_MISMATCH", assurance_id)
        artifact_contract = json_loads(policy["artifact_contract_json"], {})
        inline_findings = payload.get("inline_findings", [])
        if inline_findings:
            inline_counts = {"fatal": 0, "material": 0, "minor": 0}
            for finding in inline_findings:
                inline_counts[str(finding["severity"])] += 1
            if inline_counts != payload["finding_counts"]:
                raise DispatchStopLine(
                    "REVIEW_ASSURANCE_INLINE_FINDING_COUNTS_MISMATCH", assurance_id
                )
        if isinstance(artifact_contract, dict) and not bool(
            artifact_contract.get("creation_allowed")
        ):
            if payload["artifact_refs"]:
                raise DispatchStopLine("REVIEW_ASSURANCE_ARTIFACT_CREATION_FORBIDDEN", assurance_id)
            finding_counts = payload["finding_counts"]
            finding_total = (
                int(finding_counts["fatal"])
                + int(finding_counts["material"])
                + int(finding_counts["minor"])
            )
            if finding_total and not inline_findings:
                raise DispatchStopLine("REVIEW_ASSURANCE_FINDINGS_MISSING", assurance_id)
        instance = conn.execute(
            "SELECT external_session_ref_digest, launch_attempt_digest "
            "FROM agent_instances WHERE id=?",
            (reviewer_instance,),
        ).fetchone()
        observed_context = (
            str(instance["external_session_ref_digest"] or "")
            or str(instance["launch_attempt_digest"] or "")
            if instance is not None
            else ""
        )
        if not observed_context or reviewer_context != observed_context:
            raise DispatchStopLine("REVIEW_ASSURANCE_CONTEXT_UNPROVEN", assurance_id)
        if (
            payload["management_level"] != run["management_level"]
            or payload["management_level"] != policy["management_level"]
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_MANAGEMENT_MISMATCH", assurance_id)
        recorded = _parse_dispatch_utc(
            payload["recorded_utc"],
            code="REVIEW_ASSURANCE_TIME_INVALID",
            run_id=assurance_id,
        )
        valid_until = _parse_dispatch_utc(
            payload["valid_until_utc"],
            code="REVIEW_ASSURANCE_TIME_INVALID",
            run_id=assurance_id,
        )
        occurred = _parse_dispatch_utc(
            record.get("occurred_utc"),
            code="REVIEW_ASSURANCE_TIME_INVALID",
            run_id=assurance_id,
        )
        if recorded != occurred or (valid_until - recorded).total_seconds() != int(
            expected_assurance.get("validity_seconds") or 0
        ):
            raise DispatchStopLine("REVIEW_ASSURANCE_TIME_MISMATCH", assurance_id)
        if not authoritative:
            raise DispatchStopLine("REVIEW_ASSURANCE_AUTHORITY_MISMATCH", assurance_id)
    elif authoritative:
        raise DispatchStopLine("REVIEW_ASSURANCE_UNBOUND_AUTHORITY", assurance_id)

    conn.execute(
        """
        INSERT INTO review_assurances(
          assurance_id, request_id, attempt_id, bound, policy_id, policy_digest,
          subject_json, reviewer_json, policy_revision, disposition,
          finding_counts_json, management_level, originating_response_id,
          recorded_utc, valid_until_utc, authoritative, event_seq
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            assurance_id,
            payload["request_id"],
            payload["attempt_id"],
            1 if bound else 0,
            policy_id or None,
            payload.get("policy_digest"),
            json_dumps(payload["subject"]),
            json_dumps(payload["reviewer"]),
            payload["policy_revision"],
            payload["disposition"],
            json_dumps(payload["finding_counts"]),
            payload["management_level"],
            payload.get("originating_response_id"),
            payload["recorded_utc"],
            payload["valid_until_utc"],
            1 if authoritative else 0,
            event_seq,
        ),
    )
    initial_operation_key = hashlib.sha256(f"recorded:{assurance_id}".encode("utf-8")).hexdigest()
    conn.execute(
        """
        INSERT INTO review_assurance_lifecycle(
          lifecycle_event_id, assurance_id, lifecycle_version, state, reason_code,
          note, actor, occurred_utc, replacement_assurance_id, operation_key, event_seq
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            f"{record['event_id']}:active",
            assurance_id,
            1,
            "active",
            None,
            None,
            str(record.get("actor") or ""),
            str(record.get("occurred_utc") or ""),
            None,
            initial_operation_key,
            event_seq,
        ),
    )
    if supersedes_assurance_id:
        assert superseded_lifecycle is not None
        prior_version = int(superseded_lifecycle["lifecycle_version"])
        supersession_operation_key = hashlib.sha256(
            (f"superseded:{supersedes_assurance_id}:{prior_version}:{assurance_id}").encode("utf-8")
        ).hexdigest()
        conn.execute(
            """
            INSERT INTO review_assurance_lifecycle(
              lifecycle_event_id, assurance_id, lifecycle_version, state, reason_code,
              note, actor, occurred_utc, replacement_assurance_id, operation_key, event_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                f"{record['event_id']}:superseded",
                supersedes_assurance_id,
                prior_version + 1,
                "superseded",
                "replacement_accepted",
                None,
                str(record.get("actor") or ""),
                str(record.get("occurred_utc") or ""),
                assurance_id,
                supersession_operation_key,
                event_seq,
            ),
        )
    for index, item in enumerate(payload["artifact_refs"]):
        conn.execute(
            """
            INSERT INTO assurance_artifact_refs(
              assurance_id, ref_index, location_type, location, sha256, byte_size,
              media_type, revision, visibility, provenance, subject_digest,
              field_privacy_json
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                assurance_id,
                index,
                item["location_type"],
                item["location"],
                item["sha256"],
                item["byte_size"],
                item["media_type"],
                item["revision"],
                item["visibility"],
                item["provenance"],
                item["subject_digest"],
                json_dumps(item["field_privacy"]),
            ),
        )
    if supersedes_assurance_id:
        from agent_mesh.core.assurance import evaluate_review_assurance

        replacement_gate = evaluate_review_assurance(
            config,
            conn,
            policy_id,
            now_utc=str(record.get("occurred_utc") or ""),
            validate_live_subject=False,
            validate_live_artifacts=False,
        )
        if (
            not replacement_gate.satisfied
            or assurance_id not in replacement_gate.qualifying_assurance_ids
        ):
            raise DispatchStopLine(
                "REVIEW_ASSURANCE_SUPERSESSION_NOT_QUALIFYING",
                ",".join(replacement_gate.reason_codes),
            )


def _current_review_assurance_lifecycle(conn, assurance_id: str):
    return conn.execute(
        "SELECT * FROM review_assurance_lifecycle WHERE assurance_id=? "
        "ORDER BY lifecycle_version DESC LIMIT 1",
        (assurance_id,),
    ).fetchone()


def _project_review_assurance_lifecycle(
    conn,
    record: dict[str, Any],
    payload: dict[str, Any],
    event_seq: int,
    *,
    state: str,
) -> None:
    assurance_id = str(payload["assurance_id"])
    if str(record.get("entity_id") or "") != assurance_id:
        raise DispatchStopLine("REVIEW_ASSURANCE_IDENTITY_MISMATCH", assurance_id)
    assurance = conn.execute(
        "SELECT request_id, originating_response_id FROM review_assurances WHERE assurance_id=?",
        (assurance_id,),
    ).fetchone()
    if assurance is None:
        raise DispatchStopLine("REVIEW_ASSURANCE_LIFECYCLE_TARGET_MISSING", assurance_id)
    if str(record.get("thread_id") or "") != str(assurance["request_id"]):
        raise DispatchStopLine("REVIEW_ASSURANCE_THREAD_MISMATCH", assurance_id)
    if str(payload["response_id"]) != str(assurance["originating_response_id"] or ""):
        raise DispatchStopLine("REVIEW_ASSURANCE_RESPONSE_MISMATCH", assurance_id)
    duplicate = conn.execute(
        "SELECT assurance_id FROM review_assurance_lifecycle WHERE operation_key=?",
        (str(payload["operation_key"]),),
    ).fetchone()
    if duplicate is not None:
        raise DispatchStopLine("REVIEW_ASSURANCE_OPERATION_DUPLICATE", assurance_id)
    current = _current_review_assurance_lifecycle(conn, assurance_id)
    if current is None:
        raise DispatchStopLine("REVIEW_ASSURANCE_LIFECYCLE_STATE_MISSING", assurance_id)
    expected_version = int(payload["expected_version"])
    next_version = int(payload["next_version"])
    if (
        expected_version != int(current["lifecycle_version"])
        or next_version != expected_version + 1
    ):
        raise DispatchStopLine("REVIEW_ASSURANCE_LIFECYCLE_VERSION_STALE", assurance_id)
    expected_current_state = "active" if state == "flagged" else "flagged"
    if str(current["state"]) != expected_current_state:
        raise DispatchStopLine(
            "REVIEW_ASSURANCE_LIFECYCLE_TRANSITION_INVALID",
            f"{assurance_id}:{current['state']}->{state}",
        )
    conn.execute(
        """
        INSERT INTO review_assurance_lifecycle(
          lifecycle_event_id, assurance_id, lifecycle_version, state, reason_code,
          note, actor, occurred_utc, replacement_assurance_id, operation_key, event_seq
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            str(record["event_id"]),
            assurance_id,
            next_version,
            state,
            str(payload["reason_code"]),
            str(payload["note"]),
            str(record.get("actor") or ""),
            str(record.get("occurred_utc") or ""),
            None,
            str(payload["operation_key"]),
            event_seq,
        ),
    )


def _open_lease_for_run(conn, run_id: str):
    return conn.execute(
        "SELECT lease_id FROM dispatch_leases WHERE run_id=? AND status='open'", (run_id,)
    ).fetchone()


def _request_thread_for_run(conn, input_message_id) -> str | None:
    """The canonical thread of a run's input request (the authority for the run's thread, §1)."""
    if not input_message_id:
        return None
    row = conn.execute(
        "SELECT thread_id FROM messages WHERE id=? AND kind='request'", (input_message_id,)
    ).fetchone()
    return str(row["thread_id"]) if row is not None and row["thread_id"] else None


def _project_dispatch_run_planned(conn, record, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    input_message_id = str(payload["input_message_id"])
    _require_known_request(conn, input_message_id, run_id)
    policy_id = str(payload.get("policy_id") or "")
    if policy_id:
        policy = conn.execute(
            "SELECT * FROM dispatch_policies WHERE policy_id=?", (policy_id,)
        ).fetchone()
        if policy is None:
            raise DispatchStopLine("DISPATCH_ATTEMPT_POLICY_MISSING", policy_id)
        if str(policy["request_id"]) != input_message_id or str(policy["policy_digest"]) != str(
            payload["policy_digest"]
        ):
            raise DispatchStopLine("DISPATCH_ATTEMPT_POLICY_MISMATCH", run_id)
        target = json_loads(policy["target_json"], {})
        if (
            not isinstance(target, dict)
            or str(target.get("participant") or "") != str(payload["target_agent"])
            or str(target.get("runtime_profile") or "") != str(payload["runtime_profile"])
            or str(policy["management_level"]) != str(payload["management_level"])
        ):
            raise DispatchStopLine("DISPATCH_ATTEMPT_ROUTE_MISMATCH", run_id)
        _validate_dispatch_attempt_authority(policy, payload, run_id)
        if (
            conn.execute("SELECT 1 FROM dispatch_runs WHERE run_id=?", (run_id,)).fetchone()
            is not None
        ):
            raise DispatchStopLine("DISPATCH_ATTEMPT_DUPLICATE", run_id)
        attempt_number = int(payload["attempt_number"])
        retry = json_loads(policy["retry_json"], {})
        max_attempts = int(retry.get("max_attempts") or 0) if isinstance(retry, dict) else 0
        if attempt_number > max_attempts:
            raise DispatchStopLine("DISPATCH_ATTEMPT_RETRY_EXHAUSTED", run_id)
        prior = conn.execute(
            "SELECT run_id, status, attempt_number FROM dispatch_runs "
            "WHERE policy_id=? ORDER BY attempt_number DESC LIMIT 1",
            (policy_id,),
        ).fetchone()
        if attempt_number == 1:
            if prior is not None:
                raise DispatchStopLine("DISPATCH_ATTEMPT_SEQUENCE_INVALID", run_id)
        elif (
            prior is None
            or int(prior["attempt_number"] or 0) != attempt_number - 1
            or str(prior["run_id"]) != str(payload.get("previous_attempt_id") or "")
            or str(prior["status"])
            not in {"completed", "failed", "cancelled", "timed_out", "parent_lost"}
        ):
            raise DispatchStopLine("DISPATCH_ATTEMPT_PREDECESSOR_INVALID", run_id)
    grounding = payload.get("grounding", {}) or {}
    try:
        conn.execute(
            """
            INSERT INTO dispatch_runs(
              run_id, run_mode, input_message_id, target_agent, gen_ai_system, model,
              session_key, session_key_source, session_uuid, wave, classification, gate,
              gate_reason_code, requires_gate_json, grounding_complete, grounding_digest,
              plan_artifact_hash, adapter_capabilities_json, target_event_seq, response_mode,
              status, planned, thread_id, planned_utc, policy_id, policy_digest,
              attempt_number, previous_attempt_id, management_level, runtime_profile,
              effective_capability_evidence_digest, capability_receipt_json, event_seq
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(run_id) DO UPDATE SET
              run_mode=excluded.run_mode, input_message_id=excluded.input_message_id,
              target_agent=excluded.target_agent, gen_ai_system=excluded.gen_ai_system,
              model=excluded.model, session_key=excluded.session_key,
              session_key_source=excluded.session_key_source, session_uuid=excluded.session_uuid,
              wave=excluded.wave, classification=excluded.classification, gate=excluded.gate,
              gate_reason_code=excluded.gate_reason_code,
              requires_gate_json=excluded.requires_gate_json,
              grounding_complete=excluded.grounding_complete,
              grounding_digest=excluded.grounding_digest,
              plan_artifact_hash=excluded.plan_artifact_hash,
              adapter_capabilities_json=excluded.adapter_capabilities_json,
              target_event_seq=excluded.target_event_seq, response_mode=excluded.response_mode,
              status=excluded.status, planned=1, thread_id=excluded.thread_id,
              planned_utc=excluded.planned_utc, policy_id=excluded.policy_id,
              policy_digest=excluded.policy_digest, attempt_number=excluded.attempt_number,
              previous_attempt_id=excluded.previous_attempt_id,
              management_level=excluded.management_level,
              runtime_profile=excluded.runtime_profile,
              effective_capability_evidence_digest=
                excluded.effective_capability_evidence_digest,
              capability_receipt_json=excluded.capability_receipt_json,
              event_seq=excluded.event_seq
            """,
            (
                run_id,
                payload["run_mode"],
                input_message_id,
                payload["target_agent"],
                payload.get("gen_ai_system"),
                payload.get("model"),
                payload.get("session_key"),
                payload.get("session_key_source"),
                payload.get("session_uuid"),
                payload.get("wave"),
                payload.get("classification"),
                payload.get("gate"),
                payload.get("gate_reason_code"),
                json_dumps(payload.get("requires_gate", [])),
                1 if grounding.get("complete") else 0,
                grounding.get("digest"),
                payload.get("plan_artifact_hash"),
                json_dumps(payload.get("adapter_capabilities", {})),
                payload.get("target_event_seq"),
                payload.get("response_mode"),
                payload.get("status"),
                str(record.get("thread_id", "")),
                payload.get("planned_utc"),
                payload.get("policy_id"),
                payload.get("policy_digest"),
                payload.get("attempt_number"),
                payload.get("previous_attempt_id"),
                payload.get("management_level"),
                payload.get("runtime_profile"),
                payload.get("effective_capability_evidence_digest"),
                json_dumps(payload.get("capability_receipt")),
                event_seq,
            ),
        )
    except sqlite3.IntegrityError as exc:
        code = "DISPATCH_ATTEMPT_ACTIVE" if policy_id else "DISPATCH_RUN_DUPLICATE"
        raise DispatchStopLine(code, run_id) from exc


def _parse_dispatch_utc(value: Any, *, code: str, run_id: str) -> datetime:
    raw = str(value or "")
    if not raw.endswith("Z"):
        raise DispatchStopLine(code, run_id)
    try:
        parsed = datetime.fromisoformat(raw[:-1] + "+00:00")
    except ValueError as exc:
        raise DispatchStopLine(code, run_id) from exc
    if parsed.tzinfo is None:
        raise DispatchStopLine(code, run_id)
    return parsed.astimezone(UTC)


def _validate_dispatch_attempt_authority(policy, payload, run_id: str) -> None:
    """Replay the immutable profile and capability authority for dispatch.v1."""

    frozen = json_loads(policy["runtime_profile_revision_json"], None)
    receipt = payload.get("capability_receipt")
    if not isinstance(frozen, dict) or not isinstance(receipt, dict):
        raise DispatchStopLine("DISPATCH_ATTEMPT_PROFILE_REVISION_INVALID", run_id)
    target = json_loads(policy["target_json"], {})
    if (
        receipt.get("profile_digest") != frozen.get("digest")
        or payload.get("runtime_profile") != frozen.get("name")
        or payload.get("target_agent") != frozen.get("target")
        or payload.get("model") != frozen.get("model")
        or payload.get("gen_ai_system") != frozen.get("provider")
        or not isinstance(target, dict)
        or target.get("durable_role") != frozen.get("durable_role")
        or policy["permission_ceiling"] != frozen.get("permission_mode")
    ):
        raise DispatchStopLine("DISPATCH_ATTEMPT_PROFILE_REVISION_MISMATCH", run_id)
    required = json_loads(policy["required_capabilities_json"], [])
    results = receipt.get("results")
    if not isinstance(required, list) or not isinstance(results, list):
        raise DispatchStopLine("DISPATCH_ATTEMPT_CAPABILITY_RECEIPT_INVALID", run_id)
    by_capability = {
        str(item.get("capability") or ""): item for item in results if isinstance(item, dict)
    }
    if set(by_capability) != {str(item) for item in required}:
        raise DispatchStopLine("DISPATCH_ATTEMPT_CAPABILITY_SET_MISMATCH", run_id)
    assurance_policy = json_loads(policy["assurance_policy_json"], None)
    blocking = (
        isinstance(assurance_policy, dict) and assurance_policy.get("enforcement") == "blocking"
    )
    for item in by_capability.values():
        if item.get("declared") is not True or item.get("effective") is not True:
            raise DispatchStopLine("DISPATCH_ATTEMPT_CAPABILITY_UNPROVEN", run_id)
        if blocking and item.get("evidence_class") not in {
            "generic_host",
            "built_in_driver",
        }:
            raise DispatchStopLine("DISPATCH_ATTEMPT_CAPABILITY_UNTRUSTED", run_id)
    observed = _parse_dispatch_utc(
        receipt.get("observed_utc"),
        code="DISPATCH_ATTEMPT_CAPABILITY_TIME_INVALID",
        run_id=run_id,
    )
    valid_until = _parse_dispatch_utc(
        receipt.get("valid_until_utc"),
        code="DISPATCH_ATTEMPT_CAPABILITY_TIME_INVALID",
        run_id=run_id,
    )
    planned = _parse_dispatch_utc(
        payload.get("planned_utc"),
        code="DISPATCH_ATTEMPT_CAPABILITY_TIME_INVALID",
        run_id=run_id,
    )
    if not (observed <= planned < valid_until) or (valid_until - observed).total_seconds() > 300:
        raise DispatchStopLine("DISPATCH_ATTEMPT_CAPABILITY_EXPIRED", run_id)


def _project_dispatch_run_blocked(conn, record, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    input_message_id = str(payload["input_message_id"])
    _require_known_request(conn, input_message_id, run_id)
    conn.execute(
        """
        INSERT INTO dispatch_runs(
          run_id, run_mode, input_message_id, target_agent, gate,
          block_reason_codes_json, missing_count, status, thread_id, planned_utc, event_seq
        ) VALUES (?,?,?,?,?,?,?,'blocked',?,?,?)
        ON CONFLICT(run_id) DO UPDATE SET
          gate=excluded.gate, block_reason_codes_json=excluded.block_reason_codes_json,
          missing_count=excluded.missing_count, status='blocked', event_seq=excluded.event_seq
        """,
        (
            run_id,
            payload["run_mode"],
            input_message_id,
            payload["target_agent"],
            payload.get("gate"),
            json_dumps(payload.get("block_reason_codes", [])),
            payload.get("missing_count"),
            str(record.get("thread_id", "")),
            payload.get("planned_utc"),
            event_seq,
        ),
    )


def _project_dispatch_lease_acquired(conn, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    known_run = conn.execute("SELECT 1 FROM dispatch_runs WHERE run_id=?", (run_id,)).fetchone()
    if known_run is None:
        # The contract §4 FK dispatch_leases.run_id -> dispatch_runs.run_id, enforced at replay
        # (the codebase enforces FKs via stop-lines, not SQL FK clauses on log-rebuilt tables).
        raise DispatchStopLine(
            DISPATCH_LEASE_UNKNOWN_RUN, f"lease={payload.get('lease_id')} run_id={run_id}"
        )
    try:
        conn.execute(
            """
            INSERT INTO dispatch_leases(
              lease_id, run_id, input_message_id, target_agent, session_uuid,
              ttl_seconds, status, created_utc, event_seq
            ) VALUES (?,?,?,?,?,?,'open',?,?)
            """,
            (
                payload["lease_id"],
                payload["run_id"],
                payload["input_message_id"],
                payload["target_agent"],
                payload.get("session_uuid"),
                payload.get("ttl_seconds"),
                payload.get("created_utc"),
                event_seq,
            ),
        )
    except sqlite3.IntegrityError as exc:
        # The lease_id PK or the uq_dispatch_leases_open partial-unique index rejected the row:
        # a second open lease for the same (input_message_id, target_agent), or a duplicate id.
        raise DispatchStopLine(
            DISPATCH_LEASE_DUPLICATE,
            f"{payload.get('input_message_id')}/{payload.get('target_agent')}",
        ) from exc


def _project_dispatch_lease_released(conn, payload, event_seq: int) -> None:
    lease_id = str(payload["lease_id"])
    run_id = str(payload["run_id"])
    reason = payload.get("reason")
    superseded_by = payload.get("superseded_by_run_id")
    # A release must target an EXISTING, OPEN lease that belongs to the named run; otherwise the
    # UPDATE would silently no-op and the release fact would live only in the log, invisible to the
    # projection and to `agent-q dispatches verify`. Fail closed instead.
    lease = conn.execute(
        "SELECT run_id, status FROM dispatch_leases WHERE lease_id=?", (lease_id,)
    ).fetchone()
    if lease is None:
        raise DispatchStopLine(DISPATCH_LEASE_RELEASE_INVALID, f"unknown lease={lease_id}")
    if lease["status"] != "open":
        raise DispatchStopLine(
            DISPATCH_LEASE_RELEASE_INVALID, f"lease not open: {lease_id} status={lease['status']}"
        )
    if str(lease["run_id"]) != run_id:
        raise DispatchStopLine(
            DISPATCH_LEASE_RELEASE_INVALID,
            f"lease={lease_id} run mismatch event_run={run_id} lease_run={lease['run_id']}",
        )
    if reason == "superseded":
        if not superseded_by or superseded_by == run_id:
            raise DispatchStopLine(
                DISPATCH_SUPERSEDE_INVALID, f"lease={lease_id} superseded_by={superseded_by}"
            )
        # The contract requires the successor to be a run with a dispatch_run_planned (§6); a
        # blocked-only run also creates a row, so check the durable `planned` flag, not mere
        # existence (status mutates as the run advances, so it cannot be the discriminator).
        target = conn.execute(
            "SELECT planned FROM dispatch_runs WHERE run_id=?", (superseded_by,)
        ).fetchone()
        if target is None or not target["planned"]:
            raise DispatchStopLine(
                DISPATCH_SUPERSEDE_INVALID,
                f"superseded_by_run_id is not a planned run: {superseded_by}",
            )
    cur = conn.execute(
        """
        UPDATE dispatch_leases SET status='released', reason=?, superseded_by_run_id=?,
          released_utc=?, event_seq=? WHERE lease_id=? AND status='open'
        """,
        (reason, superseded_by, payload.get("released_utc"), event_seq, lease_id),
    )
    if cur.rowcount != 1:
        raise DispatchStopLine(
            DISPATCH_LEASE_RELEASE_INVALID, f"release affected {cur.rowcount} rows: {lease_id}"
        )


def _project_dispatch_run_started(conn, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    if _open_lease_for_run(conn, run_id) is None:
        raise DispatchStopLine(DISPATCH_RUN_WITHOUT_LEASE, run_id)
    conn.execute(
        "UPDATE dispatch_runs SET status='started', started_utc=?, event_seq=? WHERE run_id=?",
        (payload.get("started_utc"), event_seq, run_id),
    )


def _project_dispatch_run_terminal(conn, kind: str, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    row = conn.execute(
        "SELECT status, started_utc, input_message_id, policy_id FROM dispatch_runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    started = row is not None and row["started_utc"] is not None
    open_lease = _open_lease_for_run(conn, run_id) is not None
    failed_before_start = (
        kind == "dispatch_run_failed"
        and row is not None
        and str(row["status"]) == "planned"
        and not started
        and not open_lease
    )
    if not failed_before_start and not (started and open_lease):
        raise DispatchStopLine(
            DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE,
            f"{run_id} started={started} open_lease={open_lease}",
        )
    if kind == "dispatch_run_completed":
        output_message_id = str(payload["output_message_id"])
        out = conn.execute(
            "SELECT thread_id, sender_instance_id, event_seq FROM messages "
            "WHERE id=? AND kind='response'",
            (output_message_id,),
        ).fetchone()
        if out is None:
            raise DispatchStopLine(
                DISPATCH_OUTPUT_MESSAGE_INVALID, f"{run_id} output_message_id={output_message_id}"
            )
        if row is not None and row["policy_id"]:
            binding = conn.execute(
                "SELECT 1 FROM message_source_context_refs "
                "WHERE message_id=? AND channel='agent-mesh-dispatch' "
                "AND source_event_id=? AND role='authoritative_body'",
                (output_message_id, run_id),
            ).fetchone()
            if binding is None:
                raise DispatchStopLine(
                    DISPATCH_OUTPUT_MESSAGE_INVALID,
                    f"{run_id} output is not dispatcher-bound",
                )
        # Bind against the input request's CANONICAL thread (resolved from messages), never the run's
        # self-declared/possibly-empty stored thread. Fail closed if it cannot be established.
        req_thread = _request_thread_for_run(
            conn, row["input_message_id"] if row is not None else None
        )
        if not req_thread or str(out["thread_id"]) != str(req_thread):
            raise DispatchStopLine(
                DISPATCH_OUTPUT_THREAD_MISMATCH,
                f"{run_id} output_thread={out['thread_id']} req_thread={req_thread!r}",
            )
        launch = conn.execute(
            "SELECT instance_id, status, bound_event_seq, released_event_seq "
            "FROM agent_instance_launch_runs WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if launch is not None:
            if str(out["sender_instance_id"] or "") != str(launch["instance_id"]):
                raise DispatchStopLine(
                    DISPATCH_OUTPUT_INSTANCE_MISMATCH,
                    f"{run_id} output was not authored by its bound child instance",
                )
            output_event_seq = int(out["event_seq"])
            bound_event_seq = int(launch["bound_event_seq"])
            if (
                str(launch["status"]) != "active"
                or launch["released_event_seq"] is not None
                or output_event_seq <= bound_event_seq
                or output_event_seq >= event_seq
            ):
                raise DispatchStopLine(
                    DISPATCH_OUTPUT_ORDER_INVALID,
                    f"{run_id} requires bound child < response < completion < release/terminal",
                )
        conn.execute(
            """
            UPDATE dispatch_runs SET status='completed', output_message_id=?, input_tokens=?,
              cache_read_input_tokens=?, cache_creation_input_tokens=?, total_input_tokens=?,
              completed_utc=?, native_attribution_json=?,
              terminal_code='completed_with_bound_response', event_seq=?
              WHERE run_id=?
            """,
            (
                output_message_id,
                payload.get("input_tokens"),
                payload.get("cache_read_input_tokens"),
                payload.get("cache_creation_input_tokens"),
                payload.get("total_input_tokens"),
                payload.get("completed_utc"),
                (
                    json_dumps(payload["native_attribution"])
                    if payload.get("native_attribution") is not None
                    else None
                ),
                event_seq,
                run_id,
            ),
        )
    else:  # dispatch_run_failed
        conn.execute(
            "UPDATE dispatch_runs SET status='failed', error_class=?, failed_utc=?, "
            "native_attribution_json=?, terminal_code=?, event_seq=? "
            "WHERE run_id=?",
            (
                payload.get("error_class"),
                payload.get("failed_utc"),
                (
                    json_dumps(payload["native_attribution"])
                    if payload.get("native_attribution") is not None
                    else None
                ),
                payload.get("error_class"),
                event_seq,
                run_id,
            ),
        )


def _project_dispatch_run_terminated(conn, payload, event_seq: int) -> None:
    run_id = str(payload["run_id"])
    terminal_state = str(payload["terminal_state"])
    row = conn.execute(
        "SELECT status, started_utc FROM dispatch_runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    if row is None or str(row["status"]) not in {"planned", "started"}:
        raise DispatchStopLine("DISPATCH_RUN_TERMINATION_INVALID", run_id)
    started = row["started_utc"] is not None
    open_lease = _open_lease_for_run(conn, run_id) is not None
    if terminal_state == "timed_out" and not (started and open_lease):
        raise DispatchStopLine(
            "DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE",
            f"{run_id} started={started} open_lease={open_lease}",
        )
    if started and not open_lease:
        raise DispatchStopLine(
            "DISPATCH_RUN_TERMINAL_WITHOUT_STARTED_OR_LEASE",
            f"{run_id} started={started} open_lease={open_lease}",
        )
    error_class = {
        "cancelled": "Cancelled",
        "timed_out": "Timeout",
        "parent_lost": "ParentLoss",
    }[terminal_state]
    conn.execute(
        "UPDATE dispatch_runs SET status=?, error_class=?, failed_utc=?, "
        "terminal_code=?, event_seq=? WHERE run_id=?",
        (
            terminal_state,
            error_class,
            payload["terminated_utc"],
            terminal_state,
            event_seq,
            run_id,
        ),
    )


def _project_dispatch_retry_exhausted(conn, record, payload, event_seq: int) -> None:
    policy_id = str(payload["policy_id"])
    run_id = str(payload["run_id"])
    policy = conn.execute(
        "SELECT request_id, retry_json, retry_exhausted_run_id FROM dispatch_policies "
        "WHERE policy_id=?",
        (policy_id,),
    ).fetchone()
    run = conn.execute(
        "SELECT policy_id, attempt_number, status FROM dispatch_runs WHERE run_id=?",
        (run_id,),
    ).fetchone()
    retry = json_loads(policy["retry_json"], {}) if policy is not None else {}
    maximum = int(retry.get("max_attempts") or 0) if isinstance(retry, dict) else 0
    terminal_statuses = {
        "completed",
        "failed",
        "cancelled",
        "timed_out",
        "parent_lost",
    }
    if (
        policy is None
        or run is None
        or str(record.get("entity_id") or "") != policy_id
        or str(record.get("thread_id") or "") != str(policy["request_id"])
        or str(run["policy_id"] or "") != policy_id
        or int(run["attempt_number"] or 0) != int(payload["attempt_number"])
        or int(payload["max_attempts"]) != maximum
        or int(payload["attempt_number"]) != maximum
        or str(run["status"]) not in terminal_statuses
    ):
        raise DispatchStopLine("DISPATCH_RETRY_EXHAUSTION_INVALID", policy_id)
    latest = conn.execute(
        "SELECT run_id FROM dispatch_runs WHERE policy_id=? "
        "ORDER BY attempt_number DESC, event_seq DESC LIMIT 1",
        (policy_id,),
    ).fetchone()
    if latest is None or str(latest["run_id"]) != run_id:
        raise DispatchStopLine("DISPATCH_RETRY_EXHAUSTION_NOT_CURRENT", policy_id)
    if policy["retry_exhausted_run_id"] is not None:
        raise DispatchStopLine("DISPATCH_RETRY_EXHAUSTION_DUPLICATE", policy_id)
    conn.execute(
        "UPDATE dispatch_policies SET retry_exhausted_run_id=?, retry_exhausted_utc=?, "
        "event_seq=? WHERE policy_id=?",
        (run_id, payload["exhausted_utc"], event_seq, policy_id),
    )


def _project_decision_event(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    config: AgentMeshConfig,
) -> None:
    kind = record["kind"]
    payload = record["payload"]
    dec_ulid = validate_decision_event(
        conn,
        kind=str(kind),
        entity_id=str(record["entity_id"]),
        thread_id=str(record["thread_id"]),
        actor=str(record["actor"]),
        occurred_utc=str(record["occurred_utc"]),
        payload=payload,
    )
    if kind == DECISION_INVARIANT_ACTIVATION_EVENT:
        activation: dict[str, Any] = normalize_invariant_activation_payload(payload)
        activation["event_id"] = str(record["event_id"])
        activation["event_seq"] = int(record["event_seq"])
        conn.execute(
            "INSERT INTO meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (DECISION_INVARIANT_ACTIVATION_META_KEY, json_dumps(activation)),
        )
        return
    if kind == "decision_proposed":
        _project_decision_proposed(conn, record)
        return

    if kind == "decision_accepted":
        row = conn.execute(
            "SELECT human_id, tier, meta_json FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        binding = payload.get("review_gate")
        if binding is not None:
            from agent_mesh.core.assurance import (
                AssuranceResolutionError,
                validate_assurance_gate_binding,
            )

            try:
                validate_assurance_gate_binding(
                    config,
                    conn,
                    binding,
                    boundary_kind="decision",
                    boundary_key=str(row["human_id"]),
                )
            except AssuranceResolutionError as exc:
                raise DispatchStopLine(str(exc), dec_ulid) from exc
        tier = row["tier"]
        meta = json_loads(row["meta_json"], {})
        _append_decision_log(conn, dec_ulid, record)
        if not _decision_quorum_reached(meta, record):
            return
        status = "in_force" if tier in DECISION_IN_FORCE_TIERS else "accepted"
        conn.execute(
            "UPDATE decisions SET status=?, accepted_utc=?, in_force_utc=?, event_seq=? "
            "WHERE dec_ulid=?",
            (
                status,
                record["occurred_utc"],
                record["occurred_utc"] if status == "in_force" else None,
                record["event_seq"],
                dec_ulid,
            ),
        )
        _resolve_matching_approval_actions(conn, record, dec_ulid, config)
    elif kind == "decision_revisited":
        _append_decision_log(conn, dec_ulid, record)
        new_id = payload.get("new_decision_id")
        if new_id and resolve_decision(conn, str(new_id)) is None:
            raise DecisionStopLine(DECISION_PARENT_MISSING, str(new_id))
    elif kind == "decision_superseded":
        successor = resolve_decision(conn, str(payload.get("superseded_by", "")))
        if successor is None:
            raise DecisionStopLine(
                DECISION_SUPERSEDE_TARGET_INVALID, str(payload.get("superseded_by"))
            )
        _ensure_supersede_target_valid(conn, successor)
        _ensure_no_supersede_cycle(conn, dec_ulid, successor)
        conn.execute(
            "UPDATE decisions SET status='superseded', superseded_by=?, event_seq=? WHERE dec_ulid=?",
            (successor, record["event_seq"], dec_ulid),
        )
        conn.execute(
            "UPDATE decisions SET supersedes=?, event_seq=? WHERE dec_ulid=?",
            (dec_ulid, record["event_seq"], successor),
        )
    elif kind == "decision_retired":
        conn.execute(
            "UPDATE decisions SET status='retired', retired_utc=?, event_seq=? WHERE dec_ulid=?",
            (record["occurred_utc"], record["event_seq"], dec_ulid),
        )
    elif kind == "decision_rejected":
        conn.execute(
            "UPDATE decisions SET status='rejected', event_seq=? WHERE dec_ulid=?",
            (record["event_seq"], dec_ulid),
        )
    elif kind == "decision_metadata_updated":
        _project_decision_metadata_updated(conn, record, dec_ulid)
    elif kind == "decision_assumption_violated":
        conn.execute(
            "UPDATE decision_assumptions SET status='violated', invalidated_event_id=? "
            "WHERE dec_ulid=? AND assumption_id=?",
            (record["event_id"], dec_ulid, payload.get("assumption_id")),
        )
    elif kind == "decision_check_failed":
        _append_decision_log(conn, dec_ulid, record)
    elif kind == "decision_drift_detected":
        conn.execute(
            "UPDATE decision_verifications SET last_verified_utc=?, last_outcome='fail', "
            "last_event_id=?, last_binding_json=? WHERE dec_ulid=? AND command=?",
            (
                record["occurred_utc"],
                record["event_id"],
                json_dumps(payload.get("binding")) if payload.get("binding") else None,
                dec_ulid,
                payload.get("command"),
            ),
        )
        conn.execute(
            "UPDATE decisions SET last_verified_utc=?, event_seq=? WHERE dec_ulid=?",
            (record["occurred_utc"], record["event_seq"], dec_ulid),
        )
        _append_decision_log(conn, dec_ulid, record)
    elif kind == "decision_verification_recorded":
        outcome = str(payload.get("outcome") or "")
        if outcome not in {"pass", "fail"}:
            raise ValueError(f"invalid decision verification outcome: {outcome}")
        conn.execute(
            "UPDATE decision_verifications SET last_verified_utc=?, last_outcome=?, "
            "last_event_id=?, last_binding_json=? WHERE dec_ulid=? AND command=?",
            (
                record["occurred_utc"],
                outcome,
                record["event_id"],
                json_dumps(payload.get("binding")) if payload.get("binding") else None,
                dec_ulid,
                payload.get("command"),
            ),
        )
        conn.execute(
            "UPDATE decisions SET last_verified_utc=?, event_seq=? WHERE dec_ulid=?",
            (record["occurred_utc"], record["event_seq"], dec_ulid),
        )
        _append_decision_log(conn, dec_ulid, record)


def _legacy_decision_assumptions(value: Any) -> list[dict[str, Any]]:
    assumptions: list[dict[str, Any]] = []
    raw_values = value if isinstance(value, list) else []
    for index, item in enumerate(raw_values, start=1):
        if isinstance(item, dict):
            assumption_id = str(item.get("id") or item.get("assumption_id") or f"A{index}")
            text = str(item.get("text", ""))
            references = item.get("references", [])
        else:
            assumption_id = f"A{index}"
            text = str(item)
            references = []
        assumptions.append({"id": assumption_id, "text": text, "references": references})
    return assumptions


def _legacy_decision_evidence(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        return {}
    evidence: dict[str, list[str]] = {}
    for raw_kind, raw_values in value.items():
        values = raw_values if isinstance(raw_values, list) else [raw_values]
        evidence[str(raw_kind)] = [str(item) for item in values]
    return evidence


def _project_decision_proposed(conn, record: dict[str, Any]) -> None:
    payload = record["payload"]
    dec_ulid = record["entity_id"]
    human_id = str(payload["human_id"])
    applicability_scope = applicability_scope_for(
        payload.get("applicability_scope"), payload.get("affected_code_globs", [])
    )
    parent = parent_human_id(human_id)
    validate_decision_proposal_identity(
        conn,
        human_id,
        dec_ulid=dec_ulid,
        aliases=(str(alias) for alias in payload.get("aliases", [])),
    )

    supersedes = payload.get("supersedes")
    supersedes_ulid = None
    if supersedes:
        supersedes_ulid = resolve_decision(conn, str(supersedes))
        if supersedes_ulid is None:
            raise DecisionStopLine(DECISION_SUPERSEDE_TARGET_INVALID, str(supersedes))
        _ensure_supersede_target_valid(conn, supersedes_ulid)
        _ensure_no_supersede_cycle(conn, supersedes_ulid, dec_ulid)

    contract_version = _decision_contract_version(payload)
    raw_review_policy = payload.get("review_policy", {})
    if contract_version >= 5:
        normalized_review_policy = normalize_decision_review_policy(
            raw_review_policy, allow_extensions=True
        )
        review_policy = (
            {**raw_review_policy, **normalized_review_policy}
            if isinstance(raw_review_policy, dict)
            else normalized_review_policy
        )
    else:
        review_policy = raw_review_policy
    proposal_author_provenance = _decision_revision_author_provenance(conn, record)
    meta = {
        "context": payload.get("context", ""),
        "decision": payload.get("decision", ""),
        "body_format": payload.get("body_format") or decision_body_format_for_proposal(payload),
        "rejected_alternatives": payload.get("rejected_alternatives", []),
        "consequences": payload.get("consequences", []),
        "review_policy": review_policy,
        "exemptions": payload.get("exemptions", []),
        "generated_artifact_paths": payload.get("generated_artifact_paths", []),
        "proposal_author_provenance": proposal_author_provenance,
        "author_provenance": proposal_author_provenance,
    }
    if "import_batch_id" in payload:
        try:
            meta["import_batch_id"] = normalize_import_batch_id(payload.get("import_batch_id"))
        except DecisionImportTriageError:
            # Historical importers could carry arbitrary provenance labels before
            # this field became canonical. Keep that evidence replayable without
            # admitting it to the bounded imported-decision workflow.
            meta["legacy_import_batch_id"] = str(payload.get("import_batch_id") or "")
    invariants = (
        normalize_decision_invariants(payload.get("invariants", []))
        if contract_version >= 6
        else []
    )
    if invariants:
        meta["invariants"] = invariants
    if isinstance(payload.get("legacy_markdown_body"), str):
        meta["legacy_markdown_body"] = payload["legacy_markdown_body"]
        meta["legacy_body_source"] = str(payload.get("legacy_body_source") or "")
    verification = normalize_decision_verification(payload.get("verification", []))
    drift_risk = _max_drift_risk(
        item.get("drift_risk") for item in verification if isinstance(item, dict)
    )
    conn.execute(
        """
        INSERT INTO decisions(
          dec_ulid, human_id, parent_human_id, title, tier, tier_valid, status,
          contract_version, applicability_scope, enforcement_mode, owner,
          body_sha, body_path, body_bytes, body_media_type, superseded_by, supersedes,
          proposed_utc, accepted_utc, in_force_utc, retired_utc, last_verified_utc, drift_risk,
          event_seq, meta_json
        ) VALUES (?, ?, ?, ?, ?, ?, 'proposed', ?, ?, ?, ?, ?, ?, ?, 'text/markdown', NULL, ?,
          ?, NULL, NULL, NULL, NULL, ?, ?, ?)
        """,
        (
            dec_ulid,
            human_id,
            parent,
            payload["title"],
            payload["tier"],
            is_valid_decision_tier(str(payload["tier"])),
            contract_version,
            applicability_scope,
            payload.get("enforcement_mode") or enforcement_for_tier(str(payload["tier"])),
            payload.get("owner"),
            payload["body_sha"],
            payload.get("body_path"),
            int(payload["body_bytes"]),
            supersedes_ulid,
            record["occurred_utc"],
            drift_risk,
            record["event_seq"],
            json_dumps(meta),
        ),
    )
    aliases = [human_id, *payload.get("aliases", [])]
    for alias in aliases:
        _insert_alias(conn, str(alias), dec_ulid, is_primary=(alias == human_id))
    for pattern in payload.get("affected_code_globs", []):
        _insert_glob(conn, dec_ulid, str(pattern), "affected")
    for pattern in payload.get("exemptions", []):
        _insert_glob(conn, dec_ulid, str(pattern), "exempt")
    for pattern in payload.get("generated_artifact_paths", []):
        _insert_glob(conn, dec_ulid, str(pattern), "generated")
    for check in payload.get("required_checks", []):
        conn.execute(
            "INSERT OR IGNORE INTO decision_checks(dec_ulid, check_name) VALUES (?, ?)",
            (dec_ulid, str(check)),
        )
    for item in verification:
        if isinstance(item, dict):
            conn.execute(
                "INSERT OR IGNORE INTO decision_verifications("
                "dec_ulid, command, execution_mode, argv_json, definition_json, expected_signal, "
                "runtime_cost, drift_risk, "
                "last_verified_utc, last_outcome, last_event_id"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                (
                    dec_ulid,
                    str(item.get("command", "")),
                    str(item.get("execution_mode") or "legacy_shell"),
                    json_dumps(item.get("argv")) if item.get("argv") else None,
                    (
                        json_dumps(safe_verification_definition_material(item))
                        if item.get("schema") == "agent-mesh.decision-verification.v1"
                        else None
                    ),
                    str(item.get("expected_signal", "")),
                    item.get("runtime_cost"),
                    item.get("drift_risk"),
                    item.get("last_verified_utc"),
                    item.get("last_outcome"),
                ),
            )
    raw_assumptions = payload.get("assumptions", [])
    assumptions = (
        normalize_decision_assumptions(raw_assumptions)
        if contract_version >= 5
        else _legacy_decision_assumptions(raw_assumptions)
    )
    for item in assumptions:
        conn.execute(
            "INSERT OR IGNORE INTO decision_assumptions("
            "dec_ulid, assumption_id, text, references_json, status, invalidated_event_id"
            ") VALUES (?, ?, ?, ?, 'active', NULL)",
            (dec_ulid, item["id"], item["text"], json_dumps(item["references"])),
        )
    raw_evidence = payload.get("evidence", {})
    evidence = (
        normalize_decision_evidence(raw_evidence, allow_extensions=True)
        if contract_version >= 5
        else _legacy_decision_evidence(raw_evidence)
    )
    for kind, values in evidence.items():
        for value in values:
            conn.execute(
                "INSERT OR IGNORE INTO decision_evidence("
                "dec_ulid, evidence_kind, ref_value"
                ") VALUES (?, ?, ?)",
                (dec_ulid, kind, value),
            )
    contract_documents = (
        normalize_decision_contract_documents(payload.get("contract_documents", []))
        if contract_version == 8
        else []
    )
    for ordinal, binding in enumerate(contract_documents):
        path, _separator, digest = binding.rpartition("@sha256:")
        conn.execute(
            "INSERT INTO decision_contract_documents(dec_ulid, ordinal, path, sha256, binding) "
            "VALUES (?, ?, ?, ?, ?)",
            (dec_ulid, ordinal, path, digest, binding),
        )
    for tag in payload.get("tags", []):
        conn.execute(
            "INSERT OR IGNORE INTO decision_tags(dec_ulid, tag) VALUES (?, ?)",
            (dec_ulid, str(tag)),
        )
    for ordinal, invariant in enumerate(invariants):
        conn.execute(
            "INSERT INTO decision_invariants(dec_ulid, invariant_id, ordinal, invariant_json) "
            "VALUES (?, ?, ?, ?)",
            (dec_ulid, invariant["invariant_id"], ordinal, json_dumps(invariant)),
        )
        conn.execute(
            "INSERT INTO decision_invariant_identities(dec_ulid, invariant_id, first_event_id) "
            "VALUES (?, ?, ?)",
            (dec_ulid, invariant["invariant_id"], record["event_id"]),
        )


def _project_decision_metadata_updated(conn, record: dict[str, Any], dec_ulid: str) -> None:
    fields = record["payload"].get("fields_changed", {})
    if not isinstance(fields, dict):
        return
    contract_version = _decision_contract_version(record["payload"])
    if contract_version:
        conn.execute(
            "UPDATE decisions SET contract_version=MAX(contract_version, ?) WHERE dec_ulid=?",
            (contract_version, dec_ulid),
        )
    if "human_id" in fields:
        old_new = fields["human_id"]
        if isinstance(old_new, list) and len(old_new) == 2:
            old_id, new_id = str(old_new[0]), str(old_new[1])
            existing = resolve_decision(conn, new_id)
            if existing is not None and existing != dec_ulid:
                raise DecisionStopLine(DECISION_ALIAS_FORK, new_id)
            conn.execute("UPDATE decision_aliases SET is_primary=0 WHERE dec_ulid=?", (dec_ulid,))
            _insert_alias(conn, old_id, dec_ulid, is_primary=False)
            _insert_alias(conn, new_id, dec_ulid, is_primary=True)
            conn.execute(
                "UPDATE decisions SET human_id=?, parent_human_id=?, event_seq=? WHERE dec_ulid=?",
                (new_id, parent_human_id(new_id), record["event_seq"], dec_ulid),
            )
    simple_columns = {
        "title": "title",
        "owner": "owner",
        "applicability_scope": "applicability_scope",
        "body_sha": "body_sha",
        "body_path": "body_path",
        "body_bytes": "body_bytes",
    }
    for field_name, column_name in simple_columns.items():
        if field_name not in fields:
            continue
        new_value = _decision_changed_value(fields[field_name])
        conn.execute(
            f"UPDATE decisions SET {column_name}=?, event_seq=? WHERE dec_ulid=?",
            (new_value, record["event_seq"], dec_ulid),
        )
    if "tier" in fields:
        new_tier = str(_decision_changed_value(fields["tier"]) or "").strip()
        if not new_tier:
            raise ValueError("decision tier must not be empty")
        conn.execute(
            "UPDATE decisions SET tier=?, tier_valid=?, enforcement_mode=?, event_seq=? "
            "WHERE dec_ulid=?",
            (
                new_tier,
                is_valid_decision_tier(new_tier),
                enforcement_for_tier(new_tier),
                record["event_seq"],
                dec_ulid,
            ),
        )
    meta_fields = {
        "context",
        "decision",
        "body_format",
        "rejected_alternatives",
        "consequences",
        "review_policy",
        "exemptions",
        "generated_artifact_paths",
    }
    if meta_fields.intersection(fields) or ("body_sha" in fields and "body_format" not in fields):
        row = conn.execute(
            "SELECT meta_json FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        meta = json_loads(row["meta_json"] if row else None, {})
        if not isinstance(meta, dict):
            meta = {}
        if "body_sha" in fields and "body_format" not in fields:
            meta["body_format"] = DECISION_BODY_FORMAT_UNKNOWN
        for field_name in meta_fields.intersection(fields):
            changed_value = _decision_changed_value(fields[field_name])
            if field_name == "review_policy" and contract_version >= 5:
                normalized_review_policy = normalize_decision_review_policy(
                    changed_value, allow_extensions=True
                )
                meta[field_name] = (
                    {**changed_value, **normalized_review_policy}
                    if isinstance(changed_value, dict)
                    else normalized_review_policy
                )
            else:
                meta[field_name] = changed_value
        conn.execute(
            "UPDATE decisions SET meta_json=?, event_seq=? WHERE dec_ulid=?",
            (json_dumps(meta), record["event_seq"], dec_ulid),
        )

    collections_changed = False
    if "affected_code_globs" in fields:
        values = _decision_changed_value(fields["affected_code_globs"])
        conn.execute("DELETE FROM decision_globs WHERE dec_ulid=? AND kind='affected'", (dec_ulid,))
        for pattern in values if isinstance(values, list) else []:
            _insert_glob(conn, dec_ulid, str(pattern), "affected")
        if (
            "applicability_scope" not in fields
            and _decision_contract_version(record["payload"]) < 5
        ):
            inferred_scope = "paths" if isinstance(values, list) and values else "manual"
            conn.execute(
                "UPDATE decisions SET applicability_scope=?, event_seq=? WHERE dec_ulid=?",
                (inferred_scope, record["event_seq"], dec_ulid),
            )
        collections_changed = True
    for field_name, kind in (
        ("exemptions", "exempt"),
        ("generated_artifact_paths", "generated"),
    ):
        if field_name not in fields:
            continue
        values = _decision_changed_value(fields[field_name])
        conn.execute(
            "DELETE FROM decision_globs WHERE dec_ulid=? AND kind=?",
            (dec_ulid, kind),
        )
        for pattern in values if isinstance(values, list) else []:
            _insert_glob(conn, dec_ulid, str(pattern), kind)
        collections_changed = True
    if "required_checks" in fields:
        values = _decision_changed_value(fields["required_checks"])
        conn.execute("DELETE FROM decision_checks WHERE dec_ulid=?", (dec_ulid,))
        for check in values if isinstance(values, list) else []:
            conn.execute(
                "INSERT OR IGNORE INTO decision_checks(dec_ulid, check_name) VALUES (?, ?)",
                (dec_ulid, str(check)),
            )
        collections_changed = True
    if "verification" in fields:
        raw_values = _decision_changed_value(fields["verification"])
        values = normalize_decision_verification(raw_values if isinstance(raw_values, list) else [])
        conn.execute("DELETE FROM decision_verifications WHERE dec_ulid=?", (dec_ulid,))
        for item in values if isinstance(values, list) else []:
            if not isinstance(item, dict):
                continue
            conn.execute(
                "INSERT OR IGNORE INTO decision_verifications("
                "dec_ulid, command, execution_mode, argv_json, definition_json, expected_signal, "
                "runtime_cost, drift_risk, "
                "last_verified_utc, last_outcome, last_event_id"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
                (
                    dec_ulid,
                    str(item.get("command", "")),
                    str(item.get("execution_mode") or "legacy_shell"),
                    json_dumps(item.get("argv")) if item.get("argv") else None,
                    (
                        json_dumps(safe_verification_definition_material(item))
                        if item.get("schema") == "agent-mesh.decision-verification.v1"
                        else None
                    ),
                    str(item.get("expected_signal", "")),
                    item.get("runtime_cost"),
                    item.get("drift_risk"),
                ),
            )
        conn.execute(
            "UPDATE decisions SET last_verified_utc=NULL, drift_risk=NULL WHERE dec_ulid=?",
            (dec_ulid,),
        )
        collections_changed = True
    if "assumptions" in fields:
        raw_values = _decision_changed_value(fields["assumptions"])
        values = (
            normalize_decision_assumptions(raw_values)
            if contract_version >= 5
            else _legacy_decision_assumptions(raw_values)
        )
        conn.execute("DELETE FROM decision_assumptions WHERE dec_ulid=?", (dec_ulid,))
        for item in values:
            conn.execute(
                "INSERT INTO decision_assumptions("
                "dec_ulid, assumption_id, text, references_json, status, invalidated_event_id"
                ") VALUES (?, ?, ?, ?, 'active', NULL)",
                (
                    dec_ulid,
                    item["id"],
                    item["text"],
                    json_dumps(item["references"]),
                ),
            )
        collections_changed = True
    if "evidence" in fields:
        raw_values = _decision_changed_value(fields["evidence"])
        values = (
            normalize_decision_evidence(raw_values, allow_extensions=True)
            if contract_version >= 5
            else _legacy_decision_evidence(raw_values)
        )
        conn.execute("DELETE FROM decision_evidence WHERE dec_ulid=?", (dec_ulid,))
        for kind, references in values.items():
            for reference in references:
                conn.execute(
                    "INSERT INTO decision_evidence(dec_ulid, evidence_kind, ref_value) "
                    "VALUES (?, ?, ?)",
                    (dec_ulid, kind, reference),
                )
        collections_changed = True
    if "tags" in fields:
        values = _decision_changed_value(fields["tags"])
        conn.execute("DELETE FROM decision_tags WHERE dec_ulid=?", (dec_ulid,))
        for tag in values if isinstance(values, list) else []:
            conn.execute(
                "INSERT OR IGNORE INTO decision_tags(dec_ulid, tag) VALUES (?, ?)",
                (dec_ulid, str(tag)),
            )
        collections_changed = True
    if "invariants" in fields:
        raw_values = _decision_changed_value(fields["invariants"])
        values = normalize_decision_invariants(raw_values if isinstance(raw_values, list) else [])
        conn.execute("DELETE FROM decision_invariants WHERE dec_ulid=?", (dec_ulid,))
        for ordinal, invariant in enumerate(values):
            conn.execute(
                "INSERT INTO decision_invariants(dec_ulid, invariant_id, ordinal, invariant_json) "
                "VALUES (?, ?, ?, ?)",
                (dec_ulid, invariant["invariant_id"], ordinal, json_dumps(invariant)),
            )
            conn.execute(
                "INSERT OR IGNORE INTO decision_invariant_identities("
                "dec_ulid, invariant_id, first_event_id) VALUES (?, ?, ?)",
                (dec_ulid, invariant["invariant_id"], record["event_id"]),
            )
        row = conn.execute(
            "SELECT meta_json FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        meta = json_loads(row["meta_json"] if row else None, {})
        if not isinstance(meta, dict):
            meta = {}
        meta["invariants"] = values
        conn.execute(
            "UPDATE decisions SET meta_json=?, event_seq=? WHERE dec_ulid=?",
            (json_dumps(meta), record["event_seq"], dec_ulid),
        )
        collections_changed = True
    if "contract_documents" in fields:
        values = normalize_decision_contract_documents(
            _decision_changed_value(fields["contract_documents"])
        )
        conn.execute("DELETE FROM decision_contract_documents WHERE dec_ulid=?", (dec_ulid,))
        for ordinal, binding in enumerate(values):
            path, _separator, digest = binding.rpartition("@sha256:")
            conn.execute(
                "INSERT INTO decision_contract_documents(dec_ulid, ordinal, path, sha256, binding) "
                "VALUES (?, ?, ?, ?, ?)",
                (dec_ulid, ordinal, path, digest, binding),
            )
        collections_changed = True
    if collections_changed:
        conn.execute(
            "UPDATE decisions SET event_seq=? WHERE dec_ulid=?",
            (record["event_seq"], dec_ulid),
        )
    if "status" in fields:
        old_new = fields["status"]
        new_status = _decision_changed_value(old_new)
        reset_approval = str(new_status) == "proposed"
        conn.execute(
            "UPDATE decisions SET status=?, "
            "accepted_utc=CASE WHEN ? THEN NULL ELSE accepted_utc END, "
            "in_force_utc=CASE WHEN ? THEN NULL ELSE COALESCE(in_force_utc, ?) END, "
            "event_seq=? "
            "WHERE dec_ulid=?",
            (
                str(new_status),
                reset_approval,
                reset_approval,
                record["occurred_utc"] if str(new_status) == "in_force" else None,
                record["event_seq"],
                dec_ulid,
            ),
        )
    revision_fields = {
        "human_id",
        "title",
        "tier",
        "applicability_scope",
        "owner",
        "context",
        "decision",
        "body_sha",
        "affected_code_globs",
        "exemptions",
        "generated_artifact_paths",
        "required_checks",
        "verification",
        "tags",
        "assumptions",
        "evidence",
        "review_policy",
        "contract_documents",
    }
    if revision_fields.intersection(fields):
        row = conn.execute(
            "SELECT meta_json FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        meta = json_loads(row["meta_json"] if row else None, {})
        if not isinstance(meta, dict):
            meta = {}
        meta["author_provenance"] = _decision_revision_author_provenance(conn, record)
        conn.execute(
            "UPDATE decisions SET meta_json=?, event_seq=? WHERE dec_ulid=?",
            (json_dumps(meta), record["event_seq"], dec_ulid),
        )
    _append_decision_log(conn, dec_ulid, record)


def _decision_changed_value(value: Any) -> Any:
    if isinstance(value, list) and len(value) == 2:
        return value[1]
    return value


def _decision_revision_author_provenance(
    conn: sqlite3.Connection, record: dict[str, Any]
) -> dict[str, Any]:
    """Derive closed authorship facts from the canonical event and instance prefix."""

    actor = str(record.get("actor") or "")
    provenance: dict[str, Any] = {
        "source": "canonical_event",
        "source_event_id": str(record.get("event_id") or ""),
        "source_event_seq": int(record.get("event_seq") or 0),
        "source_event_hash": hash_event_line(canonical_json(record) + b"\n"),
        "participant": actor,
    }
    instance_id = str(record.get("actor_instance_id") or "")
    if not instance_id:
        return provenance
    instance = conn.execute(
        "SELECT participant, external_session_ref_digest, launch_attempt_digest "
        "FROM agent_instances WHERE id=?",
        (instance_id,),
    ).fetchone()
    if instance is None or str(instance["participant"] or "") != actor:
        return provenance
    provenance["instance_id"] = instance_id
    context_digest = str(instance["external_session_ref_digest"] or "") or str(
        instance["launch_attempt_digest"] or ""
    )
    if context_digest:
        provenance["context_digest"] = context_digest
    return provenance


def _project_ops_event(conn, record: dict[str, Any]) -> None:
    if record["kind"] == "decision_reference_resolved":
        payload = record["payload"]
        dec_ulid = resolve_decision(
            conn, str(payload.get("dec_ulid") or payload.get("decision_id"))
        )
        if dec_ulid:
            conn.execute(
                "INSERT OR REPLACE INTO decision_references_in_code("
                "dec_ulid, file_path, line_start, line_end, reference_form, commit_sha, scanner_run_id"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    dec_ulid,
                    payload["file_path"],
                    int(payload["line_start"]),
                    int(payload["line_end"]),
                    payload["reference_form"],
                    payload.get("commit_sha"),
                    payload["scanner_run_id"],
                ),
            )
    _ = conn


def _insert_alias(conn, human_id: str, dec_ulid: str, *, is_primary: bool) -> None:
    existing_rows = conn.execute(
        "SELECT dec_ulid FROM decision_aliases WHERE human_id=?", (human_id,)
    ).fetchall()
    existing = {row["dec_ulid"] for row in existing_rows}
    if existing and existing != {dec_ulid}:
        raise DecisionStopLine(DECISION_ALIAS_FORK, human_id)
    conn.execute(
        "INSERT OR REPLACE INTO decision_aliases(human_id, dec_ulid, is_primary) VALUES (?, ?, ?)",
        (human_id, dec_ulid, 1 if is_primary else 0),
    )


def _insert_glob(conn, dec_ulid: str, pattern: str, kind: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO decision_globs(dec_ulid, pattern, kind) VALUES (?, ?, ?)",
        (dec_ulid, pattern, kind),
    )


def _ensure_supersede_target_valid(conn, dec_ulid: str) -> None:
    row = conn.execute("SELECT status FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    if row is None or row["status"] not in {"accepted", "in_force"}:
        raise DecisionStopLine(DECISION_SUPERSEDE_TARGET_INVALID, dec_ulid)


def _ensure_no_supersede_cycle(conn, old_dec: str, new_dec: str) -> None:
    current: str | None = new_dec
    seen = {old_dec}
    while current:
        if current in seen:
            raise DecisionStopLine(DECISION_SUPERSEDE_CYCLE, f"{old_dec}->{new_dec}")
        seen.add(current)
        row = conn.execute(
            "SELECT superseded_by FROM decisions WHERE dec_ulid=?", (current,)
        ).fetchone()
        current = row["superseded_by"] if row else None


def _append_decision_log(conn, dec_ulid: str, record: dict[str, Any]) -> None:
    row = conn.execute("SELECT meta_json FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    meta = json_loads(row["meta_json"] if row else None, {})
    log = list(meta.get("event_log", []))
    log.append(
        {
            "event_id": record["event_id"],
            "event_seq": int(record["event_seq"]),
            "kind": record["kind"],
            "occurred_utc": record["occurred_utc"],
            "payload": record["payload"],
        }
    )
    meta["event_log"] = log
    conn.execute(
        "UPDATE decisions SET meta_json=?, event_seq=? WHERE dec_ulid=?",
        (json_dumps(meta), record["event_seq"], dec_ulid),
    )


def _decision_quorum_reached(meta: dict[str, Any], current_record: dict[str, Any]) -> bool:
    """Use the shared review-window projection for canonical quorum checks."""

    current_payload = current_record.get("payload", {})
    current_revision_sha = (
        str(current_payload.get("approved_revision_sha") or "")
        if isinstance(current_payload, dict)
        else ""
    )
    review_meta = dict(meta)
    event_log = meta.get("event_log", [])
    review_events = list(event_log) if isinstance(event_log, list) else []
    review_events.append(
        {
            "event_id": current_record.get("event_id"),
            "kind": current_record.get("kind"),
            "occurred_utc": current_record.get("occurred_utc"),
            "actor": current_record.get("actor"),
            "payload": current_payload,
        }
    )
    review_meta["event_log"] = review_events
    try:
        progress = decision_review_progress(review_meta, current_revision_sha)
    except ValueError:
        return False
    return bool(progress["quorum_reached"])


def parent_human_id(human_id: str) -> str | None:
    if SECTION_REF_RE.match(human_id):
        return None
    match = DECISION_ID_RE.match(human_id)
    if not match or not match.group(2):
        return None
    return f"D{match.group(1)}"


def _max_drift_risk(values: Iterable[Any]) -> str | None:
    order = {"low": 1, "medium": 2, "high": 3}
    best: str | None = None
    for value in values:
        text = str(value) if value is not None else ""
        if text in order and (best is None or order[text] > order[best]):
            best = text
    return best


def _packet_type(body: str) -> str | None:
    if "```json" not in body:
        return None
    if "triage" in body.lower():
        return "triage"
    if "plan-ready" in body.lower():
        return "plan-ready"
    return "json"


def _infer_ref_type(ref_value: str) -> str:
    if ref_value.startswith("origin:"):
        return "origin"
    if ref_value.startswith("REQ-"):
        return "req"
    if ref_value.startswith("RES-"):
        return "res"
    if ref_value.startswith("FBK-"):
        return "feedback"
    if ref_value.startswith("BKL-"):
        return "backlog"
    if ref_value.startswith("AI-"):
        return "agent_instance"
    if re.fullmatch(r"[0-9a-f]{7,40}", ref_value):
        return "commit"
    return "unknown"


def _config_from_agent_dir(agent_dir: str | Path | None) -> AgentMeshConfig:
    if agent_dir is None:
        return load_config()
    return config_from_agent_dir(agent_dir)
