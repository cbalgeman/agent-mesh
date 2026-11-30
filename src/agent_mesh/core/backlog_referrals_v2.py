"""Pure contracts for participant-attributed cross-project backlog referrals.

This module deliberately contains no writer, project discovery, lock acquisition,
or activation switch.  Callers must prove the source authority under the source
lock and must supply closed reader-fence and activation evidence before any v2
event is appended.  Target replay validates only the immutable receipt embedded
in its local event.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, NoReturn, Sequence

from agent_mesh.config import PROJECT_KEY_RE, SHA256_RE, STORE_ID_RE
from agent_mesh.core.agent_instances import (
    AgentInstanceError,
    INSTANCE_ID_RE,
    normalize_handle_component,
    normalize_new_instance_handle,
)
from agent_mesh.core.hashing import canonical_json


DECISION_ID = "D035"
DECISION_REVISION_SHA256 = "902c0b2f56469967d56b610743f01e7ff0900ca398fd542dd35b4d1837f34a38"
BACKLOG_REFERRAL_V2_MINIMUM_CONFIG_SCHEMA_VERSION = 2
# Source release gate. Tests may monkeypatch this only in disposable stores.
# A later activation change must replace the provisional callback below with a
# canonical, one-use, operation-bound activation capability before setting it.
BACKLOG_REFERRAL_V2_WRITER_ENABLED = False

SOURCE_INTENT_SCHEMA = "agent-mesh.backlog-referral-source-intent.v2"
TARGET_RECEIPT_SCHEMA = "agent-mesh.backlog-referral-target-receipt.v2"
TARGET_CREATE_SCHEMA = "agent-mesh.backlog-referral-target-create.v2"
TARGET_LINK_SCHEMA = "agent-mesh.backlog-referral-target-link.v2"
TARGET_COMMIT_SCHEMA = "agent-mesh.backlog-referral-target-commit.v2"
SOURCE_COMPLETION_SCHEMA = "agent-mesh.backlog-referral-source-completion.v2"
READER_FENCE_EVIDENCE_SCHEMA = "agent-mesh.backlog-referral-reader-fence.v1"
TARGET_PARTICIPANT_MEMBERSHIP_SCHEMA = (
    "agent-mesh.backlog-referral-target-participant-membership.v1"
)

SOURCE_INTENT_EVENT_KIND = "backlog_referral_source_intent_v2"
TARGET_CREATE_EVENT_KIND = "backlog_referral_target_created_v2"
TARGET_LINK_EVENT_KIND = "backlog_referral_target_linked_v2"
SOURCE_COMPLETION_EVENT_KIND = "backlog_referral_source_completed_v2"
BACKLOG_REFERRAL_V2_EVENT_KINDS = frozenset(
    {
        SOURCE_INTENT_EVENT_KIND,
        TARGET_CREATE_EVENT_KIND,
        TARGET_LINK_EVENT_KIND,
        SOURCE_COMPLETION_EVENT_KIND,
    }
)

ACTION_CREATE = "create"
ACTION_LINK = "link_existing"
RETRY_INTENT_ONLY = "intent_only"
RETRY_TARGET_COMMITTED = "target_committed_receipt_pending"
RETRY_COMPLETE = "complete"

_REFERRAL_ID_RE = re.compile(r"^RFL2-[0-9A-F]{24}$")
_BACKLOG_ID_RE = re.compile(r"^BKL-[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_EVENT_ID_RE = re.compile(r"^ev_[0-9A-HJKMNP-TV-Z]{26}$")
_APPEND_RECEIPT_LIMIT = 64


class BacklogReferralV2Error(ValueError):
    """A v2 referral contract or authorization is invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


class BacklogReferralSimulatedCrash(RuntimeError):
    """Test-only interruption at a durable referral prefix."""


@dataclass(frozen=True)
class BacklogReferralExecutionResult:
    """Exact committed outcome of one referral execution or retry."""

    retry_state: str
    referral_id: str
    source_intent_event_id: str
    source_intent_event_sha256: str
    target_item_id: str
    target_event_id: str
    target_event_sha256: str
    source_completion_event_id: str
    appended_event_kinds: tuple[str, ...]


@dataclass(frozen=True)
class BacklogReferralAppendReceipt:
    """Opaque one-use authority for one exact v2 event append."""

    token: str


@dataclass(frozen=True)
class _BacklogReferralAppendState:
    pid: int
    thread_id: int
    events_path: str
    lock_handle: Any
    event_kind: str
    actor: str
    actor_instance_id: str
    entity_id: str
    payload_json: str


_APPEND_RECEIPTS: dict[str, _BacklogReferralAppendState] = {}
_APPEND_RECEIPTS_LOCK = threading.Lock()


@dataclass(frozen=True)
class SourceReferralIntent:
    referral_id: str
    operation_key: str
    action: str
    source_project_key: str
    source_store_id: str
    source_registry_entry_revision: str
    source_participant: str
    source_instance_handle: str
    source_instance_authority_revision: str
    source_backlog_id: str
    source_backlog_revision: str
    ownership_reason: str
    blocks_current_work: str
    risk: str
    target_project_key: str
    target_store_id: str
    target_registry_entry_revision: str
    target_participant_membership_revision: str
    target_item_id: str
    target_item_revision: str
    target_content_sha256: str
    operation_digest: str
    schema: str = SOURCE_INTENT_SCHEMA

    def as_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "referral_id": self.referral_id,
            "operation_key": self.operation_key,
            "action": self.action,
            "source_project_key": self.source_project_key,
            "source_store_id": self.source_store_id,
            "source_registry_entry_revision": self.source_registry_entry_revision,
            "source_participant": self.source_participant,
            "source_instance_handle": self.source_instance_handle,
            "source_instance_authority_revision": self.source_instance_authority_revision,
            "source_backlog_id": self.source_backlog_id,
            "source_backlog_revision": self.source_backlog_revision,
            "ownership_reason": self.ownership_reason,
            "blocks_current_work": self.blocks_current_work,
            "risk": self.risk,
            "target_project_key": self.target_project_key,
            "target_store_id": self.target_store_id,
            "target_registry_entry_revision": self.target_registry_entry_revision,
            "target_participant_membership_revision": self.target_participant_membership_revision,
            "target_item_id": self.target_item_id,
            "target_item_revision": self.target_item_revision,
            "target_content_sha256": self.target_content_sha256,
            "operation_digest": self.operation_digest,
        }


@dataclass(frozen=True)
class TargetValidationReceipt:
    referral_id: str
    operation_digest: str
    action: str
    source_project_key: str
    source_store_id: str
    source_registry_entry_revision: str
    source_participant: str
    source_instance_handle: str
    source_instance_authority_revision: str
    source_backlog_id: str
    source_backlog_revision: str
    ownership_reason: str
    blocks_current_work: str
    risk: str
    source_intent_event_id: str
    source_intent_event_sha256: str
    target_project_key: str
    target_store_id: str
    target_registry_entry_revision: str
    target_participant_membership_revision: str
    receiving_store_id: str
    target_item_id: str
    target_item_revision: str
    target_content_sha256: str
    receipt_digest: str
    schema: str = TARGET_RECEIPT_SCHEMA

    def as_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "referral_id": self.referral_id,
            "operation_digest": self.operation_digest,
            "action": self.action,
            "source_project_key": self.source_project_key,
            "source_store_id": self.source_store_id,
            "source_registry_entry_revision": self.source_registry_entry_revision,
            "source_participant": self.source_participant,
            "source_instance_handle": self.source_instance_handle,
            "source_instance_authority_revision": self.source_instance_authority_revision,
            "source_backlog_id": self.source_backlog_id,
            "source_backlog_revision": self.source_backlog_revision,
            "ownership_reason": self.ownership_reason,
            "blocks_current_work": self.blocks_current_work,
            "risk": self.risk,
            "source_intent_event_id": self.source_intent_event_id,
            "source_intent_event_sha256": self.source_intent_event_sha256,
            "target_project_key": self.target_project_key,
            "target_store_id": self.target_store_id,
            "target_registry_entry_revision": self.target_registry_entry_revision,
            "target_participant_membership_revision": self.target_participant_membership_revision,
            "receiving_store_id": self.receiving_store_id,
            "target_item_id": self.target_item_id,
            "target_item_revision": self.target_item_revision,
            "target_content_sha256": self.target_content_sha256,
            "receipt_digest": self.receipt_digest,
        }


@dataclass(frozen=True)
class ReaderFenceEvidence:
    source_store_id: str
    target_store_id: str
    decision_revision_sha256: str
    supported_reader_manifest_sha256: str
    source_config_schema_version: int
    source_config_sha256: str
    target_config_schema_version: int
    target_config_sha256: str
    activation_event_id: str
    activation_revision_sha256: str
    schema: str = READER_FENCE_EVIDENCE_SCHEMA

    def as_dict(self) -> dict[str, str | int]:
        return {
            "schema": self.schema,
            "source_store_id": self.source_store_id,
            "target_store_id": self.target_store_id,
            "decision_revision_sha256": self.decision_revision_sha256,
            "supported_reader_manifest_sha256": self.supported_reader_manifest_sha256,
            "source_config_schema_version": self.source_config_schema_version,
            "source_config_sha256": self.source_config_sha256,
            "target_config_schema_version": self.target_config_schema_version,
            "target_config_sha256": self.target_config_sha256,
            "activation_event_id": self.activation_event_id,
            "activation_revision_sha256": self.activation_revision_sha256,
        }


@dataclass(frozen=True)
class SourceCompletionReceipt:
    referral_id: str
    operation_digest: str
    source_store_id: str
    source_participant: str
    source_backlog_id: str
    source_intent_event_id: str
    source_intent_event_sha256: str
    target_store_id: str
    target_item_id: str
    target_event_id: str
    target_event_sha256: str
    target_receipt_digest: str
    schema: str = SOURCE_COMPLETION_SCHEMA

    def as_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "referral_id": self.referral_id,
            "operation_digest": self.operation_digest,
            "source_store_id": self.source_store_id,
            "source_participant": self.source_participant,
            "source_backlog_id": self.source_backlog_id,
            "source_intent_event_id": self.source_intent_event_id,
            "source_intent_event_sha256": self.source_intent_event_sha256,
            "target_store_id": self.target_store_id,
            "target_item_id": self.target_item_id,
            "target_event_id": self.target_event_id,
            "target_event_sha256": self.target_event_sha256,
            "target_receipt_digest": self.target_receipt_digest,
        }


@dataclass(frozen=True)
class TargetCommitEvidence:
    referral_id: str
    operation_digest: str
    target_store_id: str
    target_item_id: str
    target_event_id: str
    target_event_sha256: str
    target_receipt_digest: str
    schema: str = TARGET_COMMIT_SCHEMA

    def as_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "referral_id": self.referral_id,
            "operation_digest": self.operation_digest,
            "target_store_id": self.target_store_id,
            "target_item_id": self.target_item_id,
            "target_event_id": self.target_event_id,
            "target_event_sha256": self.target_event_sha256,
            "target_receipt_digest": self.target_receipt_digest,
        }


def build_source_intent(
    *,
    operation_key: str,
    action: str,
    source_project_key: str,
    source_store_id: str,
    source_registry_entry_revision: str,
    source_participant: str,
    source_instance_handle: str,
    source_instance_authority_revision: str,
    source_backlog_id: str,
    source_backlog_revision: str,
    ownership_reason: str,
    blocks_current_work: str,
    risk: str,
    target_project_key: str,
    target_store_id: str,
    target_registry_entry_revision: str,
    target_participant_membership_revision: str,
    target_item_id: str,
    target_item_revision: str,
    target_content_sha256: str,
) -> SourceReferralIntent:
    """Build the immutable source intent and its deterministic referral identity."""

    material = _validate_intent_material(
        {
            "operation_key": operation_key,
            "action": action,
            "source_project_key": source_project_key,
            "source_store_id": source_store_id,
            "source_registry_entry_revision": source_registry_entry_revision,
            "source_participant": source_participant,
            "source_instance_handle": source_instance_handle,
            "source_instance_authority_revision": source_instance_authority_revision,
            "source_backlog_id": source_backlog_id,
            "source_backlog_revision": source_backlog_revision,
            "ownership_reason": ownership_reason,
            "blocks_current_work": blocks_current_work,
            "risk": risk,
            "target_project_key": target_project_key,
            "target_store_id": target_store_id,
            "target_registry_entry_revision": target_registry_entry_revision,
            "target_participant_membership_revision": target_participant_membership_revision,
            "target_item_id": target_item_id,
            "target_item_revision": target_item_revision,
            "target_content_sha256": target_content_sha256,
        }
    )
    operation_digest = _digest("operation", material)
    referral_id = "RFL2-" + operation_digest[:24].upper()
    return SourceReferralIntent(
        referral_id=referral_id,
        operation_digest=operation_digest,
        **material,
    )


def parse_source_intent(value: Mapping[str, Any]) -> SourceReferralIntent:
    expected = set(SourceReferralIntent.__dataclass_fields__)
    _require_closed(value, expected, code="BACKLOG_REFERRAL_INTENT_INVALID")
    if value.get("schema") != SOURCE_INTENT_SCHEMA:
        _fail("BACKLOG_REFERRAL_INTENT_SCHEMA_UNSUPPORTED", "unsupported source intent schema")
    intent = build_source_intent(
        **{key: value[key] for key in expected - {"schema", "referral_id", "operation_digest"}}
    )
    if value.get("referral_id") != intent.referral_id:
        _fail("BACKLOG_REFERRAL_ID_MISMATCH", "referral ID does not match immutable operation")
    if value.get("operation_digest") != intent.operation_digest:
        _fail("BACKLOG_REFERRAL_OPERATION_DIGEST_MISMATCH", "intent digest is not canonical")
    return intent


def build_target_validation_receipt(
    intent: SourceReferralIntent | Mapping[str, Any],
    *,
    source_intent_event_id: str,
    source_intent_event_sha256: str,
    receiving_store_id: str,
) -> TargetValidationReceipt:
    """Close verified source facts into target-local replay evidence."""

    selected = _coerce_intent(intent)
    event_id = _event_id(source_intent_event_id, field="source_intent_event_id")
    event_sha = _sha(source_intent_event_sha256, field="source_intent_event_sha256")
    receiving = _store(receiving_store_id, field="receiving_store_id")
    if receiving != selected.target_store_id:
        _fail("BACKLOG_REFERRAL_RECEIVING_STORE_MISMATCH", "receipt is for another target store")
    values = {
        key: value
        for key, value in selected.as_dict().items()
        if key not in {"schema", "operation_key"}
    }
    values.update(
        {
            "source_intent_event_id": event_id,
            "source_intent_event_sha256": event_sha,
            "receiving_store_id": receiving,
        }
    )
    digest = _digest("target-receipt", {"schema": TARGET_RECEIPT_SCHEMA, **values})
    return TargetValidationReceipt(receipt_digest=digest, **values)


def parse_target_validation_receipt(
    value: Mapping[str, Any],
) -> TargetValidationReceipt:
    expected = set(TargetValidationReceipt.__dataclass_fields__)
    _require_closed(value, expected, code="BACKLOG_REFERRAL_TARGET_RECEIPT_INVALID")
    if value.get("schema") != TARGET_RECEIPT_SCHEMA:
        _fail(
            "BACKLOG_REFERRAL_TARGET_RECEIPT_SCHEMA_UNSUPPORTED",
            "unsupported target receipt schema",
        )
    receiving = _store(value.get("receiving_store_id"), field="receiving_store_id")
    target_store = _store(value.get("target_store_id"), field="target_store_id")
    if receiving != target_store:
        _fail("BACKLOG_REFERRAL_RECEIVING_STORE_MISMATCH", "receipt target stores disagree")
    # Validate every copied source/target field without depending on mutable
    # source state. The private source idempotency key is deliberately absent.
    validated = _validate_intent_material(
        {
            "operation_key": "receipt-validation",
            "action": value.get("action"),
            "source_project_key": value.get("source_project_key"),
            "source_store_id": value.get("source_store_id"),
            "source_registry_entry_revision": value.get("source_registry_entry_revision"),
            "source_participant": value.get("source_participant"),
            "source_instance_handle": value.get("source_instance_handle"),
            "source_instance_authority_revision": value.get("source_instance_authority_revision"),
            "source_backlog_id": value.get("source_backlog_id"),
            "source_backlog_revision": value.get("source_backlog_revision"),
            "ownership_reason": value.get("ownership_reason"),
            "blocks_current_work": value.get("blocks_current_work"),
            "risk": value.get("risk"),
            "target_project_key": value.get("target_project_key"),
            "target_store_id": value.get("target_store_id"),
            "target_registry_entry_revision": value.get("target_registry_entry_revision"),
            "target_participant_membership_revision": value.get(
                "target_participant_membership_revision"
            ),
            "target_item_id": value.get("target_item_id"),
            "target_item_revision": value.get("target_item_revision"),
            "target_content_sha256": value.get("target_content_sha256"),
        }
    )
    # operation_key is intentionally absent from the target receipt. The target
    # binds the source-computed operation digest and its derived referral ID;
    # pre-append validation proves exact equality with the locked source intent.
    declared_operation = _sha(value.get("operation_digest"), field="operation_digest")
    referral_id = _referral_id(value.get("referral_id"))
    if referral_id != "RFL2-" + declared_operation[:24].upper():
        _fail("BACKLOG_REFERRAL_ID_MISMATCH", "referral ID does not match operation digest")
    values = {key: value[key] for key in expected - {"schema", "receipt_digest"}}
    values.update(
        {key: field_value for key, field_value in validated.items() if key != "operation_key"}
    )
    values["operation_digest"] = declared_operation
    values["referral_id"] = referral_id
    values["source_intent_event_id"] = _event_id(
        value.get("source_intent_event_id"), field="source_intent_event_id"
    )
    values["source_intent_event_sha256"] = _sha(
        value.get("source_intent_event_sha256"), field="source_intent_event_sha256"
    )
    expected_digest = _digest("target-receipt", {"schema": TARGET_RECEIPT_SCHEMA, **values})
    if value.get("receipt_digest") != expected_digest:
        _fail("BACKLOG_REFERRAL_TARGET_RECEIPT_DIGEST_MISMATCH", "target receipt was modified")
    return TargetValidationReceipt(receipt_digest=expected_digest, **values)


def build_reader_fence_evidence(
    *,
    source_store_id: str,
    target_store_id: str,
    supported_reader_manifest_sha256: str,
    source_config_schema_version: int,
    source_config_sha256: str,
    target_config_schema_version: int,
    target_config_sha256: str,
    activation_event_id: str,
    activation_revision_sha256: str,
    decision_revision_sha256: str = DECISION_REVISION_SHA256,
) -> ReaderFenceEvidence:
    evidence = ReaderFenceEvidence(
        source_store_id=_store(source_store_id, field="source_store_id"),
        target_store_id=_store(target_store_id, field="target_store_id"),
        decision_revision_sha256=_sha(decision_revision_sha256, field="decision_revision_sha256"),
        supported_reader_manifest_sha256=_sha(
            supported_reader_manifest_sha256, field="supported_reader_manifest_sha256"
        ),
        source_config_schema_version=_schema_version(
            source_config_schema_version, field="source_config_schema_version"
        ),
        source_config_sha256=_sha(source_config_sha256, field="source_config_sha256"),
        target_config_schema_version=_schema_version(
            target_config_schema_version, field="target_config_schema_version"
        ),
        target_config_sha256=_sha(target_config_sha256, field="target_config_sha256"),
        activation_event_id=_event_id(activation_event_id, field="activation_event_id"),
        activation_revision_sha256=_sha(
            activation_revision_sha256, field="activation_revision_sha256"
        ),
    )
    if evidence.source_store_id == evidence.target_store_id:
        _fail("BACKLOG_REFERRAL_NOT_CROSS_PROJECT", "source and target stores must differ")
    if (
        evidence.source_config_schema_version != BACKLOG_REFERRAL_V2_MINIMUM_CONFIG_SCHEMA_VERSION
        or evidence.target_config_schema_version
        != BACKLOG_REFERRAL_V2_MINIMUM_CONFIG_SCHEMA_VERSION
    ):
        _fail(
            "BACKLOG_REFERRAL_READER_FENCE_MISSING",
            "both stores require the reviewed schema-2 compatibility fence",
        )
    if evidence.decision_revision_sha256 != DECISION_REVISION_SHA256:
        _fail(
            "BACKLOG_REFERRAL_DECISION_REVISION_MISMATCH",
            "reader evidence is not bound to accepted D035",
        )
    return evidence


def parse_reader_fence_evidence(value: Mapping[str, Any]) -> ReaderFenceEvidence:
    expected = set(ReaderFenceEvidence.__dataclass_fields__)
    _require_closed(value, expected, code="BACKLOG_REFERRAL_READER_EVIDENCE_INVALID")
    if value.get("schema") != READER_FENCE_EVIDENCE_SCHEMA:
        _fail(
            "BACKLOG_REFERRAL_READER_EVIDENCE_SCHEMA_UNSUPPORTED",
            "unsupported reader evidence schema",
        )
    return build_reader_fence_evidence(**{key: value[key] for key in expected - {"schema"}})


def require_reader_activation(
    evidence: ReaderFenceEvidence | Mapping[str, Any] | None,
    *,
    source_store_id: str,
    target_store_id: str,
) -> ReaderFenceEvidence:
    """Fail closed unless both store fences and separate activation are evidenced."""

    if evidence is None:
        _fail("BACKLOG_REFERRAL_V2_DISABLED", "reader-fence and activation evidence is required")
    selected = (
        evidence
        if isinstance(evidence, ReaderFenceEvidence)
        else parse_reader_fence_evidence(evidence)
    )
    if selected.source_store_id != source_store_id or selected.target_store_id != target_store_id:
        _fail(
            "BACKLOG_REFERRAL_READER_FENCE_STORE_MISMATCH",
            "reader evidence is for different stores",
        )
    return selected


def validate_target_append_authorization(
    intent: SourceReferralIntent | Mapping[str, Any],
    receipt: TargetValidationReceipt | Mapping[str, Any],
    *,
    reader_evidence: ReaderFenceEvidence | Mapping[str, Any] | None,
    event_kind: str,
    event_actor: str,
    actor_instance_id: str,
    entity_id: str,
) -> None:
    """Validate the single narrow target append authorized by a source intent."""

    selected_intent = _coerce_intent(intent)
    selected_receipt = _coerce_receipt(receipt)
    require_reader_activation(
        reader_evidence,
        source_store_id=selected_intent.source_store_id,
        target_store_id=selected_intent.target_store_id,
    )
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    expected_kind = (
        TARGET_CREATE_EVENT_KIND
        if selected_intent.action == ACTION_CREATE
        else TARGET_LINK_EVENT_KIND
    )
    if event_kind != expected_kind:
        _fail(
            "BACKLOG_REFERRAL_TARGET_EVENT_KIND_FORBIDDEN",
            "authorization cannot be used for this event kind",
        )
    if event_actor != selected_intent.source_participant:
        _fail(
            "BACKLOG_REFERRAL_TARGET_ACTOR_MISMATCH",
            "target actor must equal the source home participant",
        )
    if actor_instance_id:
        _fail(
            "BACKLOG_REFERRAL_TARGET_INSTANCE_FORBIDDEN",
            "target envelope cannot carry a source or shadow instance ID",
        )
    if entity_id != selected_intent.target_item_id:
        _fail("BACKLOG_REFERRAL_TARGET_ITEM_MISMATCH", "authorization is bound to one target item")


def validate_target_event_replay(
    payload: Mapping[str, Any],
    *,
    event_kind: str,
    event_actor: str,
    actor_instance_id: str,
    entity_id: str,
    receiving_store_id: str,
) -> TargetValidationReceipt:
    """Validate a committed target event using target-local evidence only."""

    if event_kind == TARGET_CREATE_EVENT_KIND:
        receipt = validate_target_create_payload(payload)
    elif event_kind == TARGET_LINK_EVENT_KIND:
        receipt = validate_target_link_payload(payload)
    else:
        _fail(
            "BACKLOG_REFERRAL_TARGET_EVENT_KIND_FORBIDDEN",
            "unsupported referral event kind",
        )
    if event_actor != receipt.source_participant:
        _fail(
            "BACKLOG_REFERRAL_TARGET_ACTOR_MISMATCH",
            "target actor must equal the bound source home participant",
        )
    if actor_instance_id:
        _fail(
            "BACKLOG_REFERRAL_TARGET_INSTANCE_FORBIDDEN",
            "participant-attributed target event cannot carry an instance ID",
        )
    if entity_id != receipt.target_item_id:
        _fail(
            "BACKLOG_REFERRAL_TARGET_ITEM_MISMATCH",
            "event entity does not match its receipt",
        )
    if receiving_store_id != receipt.receiving_store_id:
        _fail(
            "BACKLOG_REFERRAL_RECEIVING_STORE_MISMATCH",
            "event is replaying in another store",
        )
    return receipt


def validate_referral_event_payload(
    event_kind: str,
    payload: Mapping[str, Any],
    *,
    event_actor: str,
    actor_instance_id: str,
    entity_id: str,
    receiving_store_id: str,
) -> dict[str, Any]:
    """Normalize one v2 event without opening another store or mutable registry."""

    if event_kind == SOURCE_INTENT_EVENT_KIND:
        intent = parse_source_intent(payload)
        if (
            event_actor != intent.source_participant
            or not actor_instance_id
            or entity_id != intent.source_backlog_id
            or receiving_store_id != intent.source_store_id
        ):
            _fail(
                "BACKLOG_REFERRAL_SOURCE_ENVELOPE_MISMATCH",
                "source intent envelope does not match its immutable authority",
            )
        return intent.as_dict()
    if event_kind in {TARGET_CREATE_EVENT_KIND, TARGET_LINK_EVENT_KIND}:
        validate_target_event_replay(
            payload,
            event_kind=event_kind,
            event_actor=event_actor,
            actor_instance_id=actor_instance_id,
            entity_id=entity_id,
            receiving_store_id=receiving_store_id,
        )
        return dict(payload)
    if event_kind == SOURCE_COMPLETION_EVENT_KIND:
        completion = parse_source_completion_receipt(payload)
        if (
            event_actor != completion.source_participant
            or not actor_instance_id
            or entity_id != completion.source_backlog_id
            or receiving_store_id != completion.source_store_id
        ):
            _fail(
                "BACKLOG_REFERRAL_SOURCE_ENVELOPE_MISMATCH",
                "source completion envelope does not match its receipt",
            )
        return completion.as_dict()
    _fail("BACKLOG_REFERRAL_EVENT_KIND_INVALID", "unsupported v2 referral event kind")


def mint_backlog_referral_append_receipt(
    *,
    events_path: str | Path,
    lock_handle: Any,
    event_kind: str,
    actor: str,
    actor_instance_id: str,
    entity_id: str,
    payload: Mapping[str, Any],
    receiving_store_id: str,
    reader_evidence: ReaderFenceEvidence | Mapping[str, Any] | None,
) -> BacklogReferralAppendReceipt:
    """Mint one lock/process/thread/event-bound append authority after preflight."""

    from agent_mesh.core.lock import is_active_lock_handle

    if not BACKLOG_REFERRAL_V2_WRITER_ENABLED:
        _fail(
            "BACKLOG_REFERRAL_V2_WRITER_DISABLED",
            "this source release cannot append participant-attributed referrals",
        )

    path = Path(events_path).resolve()
    if lock_handle is None or not is_active_lock_handle(lock_handle, path.parent / ".mail-lock"):
        _fail(
            "BACKLOG_REFERRAL_APPEND_LOCK_REQUIRED",
            "append receipt requires the acquired receiving-store lock",
        )
    normalized = validate_referral_event_payload(
        event_kind,
        payload,
        event_actor=actor,
        actor_instance_id=actor_instance_id,
        entity_id=entity_id,
        receiving_store_id=receiving_store_id,
    )
    if event_kind == SOURCE_INTENT_EVENT_KIND:
        intent = parse_source_intent(normalized)
        source_store_id, target_store_id = intent.source_store_id, intent.target_store_id
    elif event_kind in {TARGET_CREATE_EVENT_KIND, TARGET_LINK_EVENT_KIND}:
        raw_receipt = normalized.get("validation_receipt")
        if not isinstance(raw_receipt, Mapping):
            _fail("BACKLOG_REFERRAL_TARGET_RECEIPT_INVALID", "target receipt is required")
        target_receipt = parse_target_validation_receipt(raw_receipt)
        source_store_id = target_receipt.source_store_id
        target_store_id = target_receipt.target_store_id
    else:
        completion = parse_source_completion_receipt(normalized)
        source_store_id, target_store_id = completion.source_store_id, completion.target_store_id
    require_reader_activation(
        reader_evidence,
        source_store_id=source_store_id,
        target_store_id=target_store_id,
    )
    selected_evidence = (
        reader_evidence
        if isinstance(reader_evidence, ReaderFenceEvidence)
        else parse_reader_fence_evidence(reader_evidence or {})
    )
    _verify_receiving_config_fence(
        path.parent / "config.toml",
        evidence=selected_evidence,
        receiving_store_id=receiving_store_id,
        allow_digest_drift=event_kind == SOURCE_COMPLETION_EVENT_KIND,
    )
    token = secrets.token_urlsafe(32)
    state = _BacklogReferralAppendState(
        pid=os.getpid(),
        thread_id=threading.get_ident(),
        events_path=str(path),
        lock_handle=lock_handle,
        event_kind=event_kind,
        actor=actor,
        actor_instance_id=actor_instance_id,
        entity_id=entity_id,
        payload_json=json.dumps(normalized, sort_keys=True, separators=(",", ":")),
    )
    with _APPEND_RECEIPTS_LOCK:
        if len(_APPEND_RECEIPTS) >= _APPEND_RECEIPT_LIMIT:
            _fail(
                "BACKLOG_REFERRAL_APPEND_CAPACITY_EXHAUSTED",
                "append receipt capacity is exhausted",
            )
        _APPEND_RECEIPTS[token] = state
    return BacklogReferralAppendReceipt(token=token)


def consume_backlog_referral_append_receipt(
    receipt: BacklogReferralAppendReceipt | None,
    *,
    events_path: str | Path,
    lock_handle: Any,
    event_kind: str,
    actor: str,
    actor_instance_id: str,
    entity_id: str,
    payload: Mapping[str, Any],
    receiving_store_id: str,
) -> bool:
    """Consume one exact append authority; failure never leaves it reusable."""

    from agent_mesh.core.lock import is_active_lock_handle

    if receipt is None:
        return False
    with _APPEND_RECEIPTS_LOCK:
        state = _APPEND_RECEIPTS.pop(receipt.token, None)
    if state is None:
        return False
    path = Path(events_path).resolve()
    normalized = validate_referral_event_payload(
        event_kind,
        payload,
        event_actor=actor,
        actor_instance_id=actor_instance_id,
        entity_id=entity_id,
        receiving_store_id=receiving_store_id,
    )
    return bool(
        state.pid == os.getpid()
        and state.thread_id == threading.get_ident()
        and state.events_path == str(path)
        and state.lock_handle is lock_handle
        and is_active_lock_handle(lock_handle, path.parent / ".mail-lock")
        and state.event_kind == event_kind
        and state.actor == actor
        and state.actor_instance_id == actor_instance_id
        and state.entity_id == entity_id
        and secrets.compare_digest(
            state.payload_json,
            json.dumps(normalized, sort_keys=True, separators=(",", ":")),
        )
    )


def discard_backlog_referral_append_receipt(
    receipt: BacklogReferralAppendReceipt | None,
) -> None:
    if receipt is None:
        return
    with _APPEND_RECEIPTS_LOCK:
        _APPEND_RECEIPTS.pop(receipt.token, None)


def source_instance_authority_revision(
    records: Sequence[Mapping[str, Any]], *, instance_handle: str
) -> tuple[str, str]:
    """Return the current source instance ID and a content-bound authority revision."""

    from agent_mesh.core.agent_instances import resolve_agent_instance_from_records
    from agent_mesh.core.cross_project_messages import instance_authority_revision

    instance = resolve_agent_instance_from_records(records, instance_handle)
    if instance is None or instance.status != "active":
        _fail(
            "BACKLOG_REFERRAL_SOURCE_INSTANCE_UNAVAILABLE",
            "source public handle must resolve to one active instance",
        )
    lifecycle = [
        dict(record)
        for record in records
        if str(record.get("entity_id") or "") == instance.id
        and str(record.get("kind") or "").startswith("agent_instance_")
    ]
    lifecycle_revision = _digest(
        "source-instance-lifecycle",
        {"instance_id": instance.id, "events": lifecycle},
    )
    revision = instance_authority_revision(
        participant=instance.participant,
        instance_handle=instance.label,
        lifecycle_status=instance.status,
        addressable=True,
        canonical_lifecycle_revision_sha256=lifecycle_revision,
    )
    return instance.id, revision


def execute_backlog_referral_v2(
    *,
    source_config: Any,
    target_config: Any,
    intent: SourceReferralIntent | Mapping[str, Any],
    reader_evidence: ReaderFenceEvidence | Mapping[str, Any],
    source_actor_instance_id: str,
    title: str,
    item_type: str,
    summary: str,
    activation_authorizer: Callable[[ReaderFenceEvidence, SourceReferralIntent], None] | None,
    stop_after: str = "",
) -> BacklogReferralExecutionResult:
    """Execute or resume one fully prevalidated v2 referral under global locks.

    This is the disabled writer's concrete coordinator.  No production CLI or
    Workbench route calls it.  A future activation surface must supply a
    verifier for the separately human-authorized activation revision; accepting
    an evidence object by itself is deliberately insufficient.
    """

    from agent_mesh.core.agent_instances import resolve_agent_instance_from_records
    from agent_mesh.core.events import Event, append_event, generate_event_id
    from agent_mesh.core.hashing import canonical_json, hash_event_line
    from agent_mesh.core.lock import acquire
    from agent_mesh.project_registry import read_project_registry_snapshot, registry_path
    from agent_mesh.store.rebuild import read_event_records, rebuild_all
    from agent_mesh.store.sqlite import connect

    if not BACKLOG_REFERRAL_V2_WRITER_ENABLED:
        _fail(
            "BACKLOG_REFERRAL_V2_WRITER_DISABLED",
            "this source release cannot execute participant-attributed referrals",
        )
    selected = _coerce_intent(intent)
    evidence = require_reader_activation(
        reader_evidence,
        source_store_id=selected.source_store_id,
        target_store_id=selected.target_store_id,
    )
    if activation_authorizer is None:
        _fail(
            "BACKLOG_REFERRAL_ACTIVATION_AUTHORITY_REQUIRED",
            "a separate human activation verifier is required",
        )
    if stop_after not in {"", "source_intent", "target_commit"}:
        _fail("BACKLOG_REFERRAL_STOP_POINT_INVALID", "unsupported simulated stop point")
    if (
        source_config.store_id != selected.source_store_id
        or target_config.store_id != selected.target_store_id
        or source_config.project_key != selected.source_project_key
        or target_config.project_key != selected.target_project_key
    ):
        _fail("BACKLOG_REFERRAL_STORE_MISMATCH", "loaded stores do not match the source intent")

    registry_lock = acquire(registry_path().parent / ".projects-lock")
    store_locks: list[tuple[Any, Any]] = []
    last_sequences: dict[str, int | None] = {
        source_config.store_id: None,
        target_config.store_id: None,
    }
    try:
        configs = sorted((source_config, target_config), key=lambda value: value.store_id)
        for config in configs:
            store_locks.append((config, acquire(config.agent_dir / ".mail-lock")))
        lock_by_store = {config.store_id: lock for config, lock in store_locks}

        rebuild_all(source_config)
        rebuild_all(target_config)
        source_records = list(read_event_records(source_config.events_path))
        target_records = list(read_event_records(target_config.events_path))
        from agent_mesh.core.backlog_tracking import backlog_projection_revision_sha256

        def validate_mutable_admission() -> None:
            snapshot = read_project_registry_snapshot(
                max_entries=256,
                deadline=time.monotonic() + 8.0,
            )
            entries = {entry.id: entry for entry in snapshot.entries}
            source_entry = entries.get(selected.source_store_id)
            target_entry = entries.get(selected.target_store_id)
            if (
                source_entry is None
                or target_entry is None
                or source_entry.key != selected.source_project_key
                or target_entry.key != selected.target_project_key
                or source_entry.root != source_config.project_root.resolve()
                or target_entry.root != target_config.project_root.resolve()
                or source_entry.revision_sha256 != selected.source_registry_entry_revision
                or target_entry.revision_sha256 != selected.target_registry_entry_revision
            ):
                _fail(
                    "BACKLOG_REFERRAL_REGISTRY_AUTHORITY_STALE",
                    "source or target registry authority changed",
                )
            instance_id, authority_revision = source_instance_authority_revision(
                source_records,
                instance_handle=selected.source_instance_handle,
            )
            instance = resolve_agent_instance_from_records(
                source_records, selected.source_instance_handle
            )
            if (
                instance is None
                or instance_id != source_actor_instance_id
                or instance.participant != selected.source_participant
                or authority_revision != selected.source_instance_authority_revision
            ):
                _fail(
                    "BACKLOG_REFERRAL_SOURCE_INSTANCE_AUTHORITY_STALE",
                    "source instance authority changed",
                )
            validate_target_participant_membership(
                selected,
                target_participants=target_config.participants,
            )
            source_conn = connect(source_config.db_path)
            try:
                source_row = source_conn.execute(
                    "SELECT * FROM backlog_items WHERE id=?", (selected.source_backlog_id,)
                ).fetchone()
            finally:
                source_conn.close()
            if source_row is None:
                _fail(
                    "BACKLOG_REFERRAL_SOURCE_ITEM_MISSING",
                    "source backlog item is unavailable",
                )
            if backlog_projection_revision_sha256(source_row) != selected.source_backlog_revision:
                _fail(
                    "BACKLOG_REFERRAL_SOURCE_REVISION_MISMATCH",
                    "source backlog revision is stale",
                )

        activation_authorizer(evidence, selected)
        appended: list[str] = []
        intent_matches: list[tuple[dict[str, Any], SourceReferralIntent]] = []
        for record in source_records:
            if record.get("kind") != SOURCE_INTENT_EVENT_KIND:
                continue
            candidate = parse_source_intent(record.get("payload") or {})
            if candidate.operation_key == selected.operation_key:
                intent_matches.append((record, candidate))
        if len(intent_matches) > 1:
            _fail("BACKLOG_REFERRAL_INTENT_CONFLICT", "operation key has multiple source intents")
        if intent_matches:
            intent_record, prior_intent = intent_matches[0]
            require_matching_intent(prior_intent, selected)
            source_intent_event_id = str(intent_record["event_id"])
            source_intent_event_sha = hash_event_line(canonical_json(intent_record) + b"\n")
        else:
            validate_mutable_admission()
            source_event = Event(
                event_id=generate_event_id(),
                actor=selected.source_participant,
                actor_instance_id=source_actor_instance_id,
                kind=SOURCE_INTENT_EVENT_KIND,
                entity_id=selected.source_backlog_id,
                thread_id=selected.source_backlog_id,
                payload=selected.as_dict(),
            )
            source_receipt = mint_backlog_referral_append_receipt(
                events_path=source_config.events_path,
                lock_handle=lock_by_store[selected.source_store_id],
                event_kind=source_event.kind,
                actor=source_event.actor,
                actor_instance_id=source_event.actor_instance_id,
                entity_id=source_event.entity_id,
                payload=source_event.payload,
                receiving_store_id=selected.source_store_id,
                reader_evidence=evidence,
            )
            result = append_event(
                source_config.events_path,
                source_event,
                lock_acquired=True,
                _backlog_referral_receipt=source_receipt,
                _lock_handle=lock_by_store[selected.source_store_id],
            )
            last_sequences[selected.source_store_id] = result.event.event_seq
            source_intent_event_id = result.event.event_id
            source_intent_event_sha = result.event_hash
            appended.append(SOURCE_INTENT_EVENT_KIND)
            source_records.append(result.event.to_dict())
            if stop_after == "source_intent":
                raise BacklogReferralSimulatedCrash(RETRY_INTENT_ONLY)

        target_receipt = build_target_validation_receipt(
            selected,
            source_intent_event_id=source_intent_event_id,
            source_intent_event_sha256=source_intent_event_sha,
            receiving_store_id=selected.target_store_id,
        )
        committed: list[dict[str, Any]] = []
        for record in target_records:
            if record.get("kind") not in {TARGET_CREATE_EVENT_KIND, TARGET_LINK_EVENT_KIND}:
                continue
            raw = record.get("payload") or {}
            raw_receipt = raw.get("validation_receipt") if isinstance(raw, Mapping) else None
            if isinstance(raw_receipt, Mapping) and raw_receipt.get("referral_id") == selected.referral_id:
                committed.append(record)
        if len(committed) > 1:
            _fail("BACKLOG_REFERRAL_TARGET_CONFLICT", "referral has multiple target commits")
        if committed:
            target_record = committed[0]
            persisted_receipt = validate_target_event_replay(
                target_record.get("payload") or {},
                event_kind=str(target_record["kind"]),
                event_actor=str(target_record.get("actor") or ""),
                actor_instance_id=str(target_record.get("actor_instance_id") or ""),
                entity_id=str(target_record.get("entity_id") or ""),
                receiving_store_id=selected.target_store_id,
            )
            _require_receipt_matches_intent(persisted_receipt, selected)
            if persisted_receipt != target_receipt:
                _fail("BACKLOG_REFERRAL_TARGET_CONFLICT", "target receipt differs from source intent")
            target_event_id = str(target_record["event_id"])
            target_event_sha = hash_event_line(canonical_json(target_record) + b"\n")
            # A committed target result is immutable. Completion repair needs
            # both stores to remain fenced, but harmless config-byte changes
            # after the target append cannot strand the source receipt.
            _verify_receiving_config_fence(
                source_config.config_path,
                evidence=evidence,
                receiving_store_id=selected.source_store_id,
                allow_digest_drift=True,
            )
            _verify_receiving_config_fence(
                target_config.config_path,
                evidence=evidence,
                receiving_store_id=selected.target_store_id,
                allow_digest_drift=True,
            )
        else:
            # Intent-only recovery is still a new target write. Recheck every
            # mutable admission fact even though the source intent is durable.
            if intent_matches:
                validate_mutable_admission()
            target_conn = connect(target_config.db_path)
            try:
                target_row = target_conn.execute(
                    "SELECT * FROM backlog_items WHERE id=?", (selected.target_item_id,)
                ).fetchone()
            finally:
                target_conn.close()
            if selected.action == ACTION_CREATE:
                if target_row is not None:
                    _fail("BACKLOG_REFERRAL_TARGET_ITEM_EXISTS", "target item already exists")
                target_payload = build_target_create_payload(
                    selected,
                    target_receipt,
                    title=title,
                    item_type=item_type,
                    summary=summary,
                )
                target_kind = TARGET_CREATE_EVENT_KIND
            else:
                if target_row is None:
                    _fail("BACKLOG_REFERRAL_TARGET_ITEM_MISSING", "selected target item is unavailable")
                if backlog_projection_revision_sha256(target_row) != selected.target_item_revision:
                    _fail(
                        "BACKLOG_REFERRAL_TARGET_REVISION_MISMATCH",
                        "selected target item revision is stale",
                    )
                target_payload = build_target_link_payload(selected, target_receipt)
                target_kind = TARGET_LINK_EVENT_KIND
            target_event = Event(
                event_id=generate_event_id(),
                actor=selected.source_participant,
                kind=target_kind,
                entity_id=selected.target_item_id,
                thread_id=selected.target_item_id,
                payload=target_payload,
            )
            append_receipt = mint_backlog_referral_append_receipt(
                events_path=target_config.events_path,
                lock_handle=lock_by_store[selected.target_store_id],
                event_kind=target_event.kind,
                actor=target_event.actor,
                actor_instance_id="",
                entity_id=target_event.entity_id,
                payload=target_event.payload,
                receiving_store_id=selected.target_store_id,
                reader_evidence=evidence,
            )
            result = append_event(
                target_config.events_path,
                target_event,
                lock_acquired=True,
                _backlog_referral_receipt=append_receipt,
                _lock_handle=lock_by_store[selected.target_store_id],
            )
            last_sequences[selected.target_store_id] = result.event.event_seq
            target_event_id = result.event.event_id
            target_event_sha = result.event_hash
            appended.append(target_kind)
            if stop_after == "target_commit":
                raise BacklogReferralSimulatedCrash(RETRY_TARGET_COMMITTED)

        commit = build_target_commit_evidence(
            selected,
            target_receipt,
            target_event_id=target_event_id,
            target_event_sha256=target_event_sha,
        )
        completion = build_source_completion_receipt(selected, target_receipt, commit)
        completions = [
            record
            for record in source_records
            if record.get("kind") == SOURCE_COMPLETION_EVENT_KIND
            and isinstance(record.get("payload"), Mapping)
            and record["payload"].get("referral_id") == selected.referral_id
        ]
        if len(completions) > 1:
            _fail("BACKLOG_REFERRAL_COMPLETION_CONFLICT", "referral has multiple completions")
        if completions:
            persisted = parse_source_completion_receipt(completions[0]["payload"])
            if persisted != completion:
                _fail("BACKLOG_REFERRAL_COMPLETION_CONFLICT", "source completion differs")
            completion_event_id = str(completions[0]["event_id"])
        else:
            completion_event = Event(
                event_id=generate_event_id(),
                actor=selected.source_participant,
                actor_instance_id=source_actor_instance_id,
                kind=SOURCE_COMPLETION_EVENT_KIND,
                entity_id=selected.source_backlog_id,
                thread_id=selected.source_backlog_id,
                payload=completion.as_dict(),
            )
            completion_receipt = mint_backlog_referral_append_receipt(
                events_path=source_config.events_path,
                lock_handle=lock_by_store[selected.source_store_id],
                event_kind=completion_event.kind,
                actor=completion_event.actor,
                actor_instance_id=completion_event.actor_instance_id,
                entity_id=completion_event.entity_id,
                payload=completion_event.payload,
                receiving_store_id=selected.source_store_id,
                reader_evidence=evidence,
            )
            result = append_event(
                source_config.events_path,
                completion_event,
                lock_acquired=True,
                _backlog_referral_receipt=completion_receipt,
                _lock_handle=lock_by_store[selected.source_store_id],
            )
            last_sequences[selected.source_store_id] = result.event.event_seq
            completion_event_id = result.event.event_id
            appended.append(SOURCE_COMPLETION_EVENT_KIND)
        return BacklogReferralExecutionResult(
            retry_state=RETRY_COMPLETE,
            referral_id=selected.referral_id,
            source_intent_event_id=source_intent_event_id,
            source_intent_event_sha256=source_intent_event_sha,
            target_item_id=selected.target_item_id,
            target_event_id=target_event_id,
            target_event_sha256=target_event_sha,
            source_completion_event_id=completion_event_id,
            appended_event_kinds=tuple(appended),
        )
    finally:
        for config, lock in reversed(store_locks):
            lock.release(last_event_seq=last_sequences[config.store_id])
        registry_lock.release()


def _verify_receiving_config_fence(
    config_path: Path,
    *,
    evidence: ReaderFenceEvidence,
    receiving_store_id: str,
    allow_digest_drift: bool = False,
) -> None:
    """Bind the append receipt to the actual no-follow schema-2 store fence."""

    try:
        info = config_path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise OSError("config is not a regular no-follow file")
        raw = config_path.read_bytes()
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise BacklogReferralV2Error("BACKLOG_REFERRAL_READER_FENCE_UNAVAILABLE", str(exc)) from exc
    actual_sha = hashlib.sha256(raw).hexdigest()
    actual_version = parsed.get("schema_version")
    if receiving_store_id == evidence.source_store_id:
        expected_version = evidence.source_config_schema_version
        expected_sha = evidence.source_config_sha256
    elif receiving_store_id == evidence.target_store_id:
        expected_version = evidence.target_config_schema_version
        expected_sha = evidence.target_config_sha256
    else:
        _fail(
            "BACKLOG_REFERRAL_READER_FENCE_STORE_MISMATCH",
            "receiving store is absent from reader evidence",
        )
    version_matches = (
        isinstance(actual_version, int)
        and actual_version >= BACKLOG_REFERRAL_V2_MINIMUM_CONFIG_SCHEMA_VERSION
        if allow_digest_drift
        else actual_version == expected_version
    )
    digest_matches = allow_digest_drift or secrets.compare_digest(actual_sha, expected_sha)
    if not version_matches or not digest_matches:
        _fail(
            "BACKLOG_REFERRAL_READER_FENCE_STALE",
            "receiving config does not match the reviewed schema-2 fence",
        )


def build_target_create_payload(
    intent: SourceReferralIntent | Mapping[str, Any],
    receipt: TargetValidationReceipt | Mapping[str, Any],
    *,
    title: str,
    item_type: str,
    summary: str,
) -> dict[str, Any]:
    selected_intent = _coerce_intent(intent)
    selected_receipt = _coerce_receipt(receipt)
    if selected_intent.action != ACTION_CREATE:
        _fail("BACKLOG_REFERRAL_ACTION_MISMATCH", "intent does not authorize creation")
    content = {
        "title": _nonempty(title, field="title", maximum=500),
        "item_type": _nonempty(item_type, field="item_type", maximum=128),
        "summary": _text(summary, field="summary", maximum=10_000),
    }
    if target_content_digest(**content) != selected_intent.target_content_sha256:
        _fail(
            "BACKLOG_REFERRAL_TARGET_CONTENT_MISMATCH",
            "target create content differs from source intent",
        )
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    return {
        "schema": TARGET_CREATE_SCHEMA,
        "referral_id": selected_intent.referral_id,
        "item_id": selected_intent.target_item_id,
        **content,
        "status": "triaged",
        "disposition": "needs-investigation",
        "lane": "triage",
        "workflow_origin": "external-input",
        "validation_receipt": selected_receipt.as_dict(),
    }


def validate_target_create_payload(value: Mapping[str, Any]) -> TargetValidationReceipt:
    expected = {
        "schema",
        "referral_id",
        "item_id",
        "title",
        "item_type",
        "summary",
        "status",
        "disposition",
        "lane",
        "workflow_origin",
        "validation_receipt",
    }
    _require_closed(value, expected, code="BACKLOG_REFERRAL_TARGET_CREATE_INVALID")
    if value.get("schema") != TARGET_CREATE_SCHEMA:
        _fail(
            "BACKLOG_REFERRAL_TARGET_CREATE_SCHEMA_UNSUPPORTED", "unsupported target create schema"
        )
    if (
        value.get("status"),
        value.get("disposition"),
        value.get("lane"),
        value.get("workflow_origin"),
    ) != ("triaged", "needs-investigation", "triage", "external-input"):
        _fail("BACKLOG_REFERRAL_TARGET_CREATE_SCOPE_INVALID", "target workflow fields are fixed")
    raw_receipt = value.get("validation_receipt")
    if not isinstance(raw_receipt, Mapping):
        _fail("BACKLOG_REFERRAL_TARGET_RECEIPT_INVALID", "validation receipt must be an object")
    receipt = parse_target_validation_receipt(raw_receipt)
    if receipt.action != ACTION_CREATE or value.get("item_id") != receipt.target_item_id:
        _fail("BACKLOG_REFERRAL_TARGET_ITEM_MISMATCH", "create payload and receipt disagree")
    if value.get("referral_id") != receipt.referral_id:
        _fail("BACKLOG_REFERRAL_ID_MISMATCH", "create payload and receipt disagree")
    content = {
        "title": _nonempty(value.get("title"), field="title", maximum=500),
        "item_type": _nonempty(value.get("item_type"), field="item_type", maximum=128),
        "summary": _text(value.get("summary"), field="summary", maximum=10_000),
    }
    if target_content_digest(**content) != receipt.target_content_sha256:
        _fail("BACKLOG_REFERRAL_TARGET_CONTENT_MISMATCH", "create content does not match receipt")
    return receipt


def build_target_link_payload(
    intent: SourceReferralIntent | Mapping[str, Any],
    receipt: TargetValidationReceipt | Mapping[str, Any],
) -> dict[str, Any]:
    selected_intent = _coerce_intent(intent)
    selected_receipt = _coerce_receipt(receipt)
    if selected_intent.action != ACTION_LINK:
        _fail("BACKLOG_REFERRAL_ACTION_MISMATCH", "intent does not authorize an existing-item link")
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    return {
        "schema": TARGET_LINK_SCHEMA,
        "referral_id": selected_intent.referral_id,
        "item_id": selected_intent.target_item_id,
        "expected_item_revision": selected_intent.target_item_revision,
        "validation_receipt": selected_receipt.as_dict(),
    }


def validate_target_link_payload(value: Mapping[str, Any]) -> TargetValidationReceipt:
    expected = {"schema", "referral_id", "item_id", "expected_item_revision", "validation_receipt"}
    _require_closed(value, expected, code="BACKLOG_REFERRAL_TARGET_LINK_INVALID")
    if value.get("schema") != TARGET_LINK_SCHEMA:
        _fail("BACKLOG_REFERRAL_TARGET_LINK_SCHEMA_UNSUPPORTED", "unsupported target link schema")
    raw_receipt = value.get("validation_receipt")
    if not isinstance(raw_receipt, Mapping):
        _fail("BACKLOG_REFERRAL_TARGET_RECEIPT_INVALID", "validation receipt must be an object")
    receipt = parse_target_validation_receipt(raw_receipt)
    if receipt.action != ACTION_LINK:
        _fail("BACKLOG_REFERRAL_ACTION_MISMATCH", "receipt does not authorize a link")
    if (
        value.get("referral_id") != receipt.referral_id
        or value.get("item_id") != receipt.target_item_id
    ):
        _fail("BACKLOG_REFERRAL_TARGET_ITEM_MISMATCH", "link payload and receipt disagree")
    if value.get("expected_item_revision") != receipt.target_item_revision:
        _fail("BACKLOG_REFERRAL_TARGET_REVISION_MISMATCH", "link is bound to another item revision")
    return receipt


def build_target_commit_evidence(
    intent: SourceReferralIntent | Mapping[str, Any],
    receipt: TargetValidationReceipt | Mapping[str, Any],
    *,
    target_event_id: str,
    target_event_sha256: str,
) -> TargetCommitEvidence:
    selected_intent = _coerce_intent(intent)
    selected_receipt = _coerce_receipt(receipt)
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    return TargetCommitEvidence(
        referral_id=selected_intent.referral_id,
        operation_digest=selected_intent.operation_digest,
        target_store_id=selected_intent.target_store_id,
        target_item_id=selected_intent.target_item_id,
        target_event_id=_event_id(target_event_id, field="target_event_id"),
        target_event_sha256=_sha(target_event_sha256, field="target_event_sha256"),
        target_receipt_digest=selected_receipt.receipt_digest,
    )


def parse_target_commit_evidence(value: Mapping[str, Any]) -> TargetCommitEvidence:
    expected = set(TargetCommitEvidence.__dataclass_fields__)
    _require_closed(value, expected, code="BACKLOG_REFERRAL_TARGET_COMMIT_INVALID")
    if value.get("schema") != TARGET_COMMIT_SCHEMA:
        _fail(
            "BACKLOG_REFERRAL_TARGET_COMMIT_SCHEMA_UNSUPPORTED", "unsupported target commit schema"
        )
    return TargetCommitEvidence(
        referral_id=_referral_id(value.get("referral_id")),
        operation_digest=_sha(value.get("operation_digest"), field="operation_digest"),
        target_store_id=_store(value.get("target_store_id"), field="target_store_id"),
        target_item_id=_backlog_id(value.get("target_item_id"), field="target_item_id"),
        target_event_id=_event_id(value.get("target_event_id"), field="target_event_id"),
        target_event_sha256=_sha(value.get("target_event_sha256"), field="target_event_sha256"),
        target_receipt_digest=_sha(
            value.get("target_receipt_digest"), field="target_receipt_digest"
        ),
    )


def build_source_completion_receipt(
    intent: SourceReferralIntent | Mapping[str, Any],
    receipt: TargetValidationReceipt | Mapping[str, Any],
    target_commit: TargetCommitEvidence | Mapping[str, Any],
) -> SourceCompletionReceipt:
    selected_intent = _coerce_intent(intent)
    selected_receipt = _coerce_receipt(receipt)
    selected_commit = (
        target_commit
        if isinstance(target_commit, TargetCommitEvidence)
        else parse_target_commit_evidence(target_commit)
    )
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    _require_commit_matches(selected_commit, selected_intent, selected_receipt)
    return SourceCompletionReceipt(
        referral_id=selected_intent.referral_id,
        operation_digest=selected_intent.operation_digest,
        source_store_id=selected_intent.source_store_id,
        source_participant=selected_intent.source_participant,
        source_backlog_id=selected_intent.source_backlog_id,
        source_intent_event_id=selected_receipt.source_intent_event_id,
        source_intent_event_sha256=selected_receipt.source_intent_event_sha256,
        target_store_id=selected_intent.target_store_id,
        target_item_id=selected_intent.target_item_id,
        target_event_id=selected_commit.target_event_id,
        target_event_sha256=selected_commit.target_event_sha256,
        target_receipt_digest=selected_receipt.receipt_digest,
    )


def parse_source_completion_receipt(value: Mapping[str, Any]) -> SourceCompletionReceipt:
    expected = set(SourceCompletionReceipt.__dataclass_fields__)
    _require_closed(value, expected, code="BACKLOG_REFERRAL_COMPLETION_INVALID")
    if value.get("schema") != SOURCE_COMPLETION_SCHEMA:
        _fail("BACKLOG_REFERRAL_COMPLETION_SCHEMA_UNSUPPORTED", "unsupported completion schema")
    return SourceCompletionReceipt(
        referral_id=_referral_id(value.get("referral_id")),
        operation_digest=_sha(value.get("operation_digest"), field="operation_digest"),
        source_store_id=_store(value.get("source_store_id"), field="source_store_id"),
        source_participant=_participant(value.get("source_participant")),
        source_backlog_id=_backlog_id(value.get("source_backlog_id"), field="source_backlog_id"),
        source_intent_event_id=_event_id(
            value.get("source_intent_event_id"), field="source_intent_event_id"
        ),
        source_intent_event_sha256=_sha(
            value.get("source_intent_event_sha256"), field="source_intent_event_sha256"
        ),
        target_store_id=_store(value.get("target_store_id"), field="target_store_id"),
        target_item_id=_backlog_id(value.get("target_item_id"), field="target_item_id"),
        target_event_id=_event_id(value.get("target_event_id"), field="target_event_id"),
        target_event_sha256=_sha(value.get("target_event_sha256"), field="target_event_sha256"),
        target_receipt_digest=_sha(
            value.get("target_receipt_digest"), field="target_receipt_digest"
        ),
    )


def classify_retry_prefix(
    intent: SourceReferralIntent | Mapping[str, Any],
    *,
    target_receipt: TargetValidationReceipt | Mapping[str, Any] | None = None,
    target_commit: TargetCommitEvidence | Mapping[str, Any] | None = None,
    source_completion: SourceCompletionReceipt | Mapping[str, Any] | None = None,
) -> str:
    """Classify and validate the three durable crash/retry prefixes."""

    selected_intent = _coerce_intent(intent)
    if target_receipt is None or target_commit is None:
        if source_completion is not None or target_receipt is not None or target_commit is not None:
            _fail(
                "BACKLOG_REFERRAL_PREFIX_INVALID",
                "target receipt, committed event evidence, and completion must form an ordered prefix",
            )
        return RETRY_INTENT_ONLY
    selected_receipt = _coerce_receipt(target_receipt)
    _require_receipt_matches_intent(selected_receipt, selected_intent)
    selected_commit = (
        target_commit
        if isinstance(target_commit, TargetCommitEvidence)
        else parse_target_commit_evidence(target_commit)
    )
    _require_commit_matches(selected_commit, selected_intent, selected_receipt)
    if source_completion is None:
        return RETRY_TARGET_COMMITTED
    completion = (
        source_completion
        if isinstance(source_completion, SourceCompletionReceipt)
        else parse_source_completion_receipt(source_completion)
    )
    expected = {
        "referral_id": selected_intent.referral_id,
        "operation_digest": selected_intent.operation_digest,
        "source_store_id": selected_intent.source_store_id,
        "source_participant": selected_intent.source_participant,
        "source_backlog_id": selected_intent.source_backlog_id,
        "source_intent_event_id": selected_receipt.source_intent_event_id,
        "source_intent_event_sha256": selected_receipt.source_intent_event_sha256,
        "target_store_id": selected_intent.target_store_id,
        "target_item_id": selected_intent.target_item_id,
        "target_receipt_digest": selected_receipt.receipt_digest,
        "target_event_id": selected_commit.target_event_id,
        "target_event_sha256": selected_commit.target_event_sha256,
    }
    if any(getattr(completion, key) != expected_value for key, expected_value in expected.items()):
        _fail(
            "BACKLOG_REFERRAL_COMPLETION_CONFLICT", "completion is bound to another referral result"
        )
    return RETRY_COMPLETE


def _require_commit_matches(
    commit: TargetCommitEvidence,
    intent: SourceReferralIntent,
    receipt: TargetValidationReceipt,
) -> None:
    expected = {
        "referral_id": intent.referral_id,
        "operation_digest": intent.operation_digest,
        "target_store_id": intent.target_store_id,
        "target_item_id": intent.target_item_id,
        "target_receipt_digest": receipt.receipt_digest,
    }
    if any(getattr(commit, key) != expected_value for key, expected_value in expected.items()):
        _fail(
            "BACKLOG_REFERRAL_TARGET_COMMIT_CONFLICT", "target event is bound to another referral"
        )


def require_matching_intent(
    existing: SourceReferralIntent | Mapping[str, Any],
    candidate: SourceReferralIntent | Mapping[str, Any],
) -> SourceReferralIntent:
    """Accept an exact retry and reject reuse of an operation key for new intent."""

    selected_existing = _coerce_intent(existing)
    selected_candidate = _coerce_intent(candidate)
    if selected_existing.operation_key != selected_candidate.operation_key:
        _fail("BACKLOG_REFERRAL_OPERATION_KEY_MISMATCH", "retry operation key differs")
    if selected_existing != selected_candidate:
        _fail(
            "BACKLOG_REFERRAL_INTENT_CONFLICT", "operation key is already bound to different intent"
        )
    return selected_existing


def target_participant_membership_revision(participants: tuple[str, ...] | list[str]) -> str:
    """Bind the complete canonical target participant set used at pre-append."""

    if not isinstance(participants, (tuple, list)) or not participants:
        _fail("BACKLOG_REFERRAL_TARGET_PARTICIPANTS_INVALID", "target participants are required")
    normalized = tuple(_participant(value) for value in participants)
    if len(set(normalized)) != len(normalized):
        _fail("BACKLOG_REFERRAL_TARGET_PARTICIPANTS_INVALID", "target participants must be unique")
    return _digest(
        "target-participant-membership",
        {"schema": TARGET_PARTICIPANT_MEMBERSHIP_SCHEMA, "participants": sorted(normalized)},
    )


def validate_target_participant_membership(
    intent: SourceReferralIntent | Mapping[str, Any],
    *,
    target_participants: tuple[str, ...] | list[str],
) -> None:
    """Require target configuration to contain the source home participant exactly."""

    selected = _coerce_intent(intent)
    if selected.source_participant not in target_participants:
        _fail(
            "BACKLOG_REFERRAL_TARGET_PARTICIPANT_MISSING",
            "source home participant is not configured in the target",
        )
    observed = target_participant_membership_revision(target_participants)
    if observed != selected.target_participant_membership_revision:
        _fail(
            "BACKLOG_REFERRAL_TARGET_PARTICIPANTS_STALE",
            "target participant membership changed after intent creation",
        )


def target_content_digest(*, title: str, item_type: str, summary: str) -> str:
    content = {
        "title": _nonempty(title, field="title", maximum=500),
        "item_type": _nonempty(item_type, field="item_type", maximum=128),
        "summary": _text(summary, field="summary", maximum=10_000),
    }
    return _digest("target-create-content", content)


def target_item_id_for_referral(referral_id: str) -> str:
    """Return the target ID fixed by one immutable referral identity."""

    raw = _nonempty(referral_id, field="referral_id", maximum=128)
    if _REFERRAL_ID_RE.fullmatch(raw):
        suffix = raw.removeprefix("RFL2-")
    else:
        suffix = _digest("target-item-id", {"referral_seed": raw})[:24].upper()
    return _backlog_id(f"BKL-RFL2-{suffix}", field="target_item_id")


_INTENT_MATERIAL_FIELDS = {
    "operation_key",
    "action",
    "source_project_key",
    "source_store_id",
    "source_registry_entry_revision",
    "source_participant",
    "source_instance_handle",
    "source_instance_authority_revision",
    "source_backlog_id",
    "source_backlog_revision",
    "ownership_reason",
    "blocks_current_work",
    "risk",
    "target_project_key",
    "target_store_id",
    "target_registry_entry_revision",
    "target_participant_membership_revision",
    "target_item_id",
    "target_item_revision",
    "target_content_sha256",
}


def _validate_intent_material(value: Mapping[str, Any]) -> dict[str, str]:
    _require_closed(value, _INTENT_MATERIAL_FIELDS, code="BACKLOG_REFERRAL_INTENT_INVALID")
    action = _nonempty(value.get("action"), field="action")
    if action not in {ACTION_CREATE, ACTION_LINK}:
        _fail("BACKLOG_REFERRAL_ACTION_INVALID", "action must be create or link_existing")
    source_project = _project(value.get("source_project_key"), field="source_project_key")
    target_project = _project(value.get("target_project_key"), field="target_project_key")
    source_store = _store(value.get("source_store_id"), field="source_store_id")
    target_store = _store(value.get("target_store_id"), field="target_store_id")
    if source_project == target_project or source_store == target_store:
        _fail("BACKLOG_REFERRAL_NOT_CROSS_PROJECT", "source and target must be distinct projects")
    participant = _participant(value.get("source_participant"))
    handle = _instance_handle(value.get("source_instance_handle"), participant=participant)
    target_revision = _text(value.get("target_item_revision"), field="target_item_revision")
    if action == ACTION_CREATE and target_revision:
        _fail(
            "BACKLOG_REFERRAL_TARGET_REVISION_FORBIDDEN",
            "create cannot bind an existing target revision",
        )
    if action == ACTION_LINK:
        target_revision = _sha(target_revision, field="target_item_revision")
        if value.get("target_content_sha256"):
            _fail(
                "BACKLOG_REFERRAL_TARGET_CONTENT_FORBIDDEN",
                "existing-item links cannot carry replacement content",
            )
    return {
        "operation_key": _nonempty(value.get("operation_key"), field="operation_key", maximum=256),
        "action": action,
        "source_project_key": source_project,
        "source_store_id": source_store,
        "source_registry_entry_revision": _sha(
            value.get("source_registry_entry_revision"), field="source_registry_entry_revision"
        ),
        "source_participant": participant,
        "source_instance_handle": handle,
        "source_instance_authority_revision": _sha(
            value.get("source_instance_authority_revision"),
            field="source_instance_authority_revision",
        ),
        "source_backlog_id": _backlog_id(value.get("source_backlog_id"), field="source_backlog_id"),
        "source_backlog_revision": _sha(
            value.get("source_backlog_revision"), field="source_backlog_revision"
        ),
        "ownership_reason": _nonempty(
            value.get("ownership_reason"), field="ownership_reason", maximum=2_000
        ),
        "blocks_current_work": _text(
            value.get("blocks_current_work"), field="blocks_current_work", maximum=2_000
        ),
        "risk": _text(value.get("risk"), field="risk", maximum=2_000),
        "target_project_key": target_project,
        "target_store_id": target_store,
        "target_registry_entry_revision": _sha(
            value.get("target_registry_entry_revision"), field="target_registry_entry_revision"
        ),
        "target_participant_membership_revision": _sha(
            value.get("target_participant_membership_revision"),
            field="target_participant_membership_revision",
        ),
        "target_item_id": _backlog_id(value.get("target_item_id"), field="target_item_id"),
        "target_item_revision": target_revision,
        "target_content_sha256": (
            _sha(value.get("target_content_sha256"), field="target_content_sha256")
            if action == ACTION_CREATE
            else _text(value.get("target_content_sha256"), field="target_content_sha256")
        ),
    }


def _require_receipt_matches_intent(
    receipt: TargetValidationReceipt, intent: SourceReferralIntent
) -> None:
    for field in (
        "referral_id",
        "operation_digest",
        "action",
        "source_project_key",
        "source_store_id",
        "source_registry_entry_revision",
        "source_participant",
        "source_instance_handle",
        "source_instance_authority_revision",
        "source_backlog_id",
        "source_backlog_revision",
        "ownership_reason",
        "blocks_current_work",
        "risk",
        "target_project_key",
        "target_store_id",
        "target_registry_entry_revision",
        "target_participant_membership_revision",
        "target_item_id",
        "target_item_revision",
        "target_content_sha256",
    ):
        if getattr(receipt, field) != getattr(intent, field):
            _fail(
                "BACKLOG_REFERRAL_TARGET_RECEIPT_CONFLICT",
                f"receipt {field} differs from source intent",
            )
    if receipt.receiving_store_id != intent.target_store_id:
        _fail("BACKLOG_REFERRAL_RECEIVING_STORE_MISMATCH", "receipt is for another store")


def _coerce_intent(value: SourceReferralIntent | Mapping[str, Any]) -> SourceReferralIntent:
    return value if isinstance(value, SourceReferralIntent) else parse_source_intent(value)


def _coerce_receipt(
    value: TargetValidationReceipt | Mapping[str, Any],
) -> TargetValidationReceipt:
    return (
        value
        if isinstance(value, TargetValidationReceipt)
        else parse_target_validation_receipt(value)
    )


def _digest(domain: str, value: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        f"agent-mesh:backlog-referral-v2:{domain}\x00".encode() + canonical_json(dict(value))
    ).hexdigest()


def _require_closed(value: Mapping[str, Any], expected: set[str], *, code: str) -> None:
    if not isinstance(value, Mapping) or set(value) != expected:
        _fail(code, "fields must match the closed schema")


def _project(value: Any, *, field: str) -> str:
    selected = _nonempty(value, field=field)
    if not PROJECT_KEY_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_PROJECT_KEY_INVALID", f"{field} is invalid")
    return selected


def _store(value: Any, *, field: str) -> str:
    selected = _nonempty(value, field=field)
    if not STORE_ID_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_STORE_ID_INVALID", f"{field} is invalid")
    return selected


def _sha(value: Any, *, field: str) -> str:
    selected = _nonempty(value, field=field)
    if not SHA256_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_REVISION_INVALID", f"{field} must be lowercase SHA-256")
    return selected


def _schema_version(value: Any, *, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        _fail("BACKLOG_REFERRAL_READER_FENCE_INVALID", f"{field} is invalid")
    return value


def _participant(value: Any) -> str:
    selected = _nonempty(value, field="source_participant", maximum=128)
    try:
        normalized = normalize_handle_component(selected, field_name="source participant")
    except AgentInstanceError as exc:
        raise BacklogReferralV2Error("BACKLOG_REFERRAL_PARTICIPANT_INVALID", str(exc)) from exc
    if selected != normalized:
        _fail("BACKLOG_REFERRAL_PARTICIPANT_INVALID", "participant must already be canonical")
    return selected


def _instance_handle(value: Any, *, participant: str) -> str:
    selected = _nonempty(value, field="source_instance_handle", maximum=128)
    if INSTANCE_ID_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_HIDDEN_INSTANCE_ID_FORBIDDEN", "public source handle required")
    try:
        normalized = normalize_new_instance_handle(selected, participant=participant)
    except AgentInstanceError as exc:
        raise BacklogReferralV2Error("BACKLOG_REFERRAL_INSTANCE_HANDLE_INVALID", str(exc)) from exc
    if selected != normalized:
        _fail("BACKLOG_REFERRAL_INSTANCE_HANDLE_INVALID", "source handle must already be canonical")
    return selected


def _backlog_id(value: Any, *, field: str) -> str:
    selected = _nonempty(value, field=field, maximum=132)
    if not _BACKLOG_ID_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_BACKLOG_ID_INVALID", f"{field} is invalid")
    return selected


def _event_id(value: Any, *, field: str) -> str:
    selected = _nonempty(value, field=field)
    if not _EVENT_ID_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_EVENT_ID_INVALID", f"{field} is invalid")
    return selected


def _referral_id(value: Any) -> str:
    selected = _nonempty(value, field="referral_id")
    if not _REFERRAL_ID_RE.fullmatch(selected):
        _fail("BACKLOG_REFERRAL_ID_INVALID", "referral_id is invalid")
    return selected


def _nonempty(value: Any, *, field: str, maximum: int = 512) -> str:
    selected = _text(value, field=field, maximum=maximum)
    if not selected:
        _fail("BACKLOG_REFERRAL_FIELD_REQUIRED", f"{field} is required")
    return selected


def _text(value: Any, *, field: str, maximum: int = 512) -> str:
    if not isinstance(value, str) or value != value.strip() or len(value) > maximum:
        _fail("BACKLOG_REFERRAL_FIELD_INVALID", f"{field} must be a trimmed string")
    return value


def _fail(code: str, message: str) -> NoReturn:
    raise BacklogReferralV2Error(code, message)
