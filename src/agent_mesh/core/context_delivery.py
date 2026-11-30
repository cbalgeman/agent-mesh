"""Bounded, provider-neutral canonical context bootstrap and freshness validation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterable, Mapping

from agent_mesh.adoption import (
    CONTRACT_BODY,
    CONTRACT_TARGETS,
    CONTRACT_VERSION,
    contract_digest,
    contract_text_status,
)
from agent_mesh.config import LEGACY_STORE_ID_RE, STORE_ID_RE, AgentMeshConfig
from agent_mesh.core.agent_instances import (
    AgentInstanceError,
    resolve_agent_instance_from_records,
    selected_agent_instance,
)
from agent_mesh.core.hashing import SENTINEL_PREV_HASH
from agent_mesh.store.read_model import CanonicalEventSnapshot, ReadModelSnapshot


CONTEXT_BOOTSTRAP_SCHEMA = "agent-mesh.context-bootstrap.v1"
FRESHNESS_CURSOR_SCHEMA = "agent-mesh.context-bootstrap-cursor.v1"
FRESHNESS_CURSOR_DOMAIN = "agent-mesh.context-bootstrap.freshness"
DELIVERY_REPORT_SCHEMA = "agent-mesh.context-delivery-report.v1"
DELIVERY_VERIFICATION_SCHEMA = "agent-mesh.context-delivery-verification.v1"
LIFECYCLE_MAPPING_SCHEMA = "agent-mesh.context-delivery-mapping.v1"
INVARIANT_DELIVERY_STATE_SCHEMA = "agent-mesh.invariant-delivery-state.v1"
INVARIANT_DELIVERY_PACKET_SCHEMA = "agent-mesh.invariant-delivery-packet.v1"
INVARIANT_REHYDRATION_PACKET_SCHEMA = "agent-mesh.invariant-rehydration-packet.v1"

DELIVERY_CAPABILITIES = (
    "session_bootstrap",
    "task_preflight",
    "pre_edit",
    "pre_write",
    "resume_refresh",
    "compaction_refresh",
    "reference_resolution",
    "change_review",
)
DELIVERY_STATES = ("unreported", "unsupported", "reported", "verified")
VERIFICATION_SCOPES = ("schema_fixture", "installed_vertical")
INVARIANT_DELIVERY_STATES = ("inactive", "rehydrating", "active", "failed")
INVARIANT_EPOCH_EVENTS = (
    "session_start",
    "fresh_worker",
    "resume",
    "clear",
    "fork",
    "compaction_complete",
)

MAX_CONTEXT_BOOTSTRAP_JSON_BYTES = 256 * 1024
MAX_CONTEXT_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_CONTEXT_SNAPSHOT_EVENTS = 50_000
MAX_CONTEXT_BOOTSTRAP_SECONDS = 10.0
MAX_CONTRACT_TARGET_BYTES = 1024 * 1024
MAX_CONTRACT_TOTAL_BYTES = 2 * 1024 * 1024
MAX_PRIOR_CURSOR_BYTES = 16 * 1024
MAX_DELIVERY_REPORT_BYTES = 64 * 1024
MAX_LIFECYCLE_MAPPING_BYTES = 64 * 1024
MAX_DIAGNOSTIC_CHARS = 1_000
MAX_INVARIANT_REHYDRATION_BYTES = 12_000

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TARGET_STATUSES = frozenset(
    {
        "current",
        "stale",
        "missing",
        "malformed",
        "unsafe",
        "unreadable",
        "changing",
        "oversize",
    }
)
_INCOMPLETE_REQUIRED_TARGET_STATUSES = frozenset(
    {"unsafe", "unreadable", "changing", "oversize"}
)
_SELF_REPORTED_STATES = frozenset({"unsupported", "reported"})
_PROTOCOL_SPECS: dict[str, dict[str, Any]] = {
    "session_bootstrap": {
        "protocol_id": "session_bootstrap",
        "argv_prefix": ["agent-q", "context", "bootstrap"],
        "invocation": "complete",
        "input_transport": "none",
        "input_schema": None,
        "required_arguments": [],
        "output_schema": CONTEXT_BOOTSTRAP_SCHEMA,
    },
    "task_preflight": {
        "protocol_id": "task_preflight",
        "argv_prefix": ["agent-q", "decisions", "preflight", "--json"],
        "invocation": "prefix",
        "input_transport": "argv",
        "input_schema": None,
        "required_arguments": ["--path <repo-relative-path>"],
        "output_schema": "agent-mesh.decision-context.v1",
    },
    "pre_edit": {
        "protocol_id": "pre_edit",
        "argv_prefix": ["agent-q", "decisions", "hook"],
        "invocation": "complete",
        "input_transport": "stdin_json",
        "input_schema": "agent-mesh.decision-hook-request.v1",
        "required_arguments": [],
        "output_schema": "agent-mesh.decision-context.v1",
    },
    "pre_write": {
        "protocol_id": "pre_write",
        "argv_prefix": ["agent-q", "decisions", "hook"],
        "invocation": "complete",
        "input_transport": "stdin_json",
        "input_schema": "agent-mesh.decision-hook-request.v1",
        "required_arguments": [],
        "output_schema": "agent-mesh.decision-context.v1",
    },
    "resume_refresh": {
        "protocol_id": "resume_refresh",
        "argv_prefix": ["agent-q", "context", "bootstrap"],
        "invocation": "complete",
        "input_transport": "none",
        "input_schema": None,
        "required_arguments": [],
        "output_schema": CONTEXT_BOOTSTRAP_SCHEMA,
    },
    "compaction_refresh": {
        "protocol_id": "compaction_refresh",
        "argv_prefix": ["agent-q", "context", "bootstrap"],
        "invocation": "complete",
        "input_transport": "none",
        "input_schema": None,
        "required_arguments": [],
        "output_schema": CONTEXT_BOOTSTRAP_SCHEMA,
    },
    "reference_resolution": {
        "protocol_id": "reference_resolution",
        "argv_prefix": ["agent-q", "refs", "resolve", "--json"],
        "invocation": "prefix",
        "input_transport": "argv_or_stdin",
        "input_schema": None,
        "required_arguments": ["<ID>... or --stdin/--file"],
        "output_schema": "agent-mesh.reference-context.v1",
    },
    "change_review": {
        "protocol_id": "change_review",
        "argv_prefix": ["agent-mesh", "check", "decisions", "--json"],
        "invocation": "prefix",
        "input_transport": "argv",
        "input_schema": None,
        "required_arguments": [],
        "output_schema": "agent-mesh.decision-context.v1",
    },
}


# These are explicit agent operations, not new claims of installed lifecycle hooks.
_PROTOCOL_SPECS.update({
    "contract_text": {
        "protocol_id": "contract_text",
        "argv_prefix": ["agent-q", "decisions", "contract-text", "--json"],
        "invocation": "prefix", "input_transport": "argv", "input_schema": None,
        "required_arguments": ["--repo <absolute-root>", "--store-id <exact-store>",
                               "--decision <current-ID>", "--decision-revision-sha256 <sha256>",
                               "--path <bound-path>", "--sha256 <bound-sha256>"],
        "output_schema": "agent-mesh.contract-document-text.v1",
    },
    "checkpoint_save": {
        "protocol_id": "checkpoint_save", "argv_prefix": ["agent-mesh", "handoff", "save"],
        "invocation": "prefix", "input_transport": "argv_json_file",
        "input_schema": "agent-mesh.handoff-save-input.v1",
        "required_arguments": ["--operation-key <stable-key>", "--file <checkpoint.json>"],
        "output_schema": "agent-mesh.handoff-save-receipt.v1",
    },
    "checkpoint_resume": {
        "protocol_id": "checkpoint_resume", "argv_prefix": ["agent-q", "handoff", "resume", "--json"],
        "invocation": "prefix", "input_transport": "argv", "input_schema": None,
        "required_arguments": ["<HOF-ID> or --lane <exact-lane> or --work <exact-ID>"],
        "output_schema": "agent-mesh.handoff-resume-context.v1",
    },
    "human_action_context": {
        "protocol_id": "human_action_context", "argv_prefix": ["agent-q", "human-actions", "context", "--json"],
        "invocation": "prefix", "input_transport": "argv", "input_schema": None,
        "required_arguments": ["--recipient <participant>", "--work <exact-ID> or --lane <exact-lane> or --source <exact-ID>"],
        "output_schema": "agent-mesh.human-action-context.v1",
    },
    "agent_rulings": {
        "protocol_id": "agent_rulings", "argv_prefix": ["agent-q", "rulings", "list", "--json"],
        "invocation": "prefix", "input_transport": "argv", "input_schema": None,
        "required_arguments": ["--request <exact-REQ-ID>"],
        "output_schema": "agent-mesh.agent-ruling-list.v1",
    },
    "decision_rules": {
        "protocol_id": "decision_rules", "argv_prefix": ["agent-q", "decisions", "rules", "--json"],
        "invocation": "prefix", "input_transport": "argv", "input_schema": None,
        "required_arguments": ["--path <path> or --decision <ID> or --work <ID> or --lane <lane>"],
        "output_schema": "agent-mesh.decision-invariant-projection.v1",
    },
})

_BUILTIN_LIFECYCLE_EVENTS: dict[str, dict[str, str | None]] = {
    "claude": {
        "session_bootstrap": "SessionStart",
        "task_preflight": "UserPromptSubmit",
        "pre_edit": "PreToolUse.Edit",
        "pre_write": "PreToolUse.Write",
        "resume_refresh": "SessionStart.resume",
        "compaction_refresh": "PreCompact",
        "reference_resolution": "reference_scan",
        "change_review": "change_review",
    },
    "codex-hermes": {
        "session_bootstrap": "hermes.session.start",
        "task_preflight": "hermes.task.start",
        "pre_edit": "hermes.pre_edit",
        "pre_write": "hermes.pre_write",
        "resume_refresh": "hermes.session.resume",
        "compaction_refresh": "hermes.compaction.complete",
        "reference_resolution": "hermes.reference_scan",
        "change_review": "hermes.change_review",
    },
    "generic-local": {
        "session_bootstrap": "session_start",
        "task_preflight": "task_start",
        "pre_edit": None,
        "pre_write": None,
        "resume_refresh": None,
        "compaction_refresh": None,
        "reference_resolution": "reference_scan",
        "change_review": "change_review",
    },
}


class ContextDeliveryRequestError(ValueError):
    """Raised when a prior cursor or lifecycle mapping is not a closed valid input."""


def _normalized_invariant_scope(value: Mapping[str, Any] | None) -> dict[str, Any]:
    raw = dict(value or {})
    _require_exact_keys(raw, {"linked_work", "lane", "paths"}, label="invariant task scope")
    linked_work = _bounded_string(raw["linked_work"], "linked work", 128, allow_empty=True)
    lane = _bounded_string(raw["lane"], "lane", 128, allow_empty=True)
    paths = raw["paths"]
    if not isinstance(paths, list):
        raise ContextDeliveryRequestError("invariant task scope paths must be an array")
    from agent_mesh.core.decision_applicability import normalize_candidate_paths

    try:
        normalized_paths = list(normalize_candidate_paths(paths))
    except ValueError as exc:
        raise ContextDeliveryRequestError(f"invariant task scope is invalid: {exc}") from exc
    return {"linked_work": linked_work, "lane": lane, "paths": normalized_paths}


def new_invariant_delivery_state(
    *,
    adapter_id: str,
    scope: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create serializable provider-local state without claiming automatic delivery."""

    return {
        "schema": INVARIANT_DELIVERY_STATE_SCHEMA,
        "adapter_id": _bounded_identifier(adapter_id, "invariant adapter id"),
        "state": "inactive",
        "epoch_id": "",
        "generation": 0,
        "scope": _normalized_invariant_scope(
            scope or {"linked_work": "", "lane": "", "paths": []}
        ),
        "cursor": None,
        "delivered": [],
        "failure": None,
    }


def validate_invariant_delivery_state(value: Any) -> dict[str, Any]:
    """Validate the closed adapter-local state before any lifecycle transition."""

    if not isinstance(value, Mapping):
        raise ContextDeliveryRequestError("invariant delivery state must be an object")
    _require_exact_keys(
        value,
        {
            "schema",
            "adapter_id",
            "state",
            "epoch_id",
            "generation",
            "scope",
            "cursor",
            "delivered",
            "failure",
        },
        label="invariant delivery state",
    )
    if value["schema"] != INVARIANT_DELIVERY_STATE_SCHEMA:
        raise ContextDeliveryRequestError("invariant delivery state schema is unsupported")
    state = str(value["state"])
    if state not in INVARIANT_DELIVERY_STATES:
        raise ContextDeliveryRequestError("invariant delivery state is invalid")
    generation = value["generation"]
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        raise ContextDeliveryRequestError("invariant delivery generation is invalid")
    epoch_id = _bounded_string(value["epoch_id"], "invariant epoch id", 128, allow_empty=True)
    if state == "inactive" and (generation != 0 or epoch_id):
        raise ContextDeliveryRequestError("inactive invariant delivery state has an epoch")
    if state != "inactive" and (generation < 1 or not epoch_id):
        raise ContextDeliveryRequestError("active invariant delivery state lacks an epoch")
    cursor = value["cursor"]
    if cursor is not None:
        from agent_mesh.core.decision_invariants import validate_invariant_cursor

        cursor = validate_invariant_cursor(cursor)
    raw_delivered = value["delivered"]
    if not isinstance(raw_delivered, list):
        raise ContextDeliveryRequestError("invariant delivered receipts must be an array")
    delivered: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in raw_delivered:
        if not isinstance(raw, Mapping):
            raise ContextDeliveryRequestError("invariant delivered receipt must be an object")
        _require_exact_keys(
            raw,
            {
                "decision_human_id",
                "invariant_id",
                "decision_revision_sha256",
                "item_sha256",
            },
            label="invariant delivered receipt",
        )
        receipt = {
            "decision_human_id": _bounded_string(
                raw["decision_human_id"], "delivered decision ID", 80
            ),
            "invariant_id": _bounded_identifier(
                raw["invariant_id"], "delivered invariant ID"
            ),
            "decision_revision_sha256": _lower_sha256(
                raw["decision_revision_sha256"], "delivered decision revision"
            ),
            "item_sha256": _lower_sha256(raw["item_sha256"], "delivered item digest"),
        }
        logical = (receipt["decision_human_id"], receipt["invariant_id"])
        if logical in seen:
            raise ContextDeliveryRequestError("duplicate invariant delivered logical identity")
        seen.add(logical)
        delivered.append(receipt)
    delivered.sort(key=lambda item: (item["decision_human_id"], item["invariant_id"]))
    if state in {"inactive", "rehydrating"} and (cursor is not None or delivered):
        raise ContextDeliveryRequestError(
            f"{state} invariant delivery state cannot retain cursor or receipts"
        )
    failure = value["failure"]
    if failure is not None:
        failure = _bounded_string(failure, "invariant delivery failure", MAX_DIAGNOSTIC_CHARS)
    return {
        "schema": INVARIANT_DELIVERY_STATE_SCHEMA,
        "adapter_id": _bounded_identifier(value["adapter_id"], "invariant adapter id"),
        "state": state,
        "epoch_id": epoch_id,
        "generation": generation,
        "scope": _normalized_invariant_scope(value["scope"]),
        "cursor": cursor,
        "delivered": delivered,
        "failure": failure,
    }


def begin_invariant_epoch(
    value: Any,
    *,
    lifecycle_event: str,
    epoch_id: str,
) -> dict[str, Any]:
    """Begin a new generation, preserving scope but never delivery receipts."""

    state = validate_invariant_delivery_state(value)
    if lifecycle_event not in INVARIANT_EPOCH_EVENTS:
        raise ContextDeliveryRequestError("invariant lifecycle event is unsupported")
    normalized_epoch = _bounded_string(epoch_id, "invariant epoch id", 128)
    return {
        **state,
        "state": "rehydrating",
        "epoch_id": normalized_epoch,
        "generation": int(state["generation"]) + 1,
        "cursor": None,
        "delivered": [],
        "failure": None,
    }


def extend_invariant_task_scope(
    value: Any,
    *,
    linked_work: str | None = None,
    lane: str | None = None,
    paths: Iterable[str] = (),
) -> dict[str, Any]:
    """Serialize scope expansion only after the active epoch has rehydrated."""

    state = validate_invariant_delivery_state(value)
    if state["state"] != "active":
        raise ContextDeliveryRequestError(
            "invariant task scope cannot change until the active epoch is rehydrated"
        )
    current = state["scope"]
    next_scope = _normalized_invariant_scope(
        {
            "linked_work": current["linked_work"] if linked_work is None else linked_work,
            "lane": current["lane"] if lane is None else lane,
            "paths": [*current["paths"], *paths],
        }
    )
    return {**state, "scope": next_scope}


def prepare_invariant_delivery(value: Any, envelope: Any) -> dict[str, Any]:
    """Filter an exact complete projection against acknowledged epoch receipts."""

    state = validate_invariant_delivery_state(value)
    if state["state"] not in {"rehydrating", "active"}:
        raise ContextDeliveryRequestError("invariant delivery is not ready to prepare context")
    if not isinstance(envelope, Mapping):
        raise ContextDeliveryRequestError("invariant projection must be an object")
    expected_envelope = {
        "schema",
        "complete",
        "context_status",
        "repository",
        "request",
        "freshness",
        "items",
        "withdrawals",
        "warnings",
        "required_follow_up",
    }
    _require_exact_keys(envelope, expected_envelope, label="invariant projection")
    if envelope["complete"] is not True or envelope["context_status"] != "complete":
        raise ContextDeliveryRequestError("incomplete invariant context cannot be delivered")
    freshness = envelope["freshness"]
    if not isinstance(freshness, Mapping) or not isinstance(freshness.get("cursor"), Mapping):
        raise ContextDeliveryRequestError("invariant projection lacks a current cursor")
    if state["state"] == "rehydrating" and (
        freshness.get("status") != "current" or envelope["withdrawals"]
    ):
        raise ContextDeliveryRequestError(
            "a new invariant epoch requires one complete current projection"
        )
    from agent_mesh.core.decision_invariants import (
        invariant_item_sha256,
        validate_invariant_cursor,
    )

    cursor = validate_invariant_cursor(freshness["cursor"])
    prior = {
        (item["decision_human_id"], item["invariant_id"]): item
        for item in state["delivered"]
    }
    additions: list[dict[str, Any]] = []
    receipt_candidates: list[dict[str, str]] = []
    raw_items = envelope["items"]
    raw_withdrawals = envelope["withdrawals"]
    if not isinstance(raw_items, list) or not isinstance(raw_withdrawals, list):
        raise ContextDeliveryRequestError("invariant items and withdrawals must be arrays")
    for item in raw_items:
        if not isinstance(item, Mapping):
            raise ContextDeliveryRequestError("invariant projection item must be an object")
        _require_exact_keys(
            item,
            {
                "schema",
                "logical_identity",
                "version_identity",
                "decision_revision_sha256",
                "rule",
                "tier",
                "status",
                "effective_enforcement",
                "disposition",
                "applicability_scope",
                "matches",
                "pinned_by",
                "item_sha256",
            },
            label="invariant projection item",
        )
        if item.get("item_sha256") != invariant_item_sha256(item):
            raise ContextDeliveryRequestError("invariant projection item digest is invalid")
        logical = item.get("logical_identity")
        if not isinstance(logical, Mapping):
            raise ContextDeliveryRequestError("invariant projection item lacks logical identity")
        _require_exact_keys(
            logical,
            {"decision_human_id", "invariant_id"},
            label="invariant logical identity",
        )
        version = item.get("version_identity")
        if not isinstance(version, Mapping):
            raise ContextDeliveryRequestError("invariant projection item lacks version identity")
        _require_exact_keys(
            version,
            {"decision_human_id", "invariant_id", "decision_revision_sha256"},
            label="invariant version identity",
        )
        if (
            version.get("decision_human_id") != logical.get("decision_human_id")
            or version.get("invariant_id") != logical.get("invariant_id")
            or version.get("decision_revision_sha256")
            != item.get("decision_revision_sha256")
        ):
            raise ContextDeliveryRequestError(
                "invariant logical and version identities do not agree"
            )
        receipt = {
            "decision_human_id": _bounded_string(
                logical.get("decision_human_id"), "projected decision ID", 80
            ),
            "invariant_id": _bounded_identifier(
                logical.get("invariant_id"), "projected invariant ID"
            ),
            "decision_revision_sha256": _lower_sha256(
                item.get("decision_revision_sha256"), "projected decision revision"
            ),
            "item_sha256": _lower_sha256(item.get("item_sha256"), "projected item digest"),
        }
        key = (receipt["decision_human_id"], receipt["invariant_id"])
        if prior.get(key) == receipt:
            continue
        additions.append(dict(item))
        receipt_candidates.append(receipt)
    withdrawals: list[dict[str, Any]] = []
    for item in raw_withdrawals:
        if not isinstance(item, Mapping):
            raise ContextDeliveryRequestError("invariant withdrawal must be an object")
        _require_exact_keys(
            item,
            {"logical_identity", "version_identity", "item_sha256", "reason"},
            label="invariant withdrawal",
        )
        withdrawals.append(dict(item))
    packet = {
        "schema": INVARIANT_DELIVERY_PACKET_SCHEMA,
        "adapter_id": state["adapter_id"],
        "epoch_id": state["epoch_id"],
        "generation": state["generation"],
        "expected_state_sha256": _canonical_sha256(state),
        "cursor": cursor,
        "items": additions,
        "withdrawals": withdrawals,
        "receipt_candidates": receipt_candidates,
    }
    packet["packet_sha256"] = _canonical_sha256(packet)
    return packet


def acknowledge_invariant_delivery(
    value: Any,
    packet: Any,
    *,
    acknowledged: bool,
    failure: str = "",
) -> dict[str, Any]:
    """Atomically commit receipts only after successful active-context injection."""

    state = validate_invariant_delivery_state(value)
    if not isinstance(packet, Mapping):
        raise ContextDeliveryRequestError("invariant delivery packet must be an object")
    _require_exact_keys(
        packet,
        {
            "schema",
            "adapter_id",
            "epoch_id",
            "generation",
            "expected_state_sha256",
            "cursor",
            "items",
            "withdrawals",
            "receipt_candidates",
            "packet_sha256",
        },
        label="invariant delivery packet",
    )
    if (
        packet.get("schema") != INVARIANT_DELIVERY_PACKET_SCHEMA
        or packet.get("adapter_id") != state["adapter_id"]
        or packet.get("epoch_id") != state["epoch_id"]
        or packet.get("generation") != state["generation"]
    ):
        raise ContextDeliveryRequestError("invariant delivery packet belongs to another epoch")
    if packet.get("expected_state_sha256") != _canonical_sha256(state):
        raise ContextDeliveryRequestError("invariant delivery state changed before acknowledgement")
    if state["state"] not in {"rehydrating", "active"}:
        raise ContextDeliveryRequestError("invariant delivery packet is not currently pending")
    supplied_sha = packet.get("packet_sha256")
    material = {key: item for key, item in packet.items() if key != "packet_sha256"}
    if supplied_sha != _canonical_sha256(material):
        raise ContextDeliveryRequestError("invariant delivery packet digest is invalid")
    raw_candidates = packet.get("receipt_candidates")
    raw_items = packet.get("items")
    raw_withdrawals = packet.get("withdrawals")
    if not isinstance(raw_candidates, list) or not isinstance(raw_items, list) or not isinstance(
        raw_withdrawals, list
    ):
        raise ContextDeliveryRequestError("invariant delivery packet arrays are invalid")
    expected_candidates: list[dict[str, str]] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            raise ContextDeliveryRequestError("invariant delivery packet item is invalid")
        logical = item.get("logical_identity")
        if not isinstance(logical, Mapping):
            raise ContextDeliveryRequestError("invariant delivery packet item lacks identity")
        expected_candidates.append(
            {
                "decision_human_id": str(logical.get("decision_human_id") or ""),
                "invariant_id": str(logical.get("invariant_id") or ""),
                "decision_revision_sha256": str(
                    item.get("decision_revision_sha256") or ""
                ),
                "item_sha256": str(item.get("item_sha256") or ""),
            }
        )
    if raw_candidates != expected_candidates:
        raise ContextDeliveryRequestError(
            "invariant delivery receipt candidates do not match emitted items"
        )
    if not acknowledged:
        reason = _bounded_string(
            failure or "provider did not acknowledge active-context injection",
            "invariant delivery failure",
            MAX_DIAGNOSTIC_CHARS,
        )
        return {**state, "state": "failed", "failure": reason}
    delivered = {
        (item["decision_human_id"], item["invariant_id"]): item
        for item in state["delivered"]
    }
    for withdrawal in raw_withdrawals:
        if not isinstance(withdrawal, Mapping):
            raise ContextDeliveryRequestError("invariant delivery withdrawal is invalid")
        logical = withdrawal.get("logical_identity", {})
        if not isinstance(logical, Mapping):
            raise ContextDeliveryRequestError("invariant delivery withdrawal lacks identity")
        delivered.pop(
            (str(logical.get("decision_human_id") or ""), str(logical.get("invariant_id") or "")),
            None,
        )
    for receipt in raw_candidates:
        delivered[(receipt["decision_human_id"], receipt["invariant_id"])] = dict(receipt)
    next_state = {
        **state,
        "state": "active",
        "cursor": packet.get("cursor"),
        "delivered": sorted(
            delivered.values(),
            key=lambda item: (item["decision_human_id"], item["invariant_id"]),
        ),
        "failure": None,
    }
    return validate_invariant_delivery_state(next_state)


def require_invariant_delivery_active(value: Any) -> None:
    """Block a task boundary unless invariant context is active in this epoch."""

    state = validate_invariant_delivery_state(value)
    if state["state"] != "active":
        raise ContextDeliveryRequestError(
            f"invariant context is {state['state']}; task action must wait for rehydration"
        )


def build_invariant_rehydration_packet(
    *,
    objective: str,
    stop_line: str,
    invariant_items: Iterable[Mapping[str, Any]],
    ruling_refs: Iterable[Mapping[str, Any]] = (),
    assumption_refs: Iterable[Mapping[str, Any]] = (),
    unresolved_human_actions: Iterable[Mapping[str, Any]] = (),
    freshness: Mapping[str, Any],
    verification_pointers: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build the bounded content-only packet used after resume or compaction."""

    raw_ruling_refs = list(ruling_refs)
    raw_assumption_refs = list(assumption_refs)
    raw_human_actions = list(unresolved_human_actions)
    rules: list[dict[str, Any]] = []
    non_in_force_invariants = 0
    for item in invariant_items:
        if item.get("status") != "in_force":
            non_in_force_invariants += 1
            continue
        logical = item.get("logical_identity")
        version = item.get("version_identity")
        if not isinstance(logical, Mapping) or not isinstance(version, Mapping):
            raise ContextDeliveryRequestError("rehydration invariant lacks exact identity")
        rules.append(
            {
                "logical_identity": dict(logical),
                "version_identity": dict(version),
                "item_sha256": _lower_sha256(
                    item.get("item_sha256"), "rehydration invariant item digest"
                ),
                "rule": _bounded_string(item.get("rule"), "rehydration invariant rule", 1024),
                "tier": _bounded_string(item.get("tier"), "rehydration invariant tier", 64),
                "effective_enforcement": _bounded_string(
                    item.get("effective_enforcement"),
                    "rehydration invariant enforcement",
                    32,
                ),
                "disposition": _bounded_string(
                    item.get("disposition"),
                    "rehydration invariant disposition",
                    32,
                ),
                "verification_pins": [
                    {
                        "kind": str(pin.get("kind") or ""),
                        "canonical_identifier": str(
                            pin.get("canonical_identifier") or ""
                        ),
                    }
                    for pin in item.get("pinned_by", [])
                    if isinstance(pin, Mapping)
                ],
                "inspect_argv": [
                    "agent-q",
                    "decisions",
                    "show",
                    str(logical.get("decision_human_id") or ""),
                    "--invariants",
                ],
                "verify_argv": (
                    [
                        "agent-q",
                        "decisions",
                        "verify",
                        str(logical.get("decision_human_id") or ""),
                    ]
                    if item.get("disposition") == "requires_check"
                    else None
                ),
            }
        )
    rules.sort(
        key=lambda item: (
            str(item["logical_identity"].get("decision_human_id") or ""),
            str(item["logical_identity"].get("invariant_id") or ""),
            str(item["version_identity"].get("decision_revision_sha256") or ""),
        )
    )

    def references(
        values: Iterable[Mapping[str, Any]],
        *,
        label: str,
    ) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for value in values:
            _require_exact_keys(
                value,
                {"domain", "public_id", "revision_sha256"},
                label=label,
            )
            domain = _bounded_identifier(value["domain"], f"{label} domain")
            public_id = _bounded_string(value["public_id"], f"{label} public ID", 128)
            command = {
                "agent_ruling": ["agent-q", "rulings", "show", public_id, "--json"],
                "human_action": ["agent-q", "human-actions", "show", public_id, "--json"],
            }.get(domain, ["agent-q", "refs", "resolve", public_id, "--json"])
            result.append(
                {
                    "domain": domain,
                    "public_id": public_id,
                    "revision_sha256": _lower_sha256(
                        value["revision_sha256"], f"{label} revision"
                    ),
                    "inspect_argv": command,
                }
            )
        result.sort(key=lambda item: (item["domain"], item["public_id"], item["revision_sha256"]))
        return result

    assumptions: list[dict[str, Any]] = []
    for value in raw_assumption_refs:
        _require_exact_keys(
            value,
            {"decision_id", "assumption_id", "revision_sha256"},
            label="assumption reference",
        )
        decision_id = _bounded_string(
            value["decision_id"], "assumption decision ID", 80
        )
        assumptions.append(
            {
                "decision_id": decision_id,
                "assumption_id": _bounded_string(
                    value["assumption_id"], "assumption ID", 128
                ),
                "revision_sha256": _lower_sha256(
                    value["revision_sha256"], "assumption decision revision"
                ),
                "inspect_argv": [
                    "agent-q",
                    "decisions",
                    "show",
                    decision_id,
                    "--assumptions",
                ],
            }
        )
    assumptions.sort(
        key=lambda item: (
            item["decision_id"],
            item["assumption_id"],
            item["revision_sha256"],
        )
    )

    raw_pointers = list(verification_pointers)
    if not all(isinstance(item, Mapping) for item in raw_pointers):
        raise ContextDeliveryRequestError("rehydration verification pointers must be objects")
    try:
        freshness_copy = json.loads(json.dumps(freshness, allow_nan=False))
        pointer_copy = json.loads(json.dumps(raw_pointers, allow_nan=False))
        pointer_copy.sort(key=lambda item: _canonical_json(item))
    except (TypeError, ValueError) as exc:
        raise ContextDeliveryRequestError(
            "rehydration freshness or verification pointers are not canonical JSON"
        ) from exc
    packet: dict[str, Any] = {
        "schema": INVARIANT_REHYDRATION_PACKET_SCHEMA,
        "privacy_class": "project_private",
        "complete": True,
        "context_status": "complete",
        "objective": _bounded_string(objective, "rehydration objective", 2048),
        "stop_line": _bounded_string(stop_line, "rehydration stop line", 2048),
        "invariant_lines": rules,
        "ruling_refs": references(raw_ruling_refs, label="ruling reference"),
        "assumption_refs": assumptions,
        "unresolved_human_actions": references(
            raw_human_actions, label="human action reference"
        ),
        "freshness": freshness_copy,
        "verification_pointers": pointer_copy,
        "omissions": {
            "non_in_force_invariants": non_in_force_invariants,
            "full_decision_bodies": len(
                {
                    str(item["logical_identity"].get("decision_human_id") or "")
                    for item in rules
                }
            ),
            "ruling_bodies": len(raw_ruling_refs),
            "assumption_bodies": len(assumptions),
            "human_action_bodies": len(raw_human_actions),
            "invariant_rationale": "follow_up_only",
            "transcripts": "not_loaded",
            "logs": "not_loaded",
            "unrelated_history": "not_loaded",
        },
    }
    packet["packet_sha256"] = _canonical_sha256(packet)
    if len(_canonical_json(packet)) > MAX_INVARIANT_REHYDRATION_BYTES:
        raise ContextDeliveryRequestError(
            "required rehydration context exceeds the 12000-byte bound; narrow exact scope"
        )
    return packet


def build_handoff_invariant_rehydration(
    config: AgentMeshConfig,
    snapshot: Any,
    handoff_row: Any,
    *,
    paths: Iterable[str] = (),
    work: str = "",
    lane: str = "",
) -> dict[str, Any]:
    """Compose one compact rehydration packet from an exact selected handoff."""

    from agent_mesh.core.decision_invariants import build_invariant_projection
    from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
    from agent_mesh.core.handoff_context import build_handoff_context
    from agent_mesh.store.sqlite import resolve_decision

    handoff_context = build_handoff_context(config, snapshot, handoff_row)
    handoff = handoff_context["handoff"]
    selected_paths = tuple(paths)
    projection = build_invariant_projection(
        config,
        snapshot,
        paths=selected_paths,
        work=work if not selected_paths else "",
        lane=(lane or str(handoff["lane"])) if not selected_paths and not work else "",
    )
    if projection.get("complete") is not True:
        warning = next(
            iter(projection.get("warnings") or ()),
            "structured invariant projection is incomplete",
        )
        raise ContextDeliveryRequestError(str(warning))

    reference_entries = handoff_context["freshness"]["references"]
    ruling_refs: list[dict[str, str]] = []
    human_actions: list[dict[str, str]] = []
    for entry in reference_entries:
        reference = entry.get("reference")
        if (
            not isinstance(reference, Mapping)
            or reference.get("kind") != "canonical_reference"
            or entry.get("status") != "current"
        ):
            continue
        domain = str(reference.get("domain") or "")
        public_id = str(reference.get("public_id") or "")
        if domain == "agent_ruling":
            row = snapshot.conn.execute(
                "SELECT lifecycle_state, revision_sha256 FROM agent_rulings "
                "WHERE ruling_id=?",
                (public_id,),
            ).fetchone()
            if row is not None and str(row["lifecycle_state"]) != "withdrawn":
                ruling_refs.append(
                    {
                        "domain": domain,
                        "public_id": public_id,
                        "revision_sha256": str(row["revision_sha256"]),
                    }
                )
        elif domain == "human_action":
            row = snapshot.conn.execute(
                "SELECT state, revision_sha256 FROM human_actions WHERE action_id=?",
                (public_id,),
            ).fetchone()
            if row is not None and str(row["state"]) == "pending":
                human_actions.append(
                    {
                        "domain": domain,
                        "public_id": public_id,
                        "revision_sha256": str(row["revision_sha256"]),
                    }
                )

    assumption_refs: list[dict[str, str]] = []
    seen_decisions: set[tuple[str, str]] = set()
    for item in projection["items"]:
        if item.get("status") != "in_force":
            continue
        decision_id = str(item["logical_identity"]["decision_human_id"])
        decision_revision = str(item["decision_revision_sha256"])
        decision_key = (decision_id, decision_revision)
        if decision_key in seen_decisions:
            continue
        seen_decisions.add(decision_key)
        dec_ulid = resolve_decision(snapshot.conn, decision_id)
        decision_row = (
            snapshot.conn.execute(
                "SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)
            ).fetchone()
            if dec_ulid
            else None
        )
        if (
            decision_row is None
            or decision_revision_sha_from_projection(snapshot.conn, decision_row)
            != decision_revision
        ):
            raise ContextDeliveryRequestError(
                f"{decision_id} assumption reference revision is not current"
            )
        for assumption in snapshot.conn.execute(
            "SELECT assumption_id FROM decision_assumptions "
            "WHERE dec_ulid=? AND status='active' ORDER BY assumption_id",
            (dec_ulid,),
        ):
            assumption_refs.append(
                {
                    "decision_id": decision_id,
                    "assumption_id": str(assumption["assumption_id"]),
                    "revision_sha256": decision_revision,
                }
            )

    pointer_by_decision: dict[str, dict[str, Any]] = {}
    for item in projection["items"]:
        if item.get("status") != "in_force":
            continue
        decision_id = str(item["logical_identity"]["decision_human_id"])
        disposition = str(item["disposition"])
        prior = pointer_by_decision.get(decision_id)
        if prior is not None and prior["disposition"] == "requires_check":
            continue
        pointer_by_decision[decision_id] = {
            "decision_human_id": decision_id,
            "disposition": disposition,
            "inspect_argv": [
                "agent-q",
                "decisions",
                "show",
                decision_id,
                "--invariants",
            ],
            "verify_argv": (
                ["agent-q", "decisions", "verify", decision_id]
                if disposition == "requires_check"
                else None
            ),
        }
    verification_pointers = [
        pointer_by_decision[decision_id]
        for decision_id in sorted(pointer_by_decision)
    ]
    return build_invariant_rehydration_packet(
        objective=str(handoff["objective"]),
        stop_line=str(handoff["stop_line"]),
        invariant_items=projection["items"],
        ruling_refs=ruling_refs,
        assumption_refs=assumption_refs,
        unresolved_human_actions=human_actions,
        freshness={
            "handoff": {
                "id": str(handoff["id"]),
                "revision_sha256": str(handoff["revision_sha256"]),
                "store": handoff_context["freshness"]["store"],
                "repository": handoff_context["freshness"]["repository"],
                "actionability": handoff_context["actionability"],
            },
            "rules": projection["freshness"],
            "repository": {
                "project_key": config.project_key,
                "store_id": config.store_id,
                "event_seq": snapshot.event_seq,
            },
        },
        verification_pointers=verification_pointers,
    )


@dataclass(frozen=True)
class _TargetReadFailure(Exception):
    status: str
    detail: str


def contract_body_sha256() -> str:
    """Return the full managed-contract body digest used by freshness cursors."""

    return hashlib.sha256(CONTRACT_BODY.encode("utf-8")).hexdigest()


def default_delivery_report() -> dict[str, Any]:
    """Return the truthful zero-hook delivery report.

    Protocol availability and harness delivery are intentionally separate.  An
    adopter without a lifecycle adapter remains healthy while every delivery
    boundary is visibly unreported.
    """

    return {
        "protocol_available": True,
        "health_independent": True,
        "report": {
            "schema": DELIVERY_REPORT_SCHEMA,
            "adapter": None,
            "capabilities": [
                {"capability": capability, "state": "unreported"}
                for capability in DELIVERY_CAPABILITIES
            ],
        },
        "verification": None,
    }


def inspect_contract_targets(
    config: AgentMeshConfig,
    *,
    deadline_monotonic: float,
) -> dict[str, Any]:
    """Inspect only the two fixed managed targets under explicit read bounds."""

    required = {"agents"}
    for marker in (config.project_root / "CLAUDE.md", config.project_root / ".claude"):
        try:
            marker.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            required.add("claude")
        else:
            required.add("claude")
    remaining = MAX_CONTRACT_TOTAL_BYTES
    targets: list[dict[str, Any]] = []
    diagnostics: list[str] = []
    complete = True
    for target, relative in CONTRACT_TARGETS.items():
        is_required = target in required
        status_value = "missing"
        content_sha256: str | None = None
        size_bytes: int | None = None
        path = config.project_root / relative
        try:
            data = _stable_fixed_file_bytes(
                path,
                max_bytes=min(MAX_CONTRACT_TARGET_BYTES, max(remaining, 0)),
                deadline_monotonic=min(deadline_monotonic, time.monotonic() + 2.0),
            )
        except FileNotFoundError:
            pass
        except _TargetReadFailure as exc:
            status_value = exc.status
            diagnostics.append(_bounded_diagnostic(f"{relative.as_posix()}: {exc.detail}"))
        else:
            remaining -= len(data)
            size_bytes = len(data)
            content_sha256 = hashlib.sha256(data).hexdigest()
            try:
                status_value = contract_text_status(data.decode("utf-8"))
            except UnicodeDecodeError:
                status_value = "unreadable"
                diagnostics.append(
                    _bounded_diagnostic(f"{relative.as_posix()}: target is not valid UTF-8")
                )
        if is_required and status_value in _INCOMPLETE_REQUIRED_TARGET_STATUSES:
            complete = False
        targets.append(
            {
                "target": target,
                "path": relative.as_posix(),
                "required": is_required,
                "status": status_value,
                "content_sha256": content_sha256,
                "size_bytes": size_bytes,
            }
        )
    return {
        "inspection_status": "complete" if complete else "incomplete",
        "version": CONTRACT_VERSION,
        "body_sha256": contract_body_sha256(),
        "display_digest": contract_digest(),
        "targets": targets,
        "diagnostics": diagnostics,
    }


def build_freshness_cursor(
    config: AgentMeshConfig,
    snapshot: CanonicalEventSnapshot | ReadModelSnapshot,
    contract: dict[str, Any],
) -> dict[str, Any]:
    """Build a self-hashed cursor from one verified canonical snapshot."""

    cursor_targets = [
        {
            "target": str(item["target"]),
            "path": str(item["path"]),
            "required": bool(item["required"]),
            "status": str(item["status"]),
            "content_sha256": item.get("content_sha256"),
        }
        for item in contract["targets"]
    ]
    cursor: dict[str, Any] = {
        "schema": FRESHNESS_CURSOR_SCHEMA,
        "domain": FRESHNESS_CURSOR_DOMAIN,
        "store_id": config.store_id,
        "event_seq": snapshot.event_seq,
        "source_log_sha256": snapshot.source_log_sha256,
        "tail_event_sha256": snapshot.tail_event_sha256,
        "managed_contract": {
            "body_sha256": str(contract["body_sha256"]),
            "targets": cursor_targets,
        },
    }
    cursor["cursor_sha256"] = _cursor_sha256(cursor)
    return cursor


def validate_prior_cursor(value: Any) -> dict[str, Any]:
    """Validate one closed, bounded-depth freshness cursor and its self-hash."""

    if not isinstance(value, dict):
        raise ContextDeliveryRequestError("prior cursor must be a JSON object")
    expected = {
        "schema",
        "domain",
        "store_id",
        "event_seq",
        "source_log_sha256",
        "tail_event_sha256",
        "managed_contract",
        "cursor_sha256",
    }
    _require_exact_keys(value, expected, label="prior cursor")
    if value["schema"] != FRESHNESS_CURSOR_SCHEMA or value["domain"] != FRESHNESS_CURSOR_DOMAIN:
        raise ContextDeliveryRequestError("prior cursor has an unsupported schema or domain")
    store_id = _bounded_string(value["store_id"], "prior cursor store_id", 128)
    if not (STORE_ID_RE.fullmatch(store_id) or LEGACY_STORE_ID_RE.fullmatch(store_id)):
        raise ContextDeliveryRequestError("prior cursor store_id is not a supported store ID")
    event_seq = value["event_seq"]
    if (
        isinstance(event_seq, bool)
        or not isinstance(event_seq, int)
        or not 0 <= event_seq <= MAX_CONTEXT_SNAPSHOT_EVENTS
    ):
        raise ContextDeliveryRequestError(
            f"prior cursor event_seq must be an integer from 0 to {MAX_CONTEXT_SNAPSHOT_EVENTS}"
        )
    for field in (
        "source_log_sha256",
        "tail_event_sha256",
        "cursor_sha256",
    ):
        if not isinstance(value[field], str) or not _SHA256_RE.fullmatch(value[field]):
            raise ContextDeliveryRequestError(f"prior cursor {field} must be lowercase SHA-256")
    managed_contract = value["managed_contract"]
    if not isinstance(managed_contract, dict):
        raise ContextDeliveryRequestError("prior cursor managed_contract must be an object")
    _require_exact_keys(
        managed_contract,
        {"body_sha256", "targets"},
        label="prior cursor managed_contract",
    )
    if not isinstance(managed_contract["body_sha256"], str) or not _SHA256_RE.fullmatch(
        managed_contract["body_sha256"]
    ):
        raise ContextDeliveryRequestError(
            "prior cursor managed_contract body_sha256 must be lowercase SHA-256"
        )
    raw_targets = managed_contract["targets"]
    if not isinstance(raw_targets, list) or len(raw_targets) != len(CONTRACT_TARGETS):
        raise ContextDeliveryRequestError("prior cursor targets must contain every fixed target")
    targets: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_targets:
        if not isinstance(raw, dict):
            raise ContextDeliveryRequestError("prior cursor target entries must be objects")
        _require_exact_keys(
            raw,
            {"target", "path", "required", "status", "content_sha256"},
            label="prior cursor target",
        )
        target = _bounded_string(raw["target"], "prior cursor target", 32)
        if target not in CONTRACT_TARGETS or target in seen:
            raise ContextDeliveryRequestError("prior cursor has an unknown or duplicate target")
        seen.add(target)
        if raw["path"] != CONTRACT_TARGETS[target].as_posix():
            raise ContextDeliveryRequestError("prior cursor target path does not match its identity")
        if not isinstance(raw["required"], bool):
            raise ContextDeliveryRequestError("prior cursor target required must be boolean")
        if raw["status"] not in _TARGET_STATUSES:
            raise ContextDeliveryRequestError("prior cursor target has an unsupported status")
        content_hash = raw["content_sha256"]
        if content_hash is not None and (
            not isinstance(content_hash, str) or not _SHA256_RE.fullmatch(content_hash)
        ):
            raise ContextDeliveryRequestError(
                "prior cursor target content_sha256 must be null or lowercase SHA-256"
            )
        targets.append(
            {
                "target": target,
                "path": raw["path"],
                "required": raw["required"],
                "status": raw["status"],
                "content_sha256": content_hash,
            }
        )
    if tuple(item["target"] for item in targets) != tuple(CONTRACT_TARGETS):
        raise ContextDeliveryRequestError("prior cursor targets are not in canonical order")
    normalized = {
        "schema": FRESHNESS_CURSOR_SCHEMA,
        "domain": FRESHNESS_CURSOR_DOMAIN,
        "store_id": store_id,
        "event_seq": event_seq,
        "source_log_sha256": value["source_log_sha256"],
        "tail_event_sha256": value["tail_event_sha256"],
        "managed_contract": {
            "body_sha256": managed_contract["body_sha256"],
            "targets": targets,
        },
    }
    if event_seq == 0 and (
        normalized["source_log_sha256"] != hashlib.sha256(b"").hexdigest()
        or normalized["tail_event_sha256"] != SENTINEL_PREV_HASH
    ):
        raise ContextDeliveryRequestError(
            "an empty prior cursor must use the empty-log SHA-256 and sentinel tail"
        )
    if _cursor_sha256(normalized) != value["cursor_sha256"]:
        raise ContextDeliveryRequestError("prior cursor cursor_sha256 does not match its fields")
    normalized["cursor_sha256"] = value["cursor_sha256"]
    return normalized


def compare_freshness_cursors(
    prior: dict[str, Any],
    current: dict[str, Any],
    snapshot: CanonicalEventSnapshot | ReadModelSnapshot,
) -> dict[str, Any]:
    """Classify freshness without treating a forgeable cursor as authority."""

    if prior["store_id"] != current["store_id"]:
        return {
            "refresh_required": True,
            "reasons": ["store_mismatch"],
            "prefix_proven": None,
            "prior_event_seq": prior["event_seq"],
            "current_event_seq": current["event_seq"],
        }
    reasons: list[str] = []
    contract_changed = prior["managed_contract"] != current["managed_contract"]
    if prior["event_seq"] > current["event_seq"]:
        reasons.append("canonical_state_rolled_back")
        prefix_proven: bool | None = False
    elif prior["event_seq"] == current["event_seq"]:
        prefix_proven = (
            prior["source_log_sha256"] == current["source_log_sha256"]
            and prior["tail_event_sha256"] == current["tail_event_sha256"]
        )
        reasons.append("unchanged" if prefix_proven else "canonical_history_changed")
    else:
        successor = snapshot.records[prior["event_seq"]]
        prefix_proven = successor.get("prev_event_hash") == prior["tail_event_sha256"]
        reasons.append(
            "canonical_state_advanced" if prefix_proven else "canonical_history_changed"
        )
    if contract_changed:
        reasons.append("contract_changed")
    if reasons == ["unchanged", "contract_changed"]:
        reasons = ["contract_changed"]
    return {
        "refresh_required": reasons != ["unchanged"],
        "reasons": reasons,
        "prefix_proven": prefix_proven,
        "prior_event_seq": prior["event_seq"],
        "current_event_seq": current["event_seq"],
    }


def validate_lifecycle_mapping(
    value: Any,
) -> dict[str, Any]:
    """Validate a static mapping without converting self-report into verification."""

    if not isinstance(value, dict):
        raise ContextDeliveryRequestError("lifecycle mapping must be a JSON object")
    _require_exact_keys(
        value,
        {
            "schema",
            "fixture_id",
            "runtime_family",
            "claim_scope",
            "adapter_id",
            "capabilities",
        },
        label="lifecycle mapping",
    )
    if value["schema"] != LIFECYCLE_MAPPING_SCHEMA:
        raise ContextDeliveryRequestError("lifecycle mapping has an unsupported schema")
    runtime_family = value["runtime_family"]
    if runtime_family not in _BUILTIN_LIFECYCLE_EVENTS:
        raise ContextDeliveryRequestError("lifecycle mapping runtime_family is unsupported")
    expected = _builtin_mapping_value(runtime_family)
    if value != expected:
        raise ContextDeliveryRequestError(
            "lifecycle mapping must match the closed built-in capability, event, and action table"
        )
    report_capabilities = []
    normalized_mapping = []
    for item in expected["capabilities"]:
        capability = str(item["capability"])
        state_value = "reported" if item["mapping_status"] == "mapped" else "unsupported"
        report_capabilities.append({"capability": capability, "state": state_value})
        normalized = {
            "capability": capability,
            "mapping_status": item["mapping_status"],
            "protocol_id": capability,
        }
        if item["mapping_status"] == "mapped":
            normalized["lifecycle_event"] = item["lifecycle_event"]
        normalized_mapping.append(normalized)
    report = {
        "schema": DELIVERY_REPORT_SCHEMA,
        "adapter": {
            "id": "agent-mesh.context-delivery",
            "version": "schema-fixture",
        },
        "capabilities": report_capabilities,
    }
    return {
        "protocol_available": True,
        "health_independent": True,
        "fixture": {
            "fixture_id": expected["fixture_id"],
            "runtime_family": runtime_family,
            "fixture_sha256": None,
        },
        "report": report,
        "mapping": normalized_mapping,
        "verification": None,
    }


def validate_delivery_report(value: Any) -> dict[str, Any]:
    """Normalize harness self-report while rejecting all verification claims."""

    if not isinstance(value, dict):
        raise ContextDeliveryRequestError("delivery report must be a JSON object")
    _require_exact_keys(
        value,
        {"schema", "adapter", "capabilities"},
        label="delivery report",
    )
    if value["schema"] != DELIVERY_REPORT_SCHEMA:
        raise ContextDeliveryRequestError("delivery report has an unsupported schema")
    adapter = value["adapter"]
    if not isinstance(adapter, dict):
        raise ContextDeliveryRequestError("delivery report adapter must be an object")
    _require_exact_keys(adapter, {"id", "version"}, label="delivery report adapter")
    adapter_id = _bounded_identifier(adapter["id"], "delivery report adapter id")
    adapter_version = _bounded_string(adapter["version"], "delivery report adapter version", 64)
    raw_capabilities = value["capabilities"]
    if not isinstance(raw_capabilities, list) or len(raw_capabilities) > len(
        DELIVERY_CAPABILITIES
    ):
        raise ContextDeliveryRequestError("delivery report capabilities exceed the vocabulary")
    reported: dict[str, str] = {}
    for raw in raw_capabilities:
        if not isinstance(raw, dict):
            raise ContextDeliveryRequestError("delivery report capability must be an object")
        _require_exact_keys(raw, {"capability", "state"}, label="delivery report capability")
        capability = _bounded_string(raw["capability"], "delivery report capability", 64)
        if capability not in DELIVERY_CAPABILITIES or capability in reported:
            raise ContextDeliveryRequestError("delivery report has an unknown or duplicate capability")
        state_value = raw["state"]
        if state_value not in _SELF_REPORTED_STATES:
            raise ContextDeliveryRequestError(
                "delivery report state must be unsupported or reported; verified is validator-only"
            )
        reported[capability] = state_value
    normalized = {
        "schema": DELIVERY_REPORT_SCHEMA,
        "adapter": {"id": adapter_id, "version": adapter_version},
        "capabilities": [
            {"capability": capability, "state": reported.get(capability, "unreported")}
            for capability in DELIVERY_CAPABILITIES
        ],
    }
    return {
        "protocol_available": True,
        "health_independent": True,
        "report": normalized,
        "verification": None,
    }


def _builtin_mapping_value(runtime_family: str) -> dict[str, Any]:
    events = _BUILTIN_LIFECYCLE_EVENTS[runtime_family]
    capabilities: list[dict[str, Any]] = []
    for capability in DELIVERY_CAPABILITIES:
        lifecycle_event = events[capability]
        if lifecycle_event is None:
            capabilities.append(
                {"capability": capability, "mapping_status": "unsupported"}
            )
            continue
        protocol = _PROTOCOL_SPECS[capability]
        capabilities.append(
            {
                "capability": capability,
                "mapping_status": "mapped",
                "lifecycle_event": lifecycle_event,
                "action": {
                    "argv": list(protocol["argv_prefix"]),
                    "input_schema": protocol["input_schema"],
                    "output_schema": protocol["output_schema"],
                },
            }
        )
    return {
        "schema": LIFECYCLE_MAPPING_SCHEMA,
        "fixture_id": f"{runtime_family}-static",
        "runtime_family": runtime_family,
        "claim_scope": "schema_fixture",
        "adapter_id": "agent-mesh.context-delivery",
        "capabilities": capabilities,
    }


def _protocol_records() -> list[dict[str, Any]]:
    return [
        {
            "protocol_id": capability,
            "argv_prefix": list(_PROTOCOL_SPECS[capability]["argv_prefix"]),
            "invocation": _PROTOCOL_SPECS[capability]["invocation"],
            "input_transport": _PROTOCOL_SPECS[capability]["input_transport"],
            "input_schema": _PROTOCOL_SPECS[capability]["input_schema"],
            "required_arguments": list(
                _PROTOCOL_SPECS[capability]["required_arguments"]
            ),
            "output_schema": _PROTOCOL_SPECS[capability]["output_schema"],
        }
        for capability in _PROTOCOL_SPECS
    ]


def _with_schema_fixture_receipt(
    delivery: dict[str, Any],
    *,
    fixture_sha256: str,
) -> dict[str, Any]:
    normalized = json.loads(json.dumps(delivery, allow_nan=False))
    normalized["fixture"]["fixture_sha256"] = fixture_sha256
    adapter_artifact_sha256 = _builtin_adapter_artifact_sha256()
    receipt: dict[str, Any] = {
        "schema": DELIVERY_VERIFICATION_SCHEMA,
        "verification_scope": "schema_fixture",
        "verified_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "fixture": {
            "fixture_id": normalized["fixture"]["fixture_id"],
            "fixture_sha256": fixture_sha256,
        },
        "adapter": {
            "id": "agent-mesh.context-delivery",
            "artifact_sha256": adapter_artifact_sha256,
            "distribution_fingerprint": None,
        },
        "runtime": None,
        "capabilities": [],
        "checks": [
            {"name": "closed_schema", "outcome": "pass"},
            {"name": "capability_command_binding", "outcome": "pass"},
            {"name": "fixture_fingerprint", "outcome": "pass"},
            {"name": "adapter_fingerprint", "outcome": "pass"},
        ],
    }
    receipt["evidence_sha256"] = _canonical_sha256(receipt)
    normalized["verification"] = receipt
    return normalized


def _builtin_adapter_artifact_sha256() -> str:
    try:
        data = _stable_fixed_file_bytes(
            Path(__file__),
            max_bytes=2 * 1024 * 1024,
            deadline_monotonic=time.monotonic() + 2.0,
        )
    except (FileNotFoundError, _TargetReadFailure) as exc:
        raise ContextDeliveryRequestError(
            "cannot fingerprint the installed context-delivery adapter"
        ) from exc
    return hashlib.sha256(data).hexdigest()


def build_context_bootstrap(
    config: AgentMeshConfig,
    snapshot: CanonicalEventSnapshot | ReadModelSnapshot,
    *,
    deadline_monotonic: float,
    prior_cursor: dict[str, Any] | None = None,
    context_delivery: dict[str, Any] | None = None,
    include_protocols: bool = False,
) -> dict[str, Any]:
    """Build one bounded bootstrap envelope from one verified canonical snapshot."""

    contract = inspect_contract_targets(config, deadline_monotonic=deadline_monotonic)
    complete = contract["inspection_status"] == "complete"
    cursor = build_freshness_cursor(config, snapshot, contract) if complete else None
    comparison = (
        compare_freshness_cursors(prior_cursor, cursor, snapshot)
        if prior_cursor is not None and cursor is not None
        else None
    )
    diagnostics = list(contract["diagnostics"])
    selected = selected_agent_instance()
    try:
        selected_instance = (
            resolve_agent_instance_from_records(snapshot.records, selected) if selected else None
        )
    except AgentInstanceError:
        selected_instance = None
    identity = {
        "status": (
            "unbound"
            if not selected
            else "unknown"
            if selected_instance is None
            else "bound"
            if selected_instance.status == "active"
            else "inactive"
        ),
        "public_handle": selected_instance.label if selected_instance is not None else None,
        "participant": selected_instance.participant if selected_instance is not None else None,
    }
    identity_warnings = []
    if identity["status"] == "unbound":
        identity_warnings.append(
            "AI-agent identity is unbound; inspect active public handles, then bind this "
            "session with global --instance or AGENT_MESH_INSTANCE_ID before a canonical write"
        )
    elif identity["status"] != "bound":
        identity_warnings.append(
            "AI-agent identity is not bound to an active public handle; inspect active "
            "instances and correct the binding before a canonical write"
        )
    return {
        "schema": CONTEXT_BOOTSTRAP_SCHEMA,
        "privacy_class": "project_private",
        "context_status": "complete" if complete else "incomplete",
        "complete": complete,
        "repository": {
            "project_key": config.project_key,
            "store_id": config.store_id,
            "event_seq": snapshot.event_seq,
            "source_log_sha256": snapshot.source_log_sha256,
            "source_log_bytes": snapshot.source_log_bytes,
            "tail_event_sha256": snapshot.tail_event_sha256,
        },
        "managed_contract": contract,
        "identity": identity,
        "start_here": _start_here_steps(),
        "protocol_discovery": {
            "included": include_protocols,
            "count": len(_PROTOCOL_SPECS),
            "argv": ["agent-q", "context", "bootstrap", "--full"],
        },
        "protocols": _protocol_records() if include_protocols else [],
        "delivery_vocabulary": {
            "capabilities": list(DELIVERY_CAPABILITIES),
            "states": list(DELIVERY_STATES),
            "verification_scopes": list(VERIFICATION_SCOPES),
        },
        "non_claims": {
            "semantic_validation": False,
            "automatic_enforcement": False,
            "provider_context_restoration": False,
            "installed_provider_support": False,
        },
        "context_delivery": context_delivery or default_delivery_report(),
        "freshness": {"cursor": cursor, "comparison": comparison},
        "warnings": identity_warnings,
        "diagnostics": diagnostics,
    }


def build_unavailable_context_bootstrap(
    diagnostic: str,
    *,
    include_protocols: bool = False,
) -> dict[str, Any]:
    return {
        "schema": CONTEXT_BOOTSTRAP_SCHEMA,
        "privacy_class": "project_private",
        "context_status": "unavailable",
        "complete": False,
        "repository": None,
        "managed_contract": None,
        "identity": {"status": "unavailable", "public_handle": None, "participant": None},
        "start_here": _start_here_steps(),
        "protocol_discovery": {
            "included": include_protocols,
            "count": len(_PROTOCOL_SPECS),
            "argv": ["agent-q", "context", "bootstrap", "--full"],
        },
        "protocols": _protocol_records() if include_protocols else [],
        "delivery_vocabulary": {
            "capabilities": list(DELIVERY_CAPABILITIES),
            "states": list(DELIVERY_STATES),
            "verification_scopes": list(VERIFICATION_SCOPES),
        },
        "non_claims": {
            "semantic_validation": False,
            "automatic_enforcement": False,
            "provider_context_restoration": False,
            "installed_provider_support": False,
        },
        "context_delivery": default_delivery_report(),
        "freshness": {"cursor": None, "comparison": None},
        "warnings": [],
        "diagnostics": [_bounded_diagnostic(diagnostic)],
    }


def _start_here_steps() -> dict[str, Any]:
    return {
        "selection_boundary": (
            "An exact project plus HOF ID, lane, or linked work ID must come from the "
            "caller; Agent Mesh does not guess or widen to repository history."
        ),
        "steps": [
            {
                "order": 1,
                "action": "Confirm an active public handle, then bind it with global --instance or AGENT_MESH_INSTANCE_ID.",
                "commands": ["agent-q instances list --status active --json"],
            },
            {
                "order": 2,
                "action": "Resume one exact checkpoint supplied by the caller.",
                "commands": [
                    "agent-q --instance <public-handle> handoff resume <HOF-ID> --json",
                    "agent-q --instance <public-handle> handoff resume --lane <exact-lane> --json",
                    "agent-q --instance <public-handle> handoff resume --work <exact-ID> --json",
                ],
            },
            {
                "order": 3,
                "action": "Preflight every exact planned repository path before editing.",
                "commands": [
                    "agent-q --instance <public-handle> decisions preflight --path <repo-relative-path> --json"
                ],
            },
            {
                "order": 4,
                "action": "Inspect configured human recipients, then query Needs You with one exact work selector.",
                "commands": [
                    "agent-q --instance <public-handle> human-actions config --json",
                    "agent-q --instance <public-handle> human-actions context --recipient <participant> --work <exact-ID> --json",
                ],
            },
            {
                "order": 5,
                "action": (
                    "Before recording an agent ruling, require an open REQ addressed "
                    "to this exact instance with an explicit ruling scope; a harness "
                    "message is only a wake signal."
                ),
                "commands": [
                    "agent-q --instance <public-handle> rulings authority <REQ-ID> --json",
                    "agent-q --instance <public-handle> rulings list --request <REQ-ID> --json",
                    "agent-mesh ruling record --help",
                ],
            },
        ],
    }


def render_bounded_context_bootstrap_json(
    result: dict[str, Any],
    *,
    pretty: bool = False,
    max_bytes: int = MAX_CONTEXT_BOOTSTRAP_JSON_BYTES,
) -> tuple[str, bool]:
    indent = 2 if pretty else None
    rendered = json.dumps(
        result,
        allow_nan=False,
        indent=indent,
        sort_keys=True,
        separators=None if pretty else (",", ":"),
    )
    if len(rendered.encode("utf-8")) <= max_bytes:
        return rendered, result.get("complete") is True
    protocol_discovery = result.get("protocol_discovery")
    compact = build_unavailable_context_bootstrap(
        "context bootstrap exceeds its JSON output bound",
        include_protocols=(
            isinstance(protocol_discovery, Mapping)
            and protocol_discovery.get("included") is True
        ),
    )
    compact["context_status"] = "incomplete"
    compact_rendered = json.dumps(
        compact,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return compact_rendered, False


def load_prior_cursor(path: Path) -> dict[str, Any]:
    value, _ = _load_bounded_json(path, max_bytes=MAX_PRIOR_CURSOR_BYTES, label="prior cursor")
    return validate_prior_cursor(value)


def load_lifecycle_mapping(path: Path) -> dict[str, Any]:
    value, fixture_sha256 = _load_bounded_json(
        path,
        max_bytes=MAX_LIFECYCLE_MAPPING_BYTES,
        label="lifecycle mapping",
    )
    delivery = validate_lifecycle_mapping(value)
    return _with_schema_fixture_receipt(delivery, fixture_sha256=fixture_sha256)


def load_builtin_lifecycle_mapping(runtime_family: str) -> dict[str, Any]:
    if runtime_family not in _BUILTIN_LIFECYCLE_EVENTS:
        raise ContextDeliveryRequestError("built-in lifecycle mapping is unsupported")
    value = _builtin_mapping_value(runtime_family)
    delivery = validate_lifecycle_mapping(value)
    return _with_schema_fixture_receipt(
        delivery,
        fixture_sha256=_canonical_sha256(value),
    )


def load_delivery_report(path: Path) -> dict[str, Any]:
    value, _ = _load_bounded_json(
        path,
        max_bytes=MAX_DELIVERY_REPORT_BYTES,
        label="delivery report",
    )
    return validate_delivery_report(value)


def _load_bounded_json(path: Path, *, max_bytes: int, label: str) -> tuple[Any, str]:
    try:
        data = _stable_fixed_file_bytes(
            path.expanduser(),
            max_bytes=max_bytes,
            deadline_monotonic=time.monotonic() + 2.0,
        )
    except FileNotFoundError as exc:
        raise ContextDeliveryRequestError(f"{label} file does not exist: {path}") from exc
    except _TargetReadFailure as exc:
        raise ContextDeliveryRequestError(f"cannot read {label}: {exc.detail}") from exc
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ContextDeliveryRequestError(f"{label} is not valid bounded JSON") from exc
    return value, hashlib.sha256(data).hexdigest()


def _stable_fixed_file_bytes(
    path: Path,
    *,
    max_bytes: int,
    deadline_monotonic: float,
) -> bytes:
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if not isinstance(nofollow, int) or nofollow == 0:
        raise _TargetReadFailure(
            "unsafe", "this platform does not expose a safe no-follow file-open primitive"
        )
    if max_bytes < 0:
        raise _TargetReadFailure("oversize", "target exceeds the total byte budget")
    for _ in range(3):
        if time.monotonic() >= deadline_monotonic:
            raise _TargetReadFailure("changing", "target read exceeded its time budget")
        try:
            before = path.lstat()
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise _TargetReadFailure("unreadable", f"cannot inspect target: {exc}") from exc
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise _TargetReadFailure("unsafe", "target is a symlink or is not a regular file")
        if before.st_size > max_bytes:
            raise _TargetReadFailure("oversize", f"target exceeds the {max_bytes}-byte budget")
        flags = os.O_RDONLY | nofollow
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise _TargetReadFailure("unreadable", f"cannot open target: {exc}") from exc
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode):
                raise _TargetReadFailure("unsafe", "opened target is not a regular file")
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                continue
            chunks: list[bytes] = []
            used = 0
            while True:
                if time.monotonic() >= deadline_monotonic:
                    raise _TargetReadFailure("changing", "target read exceeded its time budget")
                chunk = os.read(descriptor, min(64 * 1024, max_bytes - used + 1))
                if not chunk:
                    break
                used += len(chunk)
                if used > max_bytes:
                    raise _TargetReadFailure(
                        "oversize", f"target exceeds the {max_bytes}-byte budget"
                    )
                chunks.append(chunk)
            after_open = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        try:
            after = path.lstat()
        except OSError:
            continue
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        identity_after_open = (
            after_open.st_dev,
            after_open.st_ino,
            after_open.st_size,
            after_open.st_mtime_ns,
        )
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        data = b"".join(chunks)
        if identity_before == identity_after_open == identity_after and len(data) == before.st_size:
            return data
    raise _TargetReadFailure("changing", "target changed during bounded stable read")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ContextDeliveryRequestError(f"duplicate JSON field: {key}")
        value[key] = item
    return value


def _require_exact_keys(
    value: Mapping[str, Any], expected: set[str], *, label: str
) -> None:
    actual = set(value)
    if actual == expected:
        return
    unknown = sorted(actual - expected)
    missing = sorted(expected - actual)
    detail = []
    if unknown:
        detail.append(f"unknown={','.join(unknown)}")
    if missing:
        detail.append(f"missing={','.join(missing)}")
    raise ContextDeliveryRequestError(f"{label} fields are not closed ({'; '.join(detail)})")


def _bounded_string(
    value: Any, label: str, max_chars: int, *, allow_empty: bool = False
) -> str:
    if (
        not isinstance(value, str)
        or (not value and not allow_empty)
        or len(value) > max_chars
    ):
        qualifier = "a string" if allow_empty else "a non-empty string"
        raise ContextDeliveryRequestError(
            f"{label} must be {qualifier} <= {max_chars} chars"
        )
    return value


def _lower_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ContextDeliveryRequestError(f"{label} must be lowercase SHA-256")
    return value


def _bounded_identifier(value: Any, label: str) -> str:
    text = _bounded_string(value, label, 64)
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ContextDeliveryRequestError(f"{label} has an invalid identifier")
    return text


def _canonical_sha256(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _cursor_sha256(value: dict[str, Any]) -> str:
    return hashlib.sha256(
        FRESHNESS_CURSOR_DOMAIN.encode("utf-8") + b"\x00" + _canonical_json(value)
    ).hexdigest()


def _bounded_diagnostic(value: str) -> str:
    return value[:MAX_DIAGNOSTIC_CHARS]


def capability_state_counts(report: dict[str, Any]) -> dict[str, int]:
    """Return stable sibling-report counts for human-facing adoption output."""

    counts = {state: 0 for state in DELIVERY_STATES}
    raw_report = report.get("report")
    raw = raw_report.get("capabilities", []) if isinstance(raw_report, dict) else []
    states = {
        str(item.get("capability")): str(item.get("state"))
        for item in raw
        if isinstance(item, dict)
    }
    for capability in DELIVERY_CAPABILITIES:
        state_value = states.get(capability, "unreported")
        if state_value in counts:
            counts[state_value] += 1
    return counts


def iter_fixture_capabilities(report: dict[str, Any]) -> Iterable[tuple[str, str]]:
    """Expose deterministic capability/state pairs for docs and conformance tests."""

    raw_report = report.get("report")
    raw = raw_report.get("capabilities", []) if isinstance(raw_report, dict) else []
    states = {
        str(item.get("capability")): str(item.get("state"))
        for item in raw
        if isinstance(item, dict)
    }
    for capability in DELIVERY_CAPABILITIES:
        yield capability, states.get(capability, "unreported")
