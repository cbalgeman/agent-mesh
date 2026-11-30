"""Fresh bootstrap-backed authority lookup; no probes, factories, or writes.

This seam is not connected to production dispatch. Capability receipts and
timeouts are separate gates and cannot be minted or renewed by this resolver.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import threading
from typing import Any

from agent_mesh import __version__
from agent_mesh.config import ConfigError, load_config
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.dispatch_schema import validate_capability_receipt
from agent_mesh.core.runtime_authority import (
    ADAPTER_SCHEMA, DRIVER_SCHEMA, authority_digest,
    validate_adapter_authority, validate_driver_authority,
)
from agent_mesh.dispatch.governed_entry import GovernedEntryDenied, assert_governed_identity
from agent_mesh.dispatch.governing_execution import (
    CapabilityRevalidationProof,
    FrozenAttempt,
    PreparationRefusal,
)
from agent_mesh.dispatch.runtime_registry import RuntimePreflightResult, _HOST_PREFLIGHT_PROOF
from agent_mesh.dispatch.profiles import runtime_profile_revision
from agent_mesh.dispatch.runtime_registry import (
    RuntimeAdapterDriver, RuntimeAdapterNotFound, built_in_runtime_registry,
)


_PROOF_SCHEMA = "agent-mesh.governing-capability-revalidation.v1"
_PROOF_CAPACITY = 1_024
_proof_lock = threading.Lock()
_proofs: dict[str, "_ProofEntry"] = {}


@dataclass(frozen=True)
class _ProofEntry:
    pid: int
    thread_id: int
    store_id: str
    run_id: str
    policy_event_id: str
    planned_event_id: str
    execution_contract_revision: str
    round_number: int
    original_receipt_digest: str
    proof: dict[str, Any]


def _utc(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PreparationRefusal("capability_denied")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise PreparationRefusal("capability_denied")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)
    except ValueError as exc:
        raise PreparationRefusal("capability_denied") from exc


def _proof_digest(value: dict[str, Any]) -> str:
    authority = {key: item for key, item in value.items() if key != "proof_digest"}
    return hashlib.sha256(
        _PROOF_SCHEMA.encode("utf-8") + b"\0" + canonical_json(authority)
    ).hexdigest()


def mint_capability_revalidation_proof(
    attempt: FrozenAttempt,
    preflight: RuntimePreflightResult,
    *,
    round_number: int,
    checked_utc: datetime,
) -> CapabilityRevalidationProof:
    """Mint one opaque proof from a genuine fresh host-preflight result."""

    if (
        not isinstance(attempt, FrozenAttempt)
        or not isinstance(preflight, RuntimePreflightResult)
        or preflight._host_preflight_proof is not _HOST_PREFLIGHT_PROOF
        or not preflight.passed
        or isinstance(round_number, bool)
        or not isinstance(round_number, int)
        or not 1 <= round_number <= 3
    ):
        raise PreparationRefusal("capability_denied")
    original = attempt.original_capability_receipt
    fresh = preflight.capability_receipt(attempt.required_capabilities)
    try:
        validate_capability_receipt(original)
        validate_capability_receipt(fresh)
    except Exception as exc:
        raise PreparationRefusal("capability_denied") from exc
    checked = _parse_utc(_utc(checked_utc))
    original_expiry = _parse_utc(original["valid_until_utc"])
    fresh_expiry = _parse_utc(fresh["valid_until_utc"])
    original_rows = original["results"]
    fresh_rows = fresh["results"]
    names = [row["capability"] for row in original_rows]
    if (
        original.get("receipt_digest") != attempt.original_capability_receipt_digest
        or original.get("profile_digest") != attempt.runtime_profile_digest
        or fresh.get("profile_digest") != attempt.runtime_profile_digest
        or original.get("drift_inputs_digest") != fresh.get("drift_inputs_digest")
        or original.get("observed_version") != fresh.get("observed_version")
        or original_rows != fresh_rows
        or names != list(attempt.required_capabilities)
        or any(row["declared"] is not True or row["effective"] is not True for row in fresh_rows)
        or _parse_utc(original["observed_utc"]) > checked
        or _parse_utc(fresh["observed_utc"]) > checked
        or checked >= fresh_expiry
        or checked >= original_expiry
    ):
        raise PreparationRefusal("capability_denied")
    effective_expiry = min(original_expiry, fresh_expiry)
    proof = {
        "schema": _PROOF_SCHEMA,
        "run_id": attempt.run_id,
        "policy_event_id": attempt.policy_event_id,
        "planned_event_id": attempt.planned_event_id,
        "original_receipt_digest": attempt.original_capability_receipt_digest,
        "fresh_receipt": fresh,
        "checked_utc": _utc(checked),
        "effective_valid_until_utc": _utc(effective_expiry),
    }
    proof["proof_digest"] = _proof_digest(proof)
    with _proof_lock:
        if len(_proofs) >= _PROOF_CAPACITY:
            raise PreparationRefusal("capability_denied")
        token = secrets.token_urlsafe(32)
        while token in _proofs:
            token = secrets.token_urlsafe(32)
        entry = _ProofEntry(
            os.getpid(), threading.get_ident(), attempt.store_id, attempt.run_id,
            attempt.policy_event_id, attempt.planned_event_id,
            attempt.execution_contract_revision, round_number,
            attempt.original_capability_receipt_digest,
            json.loads(json.dumps(proof, sort_keys=True)),
        )
        _proofs[token] = entry
    return CapabilityRevalidationProof(token)


def discard_capability_revalidation_proof(
    proof: CapabilityRevalidationProof | None,
) -> None:
    """Burn an unused proof on a preparation/claim path that cannot consume it."""

    if not isinstance(proof, CapabilityRevalidationProof):
        return
    with _proof_lock:
        _proofs.pop(proof.token, None)


def consume_capability_revalidation_proof(
    proof: CapabilityRevalidationProof | None,
    attempt: FrozenAttempt,
    *,
    round_number: int,
) -> dict[str, Any]:
    """Atomically consume and verify one proof; every failed use burns the token."""

    token = proof.token if isinstance(proof, CapabilityRevalidationProof) else ""
    with _proof_lock:
        entry = _proofs.pop(token, None)
    expected = (
        os.getpid(), threading.get_ident(), attempt.store_id, attempt.run_id,
        attempt.policy_event_id, attempt.planned_event_id,
        attempt.execution_contract_revision, round_number,
        attempt.original_capability_receipt_digest,
    )
    if entry is None or (
        entry.pid, entry.thread_id, entry.store_id, entry.run_id,
        entry.policy_event_id, entry.planned_event_id,
        entry.execution_contract_revision, entry.round_number,
        entry.original_receipt_digest,
    ) != expected or entry.proof.get("proof_digest") != _proof_digest(entry.proof):
        raise PreparationRefusal("capability_denied")
    return json.loads(json.dumps(entry.proof, sort_keys=True))


def runtime_driver_authority(driver: RuntimeAdapterDriver) -> dict[str, Any]:
    """Build the named declaration projection; never hash a callable or dataclass."""
    value = {
        "schema": DRIVER_SCHEMA,
        "agent_mesh_version": __version__,
        "adapter_id": driver.adapter_id,
        "ownership": driver.ownership,
        "model_policy": driver.model_policy,
        "providers": sorted(driver.providers),
        "lifecycle_modes": sorted([list(mode) for mode in driver.lifecycle_modes], key=canonical_json),
        "additional_required_checks": sorted(driver.additional_required_checks),
        "resumable_check": driver.resumable_check,
        "content_privacy_class": driver.content_privacy_class,
    }
    validate_driver_authority(value)
    return value


def resolve_governing_authority(
    project_root: str | Path,
    profile_name: str,
    *,
    frozen_authority: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Use the same fresh lookup at freeze and claim, with distinct identity denial.

    Identity stop lines deliberately escape PreparationRefusal so an untrusted
    executor cannot enter guarded cleanup. Other refusals belong to the existing
    coordinator's preparation guard when this seam is eventually integrated.
    """
    if frozen_authority is not None and not isinstance(frozen_authority, dict):
        raise GovernedEntryDenied("capability_denied")
    expected = None if frozen_authority is None else frozen_authority.get(
        "implementation_identity_sha256", "invalid")
    if frozen_authority is not None and expected is None:
        raise GovernedEntryDenied("capability_denied")
    evidence = assert_governed_identity(expected)
    try:
        config = load_config(project_root)
        profile = config.runtime_profiles.get(profile_name)
        if (profile is None or profile.enabled is not True or
                profile.governing_delivery != "required" or profile.adapter != "codex-cli"):
            raise PreparationRefusal("capability_denied")
        driver = built_in_runtime_registry().resolve(profile)
        if (not driver.supports_lifecycle(profile) or profile.permission_mode != "read-only" or
                profile.resumable is not False or profile.repository_scope != "project" or
                driver.content_privacy_class not in {"project_private", "sensitive_private"}):
            raise PreparationRefusal("capability_denied")
        declaration = runtime_driver_authority(driver)
        # A source/distribution version disagreement is also an identity stop line.
        if declaration["agent_mesh_version"] != evidence["implementation_identity"]["version"]:
            raise GovernedEntryDenied("capability_denied")
        value = {
            "schema": ADAPTER_SCHEMA,
            "runtime_adapter_id": driver.adapter_id,
            "delivery_level": "host_input_only",
            "launcher": "pty_stdout_pipe_stdin",
            "input_transport_contract": "agent-mesh.launch-input-transport.v1",
            "resumable": False,
            "driver_authority": declaration,
            "driver_authority_sha256": authority_digest(DRIVER_SCHEMA, declaration),
            **evidence,
            "content_privacy_class": driver.content_privacy_class,
            "privacy_provenance": "runtime_driver_declaration",
            "runtime_profile_digest": runtime_profile_revision(profile)["digest"],
            "repository_scope": "project",
        }
        validate_adapter_authority(value)
        if frozen_authority is not None:
            validate_adapter_authority(frozen_authority)
            if value != frozen_authority:
                raise PreparationRefusal("capability_denied")
        # Include imports performed by the fresh registry lookup in the final assertion.
        assert_governed_identity(expected)
        return value
    except (ConfigError, OSError, RuntimeAdapterNotFound, ValueError) as error:
        raise PreparationRefusal("capability_denied") from error
