"""Pure preparation of the D038 execution-contract fragment.

This module does not build or append a dispatch event.  It accepts only a
host-preflight result minted by the runtime preflight implementation and
returns detached, immutable bytes for the execution contract that a future
schema-6 writer may embed in ``governing_host``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
import json
from typing import Any

from agent_mesh.config import ConfigError, RuntimeProfile, _runtime_profiles
from agent_mesh.core.dispatch_schema import (
    GOVERNING_DEFAULT_TIMEOUT_SECONDS,
    GOVERNING_EXECUTION_CONTRACT_SCHEMA,
    GOVERNING_LEASE_MARGIN_SECONDS,
    GOVERNING_MAX_TIMEOUT_SECONDS,
    GOVERNING_PREPARATION_BUDGET_SECONDS,
    GOVERNING_TIMEOUT_DEFAULT_CONTRACT,
    governing_execution_contract_digest,
    validate_capability_receipt,
    validate_governing_execution_contract,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.dispatch.profiles import runtime_profile_revision
from agent_mesh.dispatch.runtime_registry import (
    RuntimePreflightResult,
    _HOST_PREFLIGHT_PROOF,
)


class GoverningIngressError(ValueError):
    """A closed execution-contract draft cannot be prepared."""


def _validate_profile_structure(profile: RuntimeProfile) -> None:
    """Round-trip a detached profile through the canonical pure config parser."""

    if type(profile.name) is not str or not profile.name.strip():
        raise GoverningIngressError("runtime_profile_invalid")
    if type(profile.target) is not str or not profile.target.strip():
        raise GoverningIngressError("runtime_profile_invalid")
    raw: dict[str, Any] = {}
    for item in fields(RuntimeProfile):
        if item.name == "name":
            continue
        value = getattr(profile, item.name)
        raw[item.name] = list(value) if type(value) is tuple else value
    try:
        parsed = _runtime_profiles({profile.name: raw}, participants=[profile.target])
    except (ConfigError, TypeError, ValueError) as exc:
        raise GoverningIngressError("runtime_profile_invalid") from exc
    if parsed.get(profile.name) != profile:
        raise GoverningIngressError("runtime_profile_invalid")


@dataclass(frozen=True)
class PreparedExecutionContract:
    """Immutable, detached contract bytes; never execution or append authority.

    The public constructor is only a value container. ``as_payload`` validates
    its bytes, so direct construction can represent a structurally valid draft
    but cannot confer host-preflight provenance or execution authority.
    """

    _payload_json: bytes = field(repr=False)
    _capability_receipt_json: bytes = field(repr=False)

    def _validated_pair(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if type(self._payload_json) is not bytes or type(self._capability_receipt_json) is not bytes:
            raise GoverningIngressError("execution_contract_invalid")
        try:
            value = json.loads(self._payload_json)
            receipt = json.loads(self._capability_receipt_json)
        except (TypeError, ValueError, UnicodeError) as exc:
            raise GoverningIngressError("execution_contract_invalid") from exc
        if not isinstance(value, dict) or not isinstance(receipt, dict):
            raise GoverningIngressError("execution_contract_invalid")
        try:
            validate_governing_execution_contract(value)
            validate_capability_receipt(receipt)
        except ValueError as exc:
            raise GoverningIngressError("execution_contract_invalid") from exc
        rows = receipt["results"]
        if (
            receipt["receipt_digest"] != value["original_capability_receipt_digest"]
            or [row["capability"] for row in rows] != value["required_capabilities"]
            or any(row["declared"] is not True or row["effective"] is not True for row in rows)
        ):
            raise GoverningIngressError("execution_contract_invalid")
        return value, receipt

    def as_payload(self) -> dict[str, Any]:
        """Return a fresh mutable copy suitable for a future event builder."""

        value, _receipt = self._validated_pair()
        return value

    def as_capability_receipt(self) -> dict[str, Any]:
        """Return the exact detached receipt bound into the draft contract."""

        _value, receipt = self._validated_pair()
        return receipt

    @property
    def minimum_lease_ttl_seconds(self) -> int:
        """Derive the lease floor from the revalidated frozen contract."""

        value = self.as_payload()
        return (
            value["effective_timeout_seconds"]
            + value["preparation_budget_seconds"]
            + value["lease_margin_seconds"]
        )


def prepare_execution_contract(
    profile: RuntimeProfile,
    preflight: RuntimePreflightResult,
    *,
    requested_timeout_seconds: int | None,
) -> PreparedExecutionContract:
    """Prepare the closed D038 contract from a genuine successful host preflight.

    ``None`` selects the frozen surface default.  An integer records explicit
    request provenance. This deliberately makes no current-time receipt-expiry
    decision: claim-time execution revalidates both receipts. The fragment is
    not a claim that an attempt is currently executable. This function performs
    no I/O and grants no right to append, claim, launch, or submit.
    """

    if type(profile) is not RuntimeProfile or type(preflight) is not RuntimePreflightResult:
        raise GoverningIngressError("frozen_input_invalid")
    _validate_profile_structure(profile)
    if (
        profile.enabled is not True
        or profile.governing_delivery != "required"
        or preflight._host_preflight_proof is not _HOST_PREFLIGHT_PROOF
        or not preflight.passed
        or preflight.profile_name != profile.name
        or preflight.target != profile.target
    ):
        raise GoverningIngressError("host_preflight_unavailable")

    capabilities = profile.required_capabilities
    if (
        type(capabilities) is not tuple
        or not capabilities
        or len(capabilities) > 32
        or any(type(item) is not str or not item for item in capabilities)
    ):
        raise GoverningIngressError("required_capabilities_invalid")
    if len(set(capabilities)) != len(capabilities):
        raise GoverningIngressError("required_capabilities_invalid")
    contract_capabilities = tuple(sorted(capabilities))

    profile_digest = runtime_profile_revision(profile)["digest"]
    if preflight.profile_digest != profile_digest:
        raise GoverningIngressError("host_preflight_mismatch")
    receipt = preflight.capability_receipt(contract_capabilities)
    try:
        validate_capability_receipt(receipt)
    except ValueError as exc:
        raise GoverningIngressError("host_preflight_mismatch") from exc
    rows = receipt["results"]
    if (
        [row["capability"] for row in rows] != list(contract_capabilities)
        or any(row["declared"] is not True or row["effective"] is not True for row in rows)
    ):
        raise GoverningIngressError("host_preflight_mismatch")

    if requested_timeout_seconds is None:
        timeout_seconds = GOVERNING_DEFAULT_TIMEOUT_SECONDS
        timeout_origin: dict[str, object] = {
            "kind": "surface_default",
            "contract": GOVERNING_TIMEOUT_DEFAULT_CONTRACT,
            "default_value_seconds": GOVERNING_DEFAULT_TIMEOUT_SECONDS,
        }
    else:
        if (
            isinstance(requested_timeout_seconds, bool)
            or not isinstance(requested_timeout_seconds, int)
            or not 1 <= requested_timeout_seconds <= GOVERNING_MAX_TIMEOUT_SECONDS
        ):
            raise GoverningIngressError("effective_timeout_invalid")
        timeout_seconds = requested_timeout_seconds
        timeout_origin = {
            "kind": "explicit_request",
            "contract": None,
            "default_value_seconds": None,
        }

    payload: dict[str, Any] = {
        "schema": GOVERNING_EXECUTION_CONTRACT_SCHEMA,
        "effective_timeout_seconds": timeout_seconds,
        "timeout_origin": timeout_origin,
        "preparation_budget_seconds": GOVERNING_PREPARATION_BUDGET_SECONDS,
        "lease_margin_seconds": GOVERNING_LEASE_MARGIN_SECONDS,
        "required_capabilities": list(contract_capabilities),
        "original_capability_receipt_digest": receipt["receipt_digest"],
        "revision_sha256": "0" * 64,
    }
    payload["revision_sha256"] = governing_execution_contract_digest(payload)
    try:
        validate_governing_execution_contract(payload)
    except ValueError as exc:  # pragma: no cover - defense against builder drift
        raise GoverningIngressError("execution_contract_invalid") from exc
    return PreparedExecutionContract(
        _payload_json=canonical_json(payload),
        _capability_receipt_json=canonical_json(receipt),
    )
