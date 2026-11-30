"""Reader-only proof of a schema-7 MCP dispatch start admission.

This does not issue an execution grant, freeze a policy, adopt a native run, or
authorize launch. Later stages require independently linked canonical evidence.
"""
from __future__ import annotations

import re
from typing import Any

from agent_mesh.core.dispatch_schema import (
    DispatchSchemaError, _mcp_operation_key, validate_dispatch_payload,
)
from agent_mesh.core.mcp_session import SessionBinding, TrustedSessionSnapshot

_SHA = re.compile(r"[0-9a-f]{64}")
_KIND = "mcp_dispatch_operation_admitted"


class DispatchAdmissionReadError(ValueError):
    """Closed diagnostic without caller input or canonical payload."""


def lookup_start_admission(
    binding: SessionBinding,
    snapshot: TrustedSessionSnapshot,
    *,
    operation_key: str,
    expected_input_sha256: str | None = None,
) -> dict[str, Any]:
    """Read one exact parent admission from a host-verified canonical snapshot.

    `event_proven` means only that admission is durable. Preallocated policy and
    run IDs are commitments, not evidence that either native record exists.
    """
    binding.require_current(snapshot)
    try:
        _mcp_operation_key(operation_key, "operation_key")
    except DispatchSchemaError:
        raise DispatchAdmissionReadError("invalid_operation_key")
    if expected_input_sha256 is not None and (
        type(expected_input_sha256) is not str or not _SHA.fullmatch(expected_input_sha256)
    ):
        raise DispatchAdmissionReadError("invalid_operation_input")
    matches = []
    for record in snapshot.records:
        if record.get("kind") != _KIND:
            continue
        if (record.get("actor"), record.get("actor_instance_id")) != (
            binding.participant, binding.instance_id
        ):
            continue
        payload = record.get("payload")
        if type(payload) is not dict:
            raise DispatchAdmissionReadError("reconciliation_required")
        if type(payload.get("store_id")) is not str or not payload["store_id"]:
            raise DispatchAdmissionReadError("reconciliation_required")
        try:
            _mcp_operation_key(payload.get("operation_key"), "operation_key")
        except DispatchSchemaError:
            raise DispatchAdmissionReadError("reconciliation_required") from None
        if (payload.get("store_id"), payload.get("operation_key")) != (
            binding.store_id, operation_key
        ):
            continue
        matches.append(record)
    if not matches:
        return {"status": "not_found"}
    if len(matches) != 1:
        raise DispatchAdmissionReadError("reconciliation_required")
    record = matches[0]
    payload = record["payload"]
    try:
        validate_dispatch_payload(_KIND, payload)
    except DispatchSchemaError:
        raise DispatchAdmissionReadError("reconciliation_required") from None
    if (payload["project_key"] != binding.project_key
            or payload["actor_instance_id"] != binding.instance_id
            or payload["authority_sha256"] != binding.expected_authority_sha256
            or record.get("entity_id") != payload["parent_id"]
            or record.get("thread_id") != payload["request_id"]
            or type(record.get("event_id")) is not str
            or type(record.get("event_seq")) is not int):
        raise DispatchAdmissionReadError("reconciliation_required")
    if (expected_input_sha256 is not None
            and payload["normalized_input_sha256"] != expected_input_sha256):
        raise DispatchAdmissionReadError("operation_conflict")
    return {
        "status": "event_proven", "stage": "operation_admitted",
        "parent_id": payload["parent_id"],
        "normalized_input_sha256": payload["normalized_input_sha256"],
        "policy_id_commitment": payload["policy_id"],
        "run_id_commitment": payload["run_id"],
        "event_id": record["event_id"], "event_seq": record["event_seq"],
    }
