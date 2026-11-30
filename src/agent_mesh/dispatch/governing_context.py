"""Detached canonical context, not execution authority or capability revalidation.

Historical v2 records do not freeze the effective request timeout. New D038
records do; this context reports the distinction without synthesizing defaults.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

from agent_mesh.core.hashing import canonical_json
from agent_mesh.dispatch.governing_execution import PreparationRefusal


class ExecutionContextIncomplete(RuntimeError):
    """Inspection has no execution authority, including no cleanup authority."""


def verified_child_instance_handle(records, instance_id: str) -> str:
    """Resolve the current public handle through the canonical rename reducer."""

    from agent_mesh.core.agent_instances import reduce_agent_instances

    try:
        instance = reduce_agent_instances(records).get(instance_id)
    except Exception as exc:
        raise PreparationRefusal("reconstruction_mismatch") from exc
    if instance is None or instance.status != "active" or not instance.label:
        raise PreparationRefusal("reconstruction_mismatch")
    return instance.label


@dataclass(frozen=True)
class CanonicalExecutionContext:
    store_id: str
    run_id: str
    snapshot_event_seq: int
    source_log_sha256: str
    _records_json: bytes = field(repr=False)

    @property
    def records(self) -> dict[str, Any]:
        """Fresh copies; callers cannot mutate the frozen context through aliases."""
        return json.loads(self._records_json)

    @property
    def profile_name(self) -> str:
        return self.records['policy']['payload']['runtime_profile_revision']['name']

    @property
    def profile_revision(self) -> dict[str, Any]:
        return self.records['policy']['payload']['runtime_profile_revision']

    @property
    def adapter_authority(self) -> dict[str, Any]:
        return self.records['policy']['payload']['governing_scope']['adapter_authority']

    @property
    def capability_receipt(self) -> dict[str, Any]:
        """Original receipt only; not a new probe or a current eligibility claim."""
        return self.records['planned']['payload']['capability_receipt']

    @property
    def execution_blockers(self) -> tuple[str, ...]:
        if "execution_contract" not in self.records["planned"]["payload"]["governing_host"]:
            return ('effective_timeout_unbound', 'capability_revalidation_unbound')
        return ('capability_revalidation_unbound',)

    def require_executable(self) -> None:
        raise ExecutionContextIncomplete('; '.join(self.execution_blockers))

    def frozen_attempt(self):
        """Reconstruct the exact attempt only when the canonical contract binds timeout."""
        from agent_mesh.dispatch.governing_execution import FrozenAttempt

        if "effective_timeout_unbound" in self.execution_blockers:
            raise ExecutionContextIncomplete("effective_timeout_unbound")
        records = self.records
        return FrozenAttempt.from_verified_records(
            policy_record=records["policy"],
            planned_record=records["planned"],
            binding_record=records["binding"],
            lease_record=records["lease"],
            child_instance_handle=records["child_instance_handle"],
        )


def _context_from_verified_snapshot(*, store_id, run_id, snapshot, records):
    """Internal constructor; only the canonical store supplies verified records."""
    policy, planned, binding, lease = records
    profile = policy['payload']['runtime_profile_revision']
    receipt = planned['payload']['capability_receipt']
    if any(lease['payload'][key] != planned['payload'][key]
           for key in ('run_id', 'input_message_id', 'target_agent', 'session_uuid')):
        raise PreparationRefusal('reconstruction_mismatch')
    if (receipt['profile_digest'] != profile['digest']
            or planned['payload']['runtime_profile'] != profile['name']):
        raise PreparationRefusal('reconstruction_mismatch')
    child_handle = verified_child_instance_handle(snapshot.records, binding["entity_id"])
    return CanonicalExecutionContext(
        store_id, run_id, snapshot.event_seq, snapshot.source_log_sha256,
        canonical_json(dict(
            policy=policy,
            planned=planned,
            binding=binding,
            lease=lease,
            child_instance_handle=child_handle,
        )),
    )


def inspect_canonical_authority(store, run_id: str, *, expected_identity_sha256: str):
    """Read one exact canonical context and check fresh authority; never execute.

    Expected identity comes from the trusted bootstrap launch envelope. The
    canonical frozen identity is separately compared before fresh configuration.
    Capability and timeout blockers remain even when authority agrees.
    """
    from agent_mesh.dispatch.governed_entry import GovernedEntryDenied, assert_governed_identity
    from agent_mesh.dispatch.governing_authority import resolve_governing_authority
    from agent_mesh.dispatch.governing_store import CanonicalGoverningStore

    if (not isinstance(expected_identity_sha256, str) or len(expected_identity_sha256) != 64
            or any(c not in '0123456789abcdef' for c in expected_identity_sha256)):
        raise GovernedEntryDenied('capability_denied')
    assert_governed_identity(expected_identity_sha256)
    if type(store) is not CanonicalGoverningStore:
        raise TypeError('a canonical governing store is required')
    with store.lock():
        context = store.execution_context(run_id)
        authority = context.adapter_authority
        if authority['implementation_identity_sha256'] != expected_identity_sha256:
            raise GovernedEntryDenied('capability_denied')
        resolve_governing_authority(
            store.config.project_root, context.profile_name, frozen_authority=authority,
        )
        assert_governed_identity(expected_identity_sha256)
        return context
