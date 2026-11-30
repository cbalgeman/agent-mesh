"""Verified entry seam for the offline coordinator; no production route or writer.

The canonical store still refuses all writes. Dependencies supplied here are
internal execution ports, not JSON parameters or an activation mechanism.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Mapping

from agent_mesh.dispatch.governed_entry import assert_governed_identity
from agent_mesh.dispatch.governing_execution import (
    ClaimIdFactory, ClaimantFinalization, Clock, ExecutionResult, ExecutionStore,
    FrozenAttempt, Prepare, Revalidator, Submit, execute_governing_attempt,
)
from agent_mesh.dispatch.governing_transport import PreparedSubmission, prepare_submission


class GoverningCompositionUnavailable(RuntimeError):
    """Canonical source cannot establish a complete frozen execution input."""


@dataclass(frozen=True)
class _FrozenCodexPromptAuthority:
    """Minimum frozen input consumed by the verified Codex wrapper."""

    role: str


@dataclass(frozen=True)
class ComposedCanonicalGoverningExecution:
    """Read-only production composition up to, but excluding, claim and submit.

    It exposes the canonical attempt, concrete revalidator, and deterministic
    preparation method.  It has no writer or provider route.
    """

    attempt: FrozenAttempt
    revalidator: Revalidator
    _store: Any = field(repr=False, compare=False)
    _context: Any = field(repr=False, compare=False)

    def prepare(self, attempt: FrozenAttempt) -> PreparedSubmission:
        if attempt != self.attempt:
            from agent_mesh.dispatch.governing_execution import PreparationRefusal

            raise PreparationRefusal("reconstruction_mismatch")
        expected = self.attempt.implementation_identity_sha256
        assert_governed_identity(expected)
        contract = self.revalidator.reconstruct_for_preparation(attempt)
        profile = self._context.profile_revision
        role = profile.get("role")
        if not isinstance(role, str) or not role:
            raise GoverningCompositionUnavailable("frozen_authority_unavailable")

        from agent_mesh.dispatch.runtime import CodexCliRuntimeAdapter
        from agent_mesh.dispatch.types import AgentRunRequest

        planned = self._context.records["planned"]["payload"]

        def codex_one_shot_wrapper(host_prompt: str) -> str:
            request = AgentRunRequest(
                run_id=attempt.run_id,
                target_agent=planned["target_agent"],
                session_uuid=attempt.session_uuid,
                project_root=self._store.config.project_root,
                prompt=host_prompt,
                timeout_seconds=attempt.timeout_seconds,
            )
            # Bind preparation to the actual wrapper in the identity-verified
            # runtime module.  No launch spec, process, or output path is made.
            return CodexCliRuntimeAdapter._actual_prompt(  # noqa: SLF001
                _FrozenCodexPromptAuthority(role), request
            )

        prepared = prepare_submission(
            contract.prompt,
            codex_one_shot_wrapper,
            adapter_authority=self._context.adapter_authority,
            host_budget=attempt.host_prompt_budget,
            adapter_budget=attempt.adapter_prompt_budget,
            transport_budget=attempt.transport_budget,
        )
        assert_governed_identity(expected)
        return prepared

    def prepare_launch(self, attempt: FrozenAttempt):
        """Freeze the preflighted adapter's actual launch without spawning it."""

        prepared = self.prepare(attempt)
        expected = self.attempt.implementation_identity_sha256
        assert_governed_identity(expected)
        try:
            adapter, project_root = self.revalidator.consume_runtime_adapter(attempt)
            from agent_mesh.dispatch.governing_launch import _freeze_prepared_launch
            from agent_mesh.dispatch.runtime import CodexCliRuntimeAdapter
            from agent_mesh.dispatch.types import AgentRunRequest

            if type(adapter) is not CodexCliRuntimeAdapter:
                raise GoverningCompositionUnavailable("frozen_authority_unavailable")
            planned = self._context.records["planned"]["payload"]
            request = AgentRunRequest(
                run_id=attempt.run_id,
                target_agent=planned["target_agent"],
                session_uuid=attempt.session_uuid,
                project_root=project_root,
                prompt=prepared.host_prompt.decode("utf-8"),
                timeout_seconds=attempt.timeout_seconds,
            )
            spec = replace(
                adapter.build_launch(request),
                child_instance_handle=attempt.child_instance_handle,
            )
            assert_governed_identity(expected)
            return _freeze_prepared_launch(attempt, spec, prepared)
        except GoverningCompositionUnavailable:
            raise
        except Exception as exc:
            from agent_mesh.dispatch.governed_entry import GovernedEntryDenied

            if isinstance(exc, GovernedEntryDenied):
                raise
            raise GoverningCompositionUnavailable("frozen_authority_unavailable") from exc


def compose_canonical_governing_execution(
    store,
    run_id: str,
) -> ComposedCanonicalGoverningExecution:
    """Bind one canonical run to real revalidation and pure preparation.

    Identity is obtained only from the governed loader, then compared with the
    frozen canonical authority.  The caller cannot provide context, authority,
    timeout, receipt, identity, writer, or submission dependencies.
    """

    from agent_mesh.dispatch.governed_entry import GovernedEntryDenied
    from agent_mesh.dispatch.governing_authority import resolve_governing_authority
    from agent_mesh.dispatch.governing_context import ExecutionContextIncomplete
    from agent_mesh.dispatch.governing_revalidation import CanonicalGoverningRevalidator
    from agent_mesh.dispatch.governing_store import CanonicalGoverningStore

    loaded = assert_governed_identity()
    loaded_digest = loaded.get("implementation_identity_sha256")
    if (
        not isinstance(loaded_digest, str)
        or len(loaded_digest) != 64
        or any(character not in "0123456789abcdef" for character in loaded_digest)
    ):
        raise GovernedEntryDenied("capability_denied")
    if type(store) is not CanonicalGoverningStore:
        raise TypeError("a canonical governing store is required")
    if not isinstance(run_id, str) or not run_id:
        raise GoverningCompositionUnavailable("frozen_context_unavailable")
    try:
        with store.lock():
            context = store.execution_context(run_id)
            attempt = context.frozen_attempt()
    except GovernedEntryDenied:
        raise
    except ExecutionContextIncomplete as exc:
        raise GoverningCompositionUnavailable(str(exc)) from exc
    except Exception as exc:
        # Preserve bootstrap identity denial above; all canonical read failures
        # collapse to one bounded, content-free composition diagnostic.
        raise GoverningCompositionUnavailable("frozen_context_unavailable") from exc
    try:
        authority = context.adapter_authority
        if authority.get("implementation_identity_sha256") != loaded_digest:
            raise GovernedEntryDenied("capability_denied")
        assert_governed_identity(loaded_digest)
        resolve_governing_authority(
            store.config.project_root,
            context.profile_name,
            frozen_authority=authority,
        )
        assert_governed_identity(loaded_digest)
    except GovernedEntryDenied:
        raise
    except Exception as exc:
        raise GoverningCompositionUnavailable("frozen_authority_unavailable") from exc
    return ComposedCanonicalGoverningExecution(
        attempt=attempt,
        revalidator=CanonicalGoverningRevalidator(store, context, attempt),
        _store=store,
        _context=context,
    )


class _IdentityGuardedStore:
    """Recheck loaded identity immediately before every mutation port.

    Earlier valid writes cannot be undone if identity is subsequently lost.
    The failing mutation and all subsequent cleanup must remain unperformed.
    """

    def __init__(self, store: ExecutionStore, expected: str):
        self._store = store
        self._expected = expected

    def _assert_identity(self) -> None:
        assert_governed_identity(self._expected)

    def lock(self):
        self._assert_identity()
        return self._store.lock()

    def read_verified_attempt(self, run_id: str):
        self._assert_identity()
        return self._store.read_verified_attempt(run_id)

    def append_started(self, payload: Mapping[str, Any]) -> None:
        self._assert_identity()
        self._store.append_started(payload)

    def release_lease(self, payload: Mapping[str, Any]) -> None:
        self._assert_identity()
        self._store.release_lease(payload)

    def append_failed(self, payload: Mapping[str, Any]) -> None:
        self._assert_identity()
        self._store.append_failed(payload)

    def release_child(self, run_id: str, child_instance_id: str, outcome: str) -> None:
        self._assert_identity()
        self._store.release_child(run_id, child_instance_id, outcome)

    def repair_terminal_suffix(self, run_id: str, terminal_event_id: str) -> None:
        self._assert_identity()
        self._store.repair_terminal_suffix(run_id, terminal_event_id)

    def finalize_claimant(self, finalization: ClaimantFinalization) -> bool:
        self._assert_identity()
        return self._store.finalize_claimant(finalization)


def execute_verified_governing_attempt(
    attempt: FrozenAttempt,
    *,
    store: ExecutionStore,
    revalidator: Revalidator,
    prepare: Prepare,
    submit: Submit,
    clock: Clock,
    claim_id_factory: ClaimIdFactory,
) -> ExecutionResult:
    """Attest before coordinator entry, including every recovery/repair path.

    Authority/capability and contract reconstruction remain revalidator duties.
    This seam does not manufacture those facts or enable the canonical writer.
    """
    # Never let invalid/missing identity mean the fresh-bootstrap inspection case.
    from agent_mesh.dispatch.governed_entry import GovernedEntryDenied

    if not isinstance(attempt, FrozenAttempt):
        raise GovernedEntryDenied("capability_denied")
    expected = attempt.implementation_identity_sha256
    if (not isinstance(expected, str) or len(expected) != 64
            or any(c not in "0123456789abcdef" for c in expected)):
        raise GovernedEntryDenied("capability_denied")
    assert_governed_identity(expected)

    def guarded_prepare(frozen: FrozenAttempt):
        assert_governed_identity(expected)
        result = prepare(frozen)
        assert_governed_identity(expected)
        return result

    def guarded_submit(prepared, timeout_seconds):
        assert_governed_identity(expected)
        try:
            return submit(prepared, timeout_seconds)
        finally:
            assert_governed_identity(expected)

    return execute_governing_attempt(
        attempt,
        store=_IdentityGuardedStore(store, expected),
        revalidator=revalidator,
        prepare=guarded_prepare,
        submit=guarded_submit,
        clock=clock,
        claim_id_factory=claim_id_factory,
    )


def execute_composed_governing_attempt(
    composed: ComposedCanonicalGoverningExecution,
    *,
    store: ExecutionStore,
    clock: Clock,
    claim_id_factory: ClaimIdFactory,
    spawn=None,
) -> ExecutionResult:
    """Typed source-only bridge from canonical preparation through one-use submit.

    No production entry point calls this function.  ``store`` remains an
    injected lifecycle port so disposable tests can exercise claim ordering
    while the canonical writer is disabled.
    """

    if type(composed) is not ComposedCanonicalGoverningExecution:
        raise TypeError("canonical governing composition is required")
    from agent_mesh.dispatch.governing_launch import (
        PreparedLaunch,
        submit_prepared_launch,
    )

    def submit_launch(prepared, timeout_seconds):
        if type(prepared) is not PreparedLaunch or timeout_seconds != prepared.timeout_seconds:
            from agent_mesh.dispatch.governing_execution import GoverningExecutionError

            raise GoverningExecutionError("prepared launch timeout mismatch")
        if spawn is None:
            return submit_prepared_launch(prepared)
        return submit_prepared_launch(prepared, spawn=spawn)

    return execute_verified_governing_attempt(
        composed.attempt,
        store=store,
        revalidator=composed.revalidator,
        prepare=composed.prepare_launch,
        submit=submit_launch,
        clock=clock,
        claim_id_factory=claim_id_factory,
    )
