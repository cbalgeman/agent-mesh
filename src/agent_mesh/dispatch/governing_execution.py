"""Offline D034 compare-and-claim coordinator.

This module has no production store port.  Callers must inject a lock-owning
store and a one-shot transport; importing it cannot append or launch anything.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import re
from typing import TYPE_CHECKING, Any, Callable, Literal, Mapping, Protocol, cast

from agent_mesh.dispatch.governed_entry import GovernedEntryDenied
from agent_mesh.dispatch.governing_transport import (
    InputTransportObservation,
    PreparedSubmission,
)

if TYPE_CHECKING:
    from agent_mesh.dispatch.governing_launch import PreparedLaunch


DiagnosticCode = Literal[
    "completed",
    "known_failure",
    "claim_outcome_unknown",
    "cleanup_outcome_unknown",
    "submission_outcome_unknown",
    "lock_unavailable",
    "preparation_expired",
    "attempt_authority_expired",
    "preparation_contention",
    "preparation_over_limit",
    "canonical_input_changed",
    "preparation_unavailable",
    "claim_owned_elsewhere",
    "claim_in_progress",
    "claim_fenced",
    "canonical_terminal",
    "invalid_attempt",
]
DiagnosticPhase = Literal["before_boundary", "after_boundary", "canonical_terminal"]
RetryClass = Literal[
    "none",
    "retry_after_inspection",
    "new_attempt",
    "inspect_first",
    "never_resubmit",
]
UncertaintyKind = Literal["claim", "cleanup", "submission"]


@dataclass(frozen=True, slots=True)
class RecoveryDiagnostic:
    code: DiagnosticCode
    phase: DiagnosticPhase
    retry_class: RetryClass
    next_action: str
    inspection_ref: tuple[str, ...]


_SAFE_RUN_ID = re.compile(r"^run_[0-7][0-9A-HJKMNP-TV-Z]{25}$")
_HELP_REF = ("agent-q", "dispatches", "--help")
_REFUSAL_DIAGNOSTIC_CODES: dict[str, DiagnosticCode] = {
    "stale": "preparation_expired",
    "stale_window": "preparation_expired",
    "lease_insufficient": "attempt_authority_expired",
    "capability_denied": "attempt_authority_expired",
    "contention": "preparation_contention",
    "over_limit": "preparation_over_limit",
    "request_changed": "canonical_input_changed",
    "reconstruction_mismatch": "canonical_input_changed",
    "unavailable": "preparation_unavailable",
    "incomplete": "preparation_unavailable",
    "interrupted": "preparation_unavailable",
}


def _inspection_ref(run_id: str, *, validated_run: bool) -> tuple[str, ...]:
    if validated_run and _SAFE_RUN_ID.fullmatch(run_id):
        return ("agent-q", "dispatches", "show", run_id)
    return _HELP_REF


def recovery_diagnostic(
    status: str,
    *,
    run_id: str,
    refusal_code: str | None = None,
    terminal_phase: str | None = None,
    submitted: bool = False,
    uncertainty_kind: UncertaintyKind | None = None,
    validated_run: bool = False,
) -> RecoveryDiagnostic:
    """Return one closed diagnostic without reflecting caller/provider text."""

    inspection_ref = _inspection_ref(run_id, validated_run=validated_run)
    if status == "completed":
        return RecoveryDiagnostic(
            "completed",
            "after_boundary",
            "none",
            "Execution completed. Inspect the canonical run using inspection_ref.",
            inspection_ref,
        )
    if status == "failed":
        return RecoveryDiagnostic(
            "known_failure",
            "after_boundary",
            "inspect_first",
            "Execution ended with a known failure. Do not resubmit this attempt. Inspect its final canonical state, then create a newly planned attempt if needed.",
            inspection_ref,
        )
    if status == "outcome_unknown":
        if uncertainty_kind == "cleanup":
            return RecoveryDiagnostic(
                "cleanup_outcome_unknown",
                "before_boundary",
                "inspect_first",
                "Canonical cleanup may already be partially recorded. Do not reuse this attempt or create a new attempt until its terminal state is resolved. Inspect canonical state using inspection_ref.",
                inspection_ref,
            )
        if not submitted:
            return RecoveryDiagnostic(
                "claim_outcome_unknown",
                "after_boundary",
                "never_resubmit",
                "The execution claim may already be recorded, but submission was not invoked by this caller. Do not submit or reuse this attempt. Inspect canonical claim state using inspection_ref before planning further work.",
                inspection_ref,
            )
        return RecoveryDiagnostic(
            "submission_outcome_unknown",
            "after_boundary",
            "never_resubmit",
            "Submission may have occurred. Do not resubmit this attempt. Inspect canonical claim and provider evidence using inspection_ref; create a new attempt only after the prior outcome is resolved.",
            inspection_ref,
        )
    if status == "lock_unavailable":
        return RecoveryDiagnostic(
            "lock_unavailable",
            "before_boundary",
            "retry_after_inspection",
            "The canonical lock was unavailable before this invocation claimed. Inspect canonical state using inspection_ref, then retry this operation only if the attempt remains unclaimed.",
            inspection_ref,
        )
    if status == "refused":
        code = _REFUSAL_DIAGNOSTIC_CODES.get(
            refusal_code or "", "preparation_unavailable"
        )
        if code == "preparation_expired":
            action = "This attempt can no longer claim execution. Inspect its final canonical state, then create a newly planned attempt; do not renew or reuse this preparation."
        elif code == "attempt_authority_expired":
            action = "This attempt no longer has sufficient lease or capability authority. Inspect its final canonical state, repair authority if needed, then create a newly planned attempt; do not reuse this preparation."
        elif code == "preparation_contention":
            action = "Preparation contention exhausted this attempt. Inspect its final canonical state, then create a newly planned attempt; do not reuse this preparation."
        elif code == "preparation_over_limit":
            action = "Preparation exceeded a frozen limit. Inspect its final canonical state and reduce the bounded input before creating a newly planned attempt."
        elif code == "canonical_input_changed":
            action = "Canonical execution input changed or did not reconstruct exactly. Inspect its final canonical state, then create a newly planned attempt from current canonical input."
        else:
            action = "Preparation could not establish execution authority. Inspect its final canonical state and repair the reported condition before creating a newly planned attempt."
        return RecoveryDiagnostic(
            code, "before_boundary", "new_attempt", action, inspection_ref
        )
    if status in {"claimed_by_another", "in_progress"}:
        return RecoveryDiagnostic(
            "claim_owned_elsewhere" if status == "claimed_by_another" else "claim_in_progress",
            "after_boundary",
            "inspect_first",
            "Another claimant owns this attempt. Do not submit or prepare it again. Inspect canonical claim state using inspection_ref.",
            inspection_ref,
        )
    if status == "fenced":
        return RecoveryDiagnostic(
            "claim_fenced",
            "after_boundary",
            "inspect_first",
            "This claimant was fenced after submission. Do not resubmit this attempt. Inspect canonical claim and terminal state using inspection_ref.",
            inspection_ref,
        )
    if status == "terminal":
        phase: str = (
            terminal_phase
            if terminal_phase in {"before_boundary", "after_boundary"}
            else "canonical_terminal"
        )
        if TYPE_CHECKING:
            # The expression above is closed over these three phase strings.
            phase = cast(DiagnosticPhase, phase)
        return RecoveryDiagnostic(
            "canonical_terminal",
            phase,
            "inspect_first",
            "This attempt is already terminal. Do not reuse it. Inspect its canonical terminal state using inspection_ref before planning further work.",
            inspection_ref,
        )
    return RecoveryDiagnostic(
        "invalid_attempt",
        "before_boundary",
        "inspect_first",
        "The attempt or canonical state is inconsistent. Use the static inspection help in inspection_ref; do not submit this preparation.",
        _HELP_REF,
    )


class GoverningExecutionError(RuntimeError):
    """The offline coordinator cannot safely advance this attempt."""


class LockUnavailable(GoverningExecutionError):
    """The canonical lock could not be acquired."""


class PreparationRefusal(GoverningExecutionError):
    """A bounded pre-boundary check refused preparation."""

    def __init__(
        self,
        code: str,
        *,
        resource: str | None = None,
        changed_count: int | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.resource = resource
        self.changed_count = changed_count


@dataclass(frozen=True)
class DigestObservation:
    key: str
    expected_sha256: str
    observed_sha256: str


@dataclass(frozen=True)
class DependencyEvent:
    event_seq: int
    kind: str
    entity_id: str


@dataclass(frozen=True)
class RevalidationEvidence:
    snapshot_event_seq: int
    selection_sha256: str
    capability_expires_utc: datetime
    driver_authority_sha256: str
    implementation_identity_sha256: str
    runtime_profile_digest: str
    files: tuple[DigestObservation, ...]
    request_inputs: tuple[DigestObservation, ...]
    capability_proof: "CapabilityRevalidationProof | None" = None


@dataclass(frozen=True)
class CapabilityRevalidationProof:
    """Opaque handle to one process-local, one-use host-preflight observation."""

    token: str = field(repr=False)


@dataclass(frozen=True)
class LeaseState:
    lease_id: str
    created_utc: datetime
    ttl_seconds: int
    open: bool
    release_reason: str | None = None
    release_event_id: str | None = None


@dataclass(frozen=True)
class ChildBindingState:
    instance_id: str
    active: bool
    released_event_id: str | None = None


@dataclass(frozen=True)
class ClaimState:
    event_id: str
    claim_id: str


@dataclass(frozen=True)
class TerminalState:
    event_id: str
    phase: Literal["before_boundary", "after_boundary"]


@dataclass(frozen=True)
class AttemptSnapshot:
    run_id: str
    policy_event_id: str
    planned_event_id: str
    policy_digest: str
    selection_sha256: str
    host_prompt_sha256: str
    lease: LeaseState | None
    child: ChildBindingState | None
    claim: ClaimState | None
    terminal: TerminalState | None
    dependency_events: tuple[DependencyEvent, ...] = ()
    verified_event_seq: int | None = None


@dataclass(frozen=True)
class FrozenAttempt:
    run_id: str
    store_id: str
    session_uuid: str
    input_message_id: str
    policy_event_id: str
    planned_event_id: str
    policy_digest: str
    selection_sha256: str
    host_prompt_sha256: str
    host_prompt_bytes: int
    lease_id: str
    child_instance_id: str
    child_instance_handle: str
    freeze_check_point_utc: datetime
    capability_expires_utc: datetime
    driver_authority_sha256: str
    implementation_identity_sha256: str
    runtime_profile_digest: str
    runtime_adapter_id: Literal["codex-cli"]
    delivery_level: Literal["host_input_only"]
    launcher: Literal["pty_stdout_pipe_stdin"]
    input_transport_contract: Literal["agent-mesh.launch-input-transport.v1"]
    resumable: Literal[False]
    content_privacy_class: Literal["project_private", "sensitive_private"]
    repository_scope: Literal["project"]
    freeze_snapshot_event_seq: int
    freeze_source_log_sha256: str
    contract_window_seconds: int
    host_prompt_budget: int
    adapter_prompt_budget: int
    transport_budget: int
    timeout_seconds: int
    file_sha256: tuple[tuple[str, str], ...]
    request_input_sha256: tuple[tuple[str, str], ...]
    execution_contract_revision: str = ""
    original_capability_receipt_digest: str = ""
    original_capability_receipt_json: bytes = field(default=b"", repr=False)
    required_capabilities: tuple[str, ...] = ()
    preparation_budget_seconds: int = 0
    lease_margin_seconds: int = 0
    timeout_origin_kind: str = ""

    @property
    def original_capability_receipt(self) -> dict[str, Any]:
        if not self.original_capability_receipt_json:
            return {}
        return json.loads(self.original_capability_receipt_json)

    @classmethod
    def from_verified_records(
        cls,
        *,
        policy_record: Mapping[str, Any],
        planned_record: Mapping[str, Any],
        binding_record: Mapping[str, Any],
        lease_record: Mapping[str, Any],
        child_instance_handle: str,
    ) -> "FrozenAttempt":
        """Detach exact identities from records already verified by canonical replay."""

        policy = policy_record["payload"]
        planned = planned_record["payload"]
        host = planned["governing_host"]
        scope = policy["governing_scope"]
        lease = lease_record["payload"]
        if (
            policy["contract_version"] != "dispatch.v2"
            or planned["policy_id"] != policy["policy_id"]
            or planned["policy_digest"] != policy["policy_digest"]
            or host["policy_digest"] != policy["policy_digest"]
            or host["selection_sha256"] != scope["selection_sha256"]
            or lease["run_id"] != planned["run_id"]
            or binding_record["payload"]["run_id"] != planned["run_id"]
        ):
            raise GoverningExecutionError("verified records do not describe one exact v2 attempt")
        files = tuple(
            sorted(
                (entry["path"], entry["text_sha256"])
                for entry in scope["selection"]["entries"]
                if "text_sha256" in entry
            )
        )
        rendering = host["rendering_inputs"]
        request = rendering["request"]
        request_inputs = [
            (f"request:{request['id']}:title", request["title_sha256"]),
            (f"request:{request['id']}:body", request["body_sha256"]),
        ]
        continuation = rendering["continuation"]
        if continuation is not None:
            for message in continuation["messages"]:
                request_inputs.extend(
                    [
                        (f"message:{message['id']}:label", message["label_sha256"]),
                        (f"message:{message['id']}:body", message["body_sha256"]),
                    ]
                )
        child_id = str(binding_record.get("entity_id") or binding_record["payload"].get("id") or "")
        authority = scope["adapter_authority"]
        budgets = scope["budgets"]
        execution_contract = host.get("execution_contract")
        if execution_contract is None:
            timeout_seconds = 0
            contract_revision = ""
            original_receipt_digest = ""
            required_capabilities: tuple[str, ...] = ()
            preparation_budget_seconds = 0
            lease_margin_seconds = 0
            timeout_origin_kind = ""
        else:
            timeout_seconds = execution_contract["effective_timeout_seconds"]
            contract_revision = execution_contract["revision_sha256"]
            original_receipt_digest = execution_contract[
                "original_capability_receipt_digest"
            ]
            required_capabilities = tuple(execution_contract["required_capabilities"])
            preparation_budget_seconds = execution_contract[
                "preparation_budget_seconds"
            ]
            lease_margin_seconds = execution_contract["lease_margin_seconds"]
            timeout_origin_kind = execution_contract["timeout_origin"]["kind"]
            created = _parse_utc(lease["created_utc"])
            planned_at = _parse_utc(planned["planned_utc"])
            plan_age = (planned_at - created).total_seconds()
            minimum_ttl = timeout_seconds + preparation_budget_seconds + lease_margin_seconds
            if (
                lease["ttl_seconds"] < minimum_ttl
                or plan_age < 0
                or plan_age > preparation_budget_seconds
                or lease["ttl_seconds"] - plan_age < timeout_seconds + lease_margin_seconds
            ):
                raise GoverningExecutionError("verified execution contract has invalid lease bounds")
        if (
            not child_id
            or not isinstance(child_instance_handle, str)
            or not child_instance_handle
            or authority["content_privacy_class"] not in {"project_private", "sensitive_private"}
            or authority["repository_scope"] != "project"
            or host["host_prompt_bytes"] > budgets["host_prompt_bytes"]
        ):
            raise GoverningExecutionError("verified attempt authority is invalid")
        return cls(
            run_id=str(planned["run_id"]),
            store_id=str(scope["store_id"]),
            session_uuid=str(planned["session_uuid"]),
            input_message_id=str(planned["input_message_id"]),
            policy_event_id=str(policy_record["event_id"]),
            planned_event_id=str(planned_record["event_id"]),
            policy_digest=str(policy["policy_digest"]),
            selection_sha256=str(scope["selection_sha256"]),
            host_prompt_sha256=str(host["host_prompt_sha256"]),
            host_prompt_bytes=int(host["host_prompt_bytes"]),
            lease_id=str(lease["lease_id"]),
            child_instance_id=child_id,
            child_instance_handle=child_instance_handle,
            freeze_check_point_utc=_parse_utc(scope["freeze_check_point_utc"]),
            capability_expires_utc=_parse_utc(planned["capability_receipt"]["valid_until_utc"]),
            driver_authority_sha256=str(authority["driver_authority_sha256"]),
            implementation_identity_sha256=str(authority["implementation_identity_sha256"]),
            runtime_profile_digest=str(authority["runtime_profile_digest"]),
            runtime_adapter_id=authority["runtime_adapter_id"],
            delivery_level=authority["delivery_level"],
            launcher=authority["launcher"],
            input_transport_contract=authority["input_transport_contract"],
            resumable=authority["resumable"],
            content_privacy_class=authority["content_privacy_class"],
            repository_scope=authority["repository_scope"],
            freeze_snapshot_event_seq=int(scope["freeze_snapshot"]["event_seq"]),
            freeze_source_log_sha256=str(scope["freeze_snapshot"]["source_log_sha256"]),
            contract_window_seconds=int(scope["contract_window_seconds"]),
            host_prompt_budget=int(budgets["host_prompt_bytes"]),
            adapter_prompt_budget=int(budgets["adapter_prompt_bytes"]),
            transport_budget=int(budgets["transport_bytes"]),
            timeout_seconds=timeout_seconds,
            file_sha256=files,
            request_input_sha256=tuple(sorted(request_inputs)),
            execution_contract_revision=contract_revision,
            original_capability_receipt_digest=original_receipt_digest,
            original_capability_receipt_json=json.dumps(
                planned["capability_receipt"], sort_keys=True, separators=(",", ":")
            ).encode("utf-8"),
            required_capabilities=required_capabilities,
            preparation_budget_seconds=preparation_budget_seconds,
            lease_margin_seconds=lease_margin_seconds,
            timeout_origin_kind=timeout_origin_kind,
        )


@dataclass(frozen=True)
class SubmissionResult:
    status: Literal["completed", "failed"]
    input_transport: Mapping[str, Any] | InputTransportObservation | Literal["unknown"]
    response_material: Any = field(default=None, repr=False, compare=False)
    error_class: str = "RuntimeFailure"


@dataclass(frozen=True)
class ClaimantFinalization:
    run_id: str
    claim_id: str
    occurred_utc: str
    governing_outcome: Mapping[str, Any]
    submission: SubmissionResult


@dataclass(frozen=True)
class ExecutionResult:
    status: Literal[
        "completed",
        "failed",
        "refused",
        "claimed_by_another",
        "in_progress",
        "terminal",
        "fenced",
        "outcome_unknown",
        "lock_unavailable",
        "invalid",
    ]
    claim_id: str | None = None
    refusal_code: str | None = None
    submitted: bool = False
    response_published: bool = False
    diagnostic: RecoveryDiagnostic | None = None


class ExecutionStore(Protocol):
    def lock(self) -> AbstractContextManager[None]: ...
    def read_verified_attempt(self, run_id: str) -> AttemptSnapshot: ...
    def append_started(self, payload: Mapping[str, Any]) -> None: ...
    def release_lease(self, payload: Mapping[str, Any]) -> None: ...
    def append_failed(self, payload: Mapping[str, Any]) -> None: ...
    def release_child(self, run_id: str, child_instance_id: str, outcome: str) -> None: ...
    def repair_terminal_suffix(self, run_id: str, terminal_event_id: str) -> None: ...
    def finalize_claimant(self, finalization: ClaimantFinalization) -> bool: ...


class Revalidator(Protocol):
    def revalidate(self, attempt: FrozenAttempt) -> RevalidationEvidence: ...
    def recheck_under_lock(self, attempt: FrozenAttempt) -> RevalidationEvidence: ...


Prepare = Callable[[FrozenAttempt], object]
Submit = Callable[[object, int], SubmissionResult]
Clock = Callable[[], datetime]
ClaimIdFactory = Callable[[], str]


_CLAIM_ID = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_REFUSALS = frozenset(
    {
        "stale",
        "stale_window",
        "unavailable",
        "incomplete",
        "over_limit",
        "capability_denied",
        "request_changed",
        "reconstruction_mismatch",
        "lease_insufficient",
        "contention",
        "interrupted",
    }
)


def _result(
    attempt: object,
    status: Literal[
        "completed", "failed", "refused", "claimed_by_another", "in_progress",
        "terminal", "fenced", "outcome_unknown", "lock_unavailable", "invalid",
    ],
    *,
    claim_id: str | None = None,
    refusal_code: str | None = None,
    submitted: bool = False,
    response_published: bool = False,
    terminal_phase: str | None = None,
    uncertainty_kind: UncertaintyKind | None = None,
    validated_run: bool = True,
) -> ExecutionResult:
    run_id = attempt.run_id if isinstance(attempt, FrozenAttempt) else ""
    return ExecutionResult(
        status,
        claim_id=claim_id,
        refusal_code=refusal_code,
        submitted=submitted,
        response_published=response_published,
        diagnostic=recovery_diagnostic(
            status,
            run_id=run_id,
            refusal_code=refusal_code,
            terminal_phase=terminal_phase,
            submitted=submitted,
            uncertainty_kind=uncertainty_kind,
            validated_run=validated_run,
        ),
    )


def _parse_utc(value: Any) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise GoverningExecutionError("verified record timestamp must be RFC3339 UTC")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise GoverningExecutionError("verified record timestamp is invalid") from exc
    return parsed.astimezone(timezone.utc)


def _utc_text(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise GoverningExecutionError("clock must return an aware UTC timestamp")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _frozen_attempt_valid(attempt: FrozenAttempt) -> bool:
    text_values = (
        attempt.run_id,
        attempt.store_id,
        attempt.session_uuid,
        attempt.input_message_id,
        attempt.policy_event_id,
        attempt.planned_event_id,
        attempt.lease_id,
        attempt.child_instance_id,
        attempt.child_instance_handle,
    )
    hashes = (
        attempt.policy_digest,
        attempt.selection_sha256,
        attempt.host_prompt_sha256,
        attempt.driver_authority_sha256,
        attempt.implementation_identity_sha256,
        attempt.runtime_profile_digest,
        attempt.freeze_source_log_sha256,
    )
    ints = (
        attempt.host_prompt_bytes,
        attempt.freeze_snapshot_event_seq,
        attempt.contract_window_seconds,
        attempt.host_prompt_budget,
        attempt.adapter_prompt_budget,
        attempt.transport_budget,
        attempt.timeout_seconds,
        attempt.preparation_budget_seconds,
        attempt.lease_margin_seconds,
    )
    return (
        all(isinstance(value, str) and value for value in text_values)
        and all(isinstance(value, str) and _SHA256.fullmatch(value) for value in hashes)
        and all(not isinstance(value, bool) and isinstance(value, int) for value in ints)
        and 1 <= attempt.host_prompt_bytes <= attempt.host_prompt_budget <= 196608
        and 0 <= attempt.freeze_snapshot_event_seq
        and 1 <= attempt.contract_window_seconds <= 300
        and 1 <= attempt.adapter_prompt_budget <= 204800
        and 1 <= attempt.transport_budget <= 1048576
        and 1 <= attempt.timeout_seconds <= 21600
        and attempt.preparation_budget_seconds == 300
        and attempt.lease_margin_seconds == 60
        and attempt.timeout_origin_kind in {"explicit_request", "surface_default"}
        and _SHA256.fullmatch(attempt.execution_contract_revision) is not None
        and _SHA256.fullmatch(attempt.original_capability_receipt_digest) is not None
        and attempt.original_capability_receipt.get("receipt_digest")
        == attempt.original_capability_receipt_digest
        and tuple(sorted(attempt.required_capabilities)) == attempt.required_capabilities
        and attempt.runtime_adapter_id == "codex-cli"
        and attempt.delivery_level == "host_input_only"
        and attempt.launcher == "pty_stdout_pipe_stdin"
        and attempt.input_transport_contract == "agent-mesh.launch-input-transport.v1"
        and attempt.resumable is False
        and attempt.content_privacy_class in {"project_private", "sensitive_private"}
        and attempt.repository_scope == "project"
        and attempt.freeze_check_point_utc.tzinfo is not None
        and attempt.freeze_check_point_utc.utcoffset() is not None
        and attempt.capability_expires_utc.tzinfo is not None
        and attempt.capability_expires_utc.utcoffset() is not None
    )


def _identity_matches(attempt: FrozenAttempt, snapshot: AttemptSnapshot) -> bool:
    return (
        snapshot.run_id == attempt.run_id
        and snapshot.policy_event_id == attempt.policy_event_id
        and snapshot.planned_event_id == attempt.planned_event_id
        and snapshot.policy_digest == attempt.policy_digest
        and snapshot.selection_sha256 == attempt.selection_sha256
        and snapshot.host_prompt_sha256 == attempt.host_prompt_sha256
    )


def _snapshot_event_seq(snapshot: AttemptSnapshot) -> int:
    value = snapshot.verified_event_seq
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise GoverningExecutionError("verified snapshot head event sequence is required")
    return value


def _exact_open_resources(attempt: FrozenAttempt, snapshot: AttemptSnapshot) -> bool:
    return (
        snapshot.lease is not None
        and snapshot.lease.lease_id == attempt.lease_id
        and snapshot.lease.open
        and snapshot.child is not None
        and snapshot.child.instance_id == attempt.child_instance_id
        and snapshot.child.active
        and snapshot.child.released_event_id is None
    )


def _observations_match(
    expected: tuple[tuple[str, str], ...], observed: tuple[DigestObservation, ...]
) -> bool:
    return tuple(sorted(expected)) == tuple(
        sorted((item.key, item.expected_sha256) for item in observed)
    ) and all(item.expected_sha256 == item.observed_sha256 for item in observed)


def _evidence_matches(attempt: FrozenAttempt, evidence: RevalidationEvidence) -> bool:
    if evidence.implementation_identity_sha256 != attempt.implementation_identity_sha256:
        raise GovernedEntryDenied("capability_denied")
    return (
        evidence.selection_sha256 == attempt.selection_sha256
        and evidence.capability_expires_utc <= attempt.capability_expires_utc
        and evidence.driver_authority_sha256 == attempt.driver_authority_sha256
        and evidence.runtime_profile_digest == attempt.runtime_profile_digest
        and _observations_match(attempt.file_sha256, evidence.files)
        and _observations_match(attempt.request_input_sha256, evidence.request_inputs)
    )


def _discard_capability_proof(evidence: RevalidationEvidence | None) -> None:
    from agent_mesh.dispatch.governing_authority import (
        discard_capability_revalidation_proof,
    )

    discard_capability_revalidation_proof(
        evidence.capability_proof if isinstance(evidence, RevalidationEvidence) else None
    )


def _dependency_changed(
    attempt: FrozenAttempt,
    snapshot: AttemptSnapshot,
    after_event_seq: int,
) -> bool:
    message_ids = {
        key.split(":", 2)[1]
        for key, _digest in attempt.request_input_sha256
        if key.startswith("message:") and key.count(":") >= 2
    }
    message_ids.add(attempt.input_message_id)
    return any(
        event.event_seq > after_event_seq
        and (event.kind.startswith("decision_") or event.entity_id in message_ids)
        for event in snapshot.dependency_events
    )


def _validate_prepared(
    attempt: FrozenAttempt, prepared: object
) -> PreparedSubmission | PreparedLaunch:
    from agent_mesh.dispatch.governing_launch import (
        PreparedLaunch,
        _validated_prepared_facts,
    )

    if type(prepared) not in {PreparedSubmission, PreparedLaunch}:
        raise PreparationRefusal("reconstruction_mismatch")
    if type(prepared) is PreparedLaunch:
        facts = _validated_prepared_facts(prepared)
        adapter_prepared = {
            key: facts[key]
            for key in (
                "adapter_prompt_sha256",
                "adapter_prompt_bytes",
                "transport_sha256",
                "transport_bytes",
            )
        }
    else:
        if TYPE_CHECKING:
            # The exact-type whitelist and preceding branch establish this type.
            assert isinstance(prepared, PreparedSubmission)
        facts = {
            "host_prompt_sha256": prepared.host_prompt_sha256,
            "host_prompt_bytes": prepared.host_prompt_bytes,
            "adapter_prompt_sha256": prepared.adapter_prompt_sha256,
            "adapter_prompt_bytes": prepared.adapter_prompt_bytes,
            "transport_sha256": prepared.transport_sha256,
            "transport_bytes": prepared.transport_bytes,
        }
        adapter_prepared = prepared.adapter_prepared
    if TYPE_CHECKING:
        # Both constructors and the registry-backed launch reader return ints.
        assert isinstance(facts["host_prompt_bytes"], int)
        assert isinstance(facts["adapter_prompt_bytes"], int)
        assert isinstance(facts["transport_bytes"], int)
    if (
        facts["host_prompt_sha256"] != attempt.host_prompt_sha256
        or facts["host_prompt_bytes"] != attempt.host_prompt_bytes
        or facts["host_prompt_bytes"] > attempt.host_prompt_budget
        or facts["adapter_prompt_bytes"] > attempt.adapter_prompt_budget
        or facts["transport_bytes"] > attempt.transport_budget
        or adapter_prepared
        != {
            "adapter_prompt_sha256": facts["adapter_prompt_sha256"],
            "adapter_prompt_bytes": facts["adapter_prompt_bytes"],
            "transport_sha256": facts["transport_sha256"],
            "transport_bytes": facts["transport_bytes"],
        }
    ):
        raise PreparationRefusal("reconstruction_mismatch")
    return prepared


def _adapter_prepared_facts(prepared: object) -> Mapping[str, str | int]:
    from agent_mesh.dispatch.governing_launch import PreparedLaunch, _validated_prepared_facts

    if type(prepared) is PreparedLaunch:
        facts = _validated_prepared_facts(prepared)
        return {
            key: facts[key]
            for key in (
                "adapter_prompt_sha256",
                "adapter_prompt_bytes",
                "transport_sha256",
                "transport_bytes",
            )
        }
    assert type(prepared) is PreparedSubmission
    return prepared.adapter_prepared


def _discard_prepared(prepared: object | None) -> None:
    from agent_mesh.dispatch.governing_launch import (
        GoverningLaunchError,
        PreparedLaunch,
        discard_prepared_launch,
    )

    if type(prepared) is PreparedLaunch:
        try:
            discard_prepared_launch(prepared)
        except GoverningLaunchError:
            # The registry token is already burned. Cleanup deletes only the
            # exact reserved inode and deliberately refuses replacements.
            pass


def _burn_claimed_prepared(prepared: object | None) -> None:
    from agent_mesh.dispatch.governing_launch import (
        GoverningLaunchError,
        PreparedLaunch,
        _abandon_claimed_launch,
    )

    if type(prepared) is PreparedLaunch:
        try:
            _abandon_claimed_launch(prepared)
        except GoverningLaunchError:
            pass


def _transport_evidence(
    value: Mapping[str, Any] | InputTransportObservation | Literal["unknown"],
    prepared: PreparedSubmission | PreparedLaunch,
) -> Mapping[str, Any] | Literal["unknown"]:
    if value == "unknown":
        return "unknown"
    raw: Mapping[str, Any]
    if isinstance(value, InputTransportObservation):
        raw = value.as_dict()
    elif isinstance(value, Mapping):
        raw = value
    else:
        raise GoverningExecutionError("submission transport evidence is invalid")
    expected_keys = {
        "attempted_sha256",
        "attempted_bytes",
        "written_bytes",
        "write_calls",
        "closed_ok",
        "failure",
    }
    if set(raw) != expected_keys:
        raise GoverningExecutionError("submission transport evidence is not closed")
    attempted = raw["attempted_bytes"]
    written = raw["written_bytes"]
    calls = raw["write_calls"]
    failure = raw["failure"]
    if (
        raw["attempted_sha256"] != prepared.transport_sha256
        or isinstance(attempted, bool)
        or not isinstance(attempted, int)
        or attempted != prepared.transport_bytes
        or isinstance(written, bool)
        or not isinstance(written, int)
        or written < 0
        or written > attempted
        or isinstance(calls, bool)
        or not isinstance(calls, int)
        or calls < 0
        or calls > attempted + 1
        or type(raw["closed_ok"]) is not bool
        or failure
        not in {
            "none",
            "partial_write",
            "broken_pipe",
            "write_error",
            "child_exited_before_complete",
            "timeout",
            "close_error",
        }
        or (failure == "none" and (written != attempted or not raw["closed_ok"]))
        or (written > 0 and calls == 0)
    ):
        raise GoverningExecutionError("submission transport evidence does not match prepared bytes")
    return dict(raw)


def _before_boundary_outcome(
    attempt: FrozenAttempt,
    *,
    code: str,
    resource: str | None,
    changed_count: int | None,
) -> dict[str, Any]:
    outcome: dict[str, Any] = {
        "policy_digest": attempt.policy_digest,
        "selection_sha256": attempt.selection_sha256,
        "host_prompt_sha256": attempt.host_prompt_sha256,
        "phase": "before_boundary",
        "closed_by": "refusal",
        "refusal_code": code,
    }
    if code == "over_limit":
        outcome["resource"] = resource
    if code == "stale":
        outcome["changed_count"] = changed_count
    return outcome


def _normalize_refusal(
    code: str, resource: str | None, changed_count: int | None
) -> tuple[str, str | None, int | None]:
    if code not in _REFUSALS:
        return "interrupted", None, None
    if code == "over_limit" and resource not in {
        "host_prompt",
        "adapter_prompt",
        "transport",
        "selection",
    }:
        return "interrupted", None, None
    if code == "stale" and (
        isinstance(changed_count, bool)
        or not isinstance(changed_count, int)
        or not 0 <= changed_count <= 128
    ):
        return "interrupted", None, None
    return code, resource, changed_count


def _guarded_refusal(
    store: ExecutionStore,
    attempt: FrozenAttempt,
    *,
    code: str,
    now: datetime,
    resource: str | None = None,
    changed_count: int | None = None,
) -> ExecutionResult:
    code, resource, changed_count = _normalize_refusal(code, resource, changed_count)
    # Build the exact closed evidence before mutating any durable resource.
    outcome = _before_boundary_outcome(
        attempt, code=code, resource=resource, changed_count=changed_count
    )
    cleanup_attempted = False
    try:
        with store.lock():
            snapshot = store.read_verified_attempt(attempt.run_id)
            if not _identity_matches(attempt, snapshot):
                return _result(attempt, "invalid", validated_run=False)
            # The boundary wins over every ordinary cleanup, even if a terminal
            # was subsequently appended by cancel or expiry.
            if snapshot.claim is not None:
                return _result(
                    attempt, "claimed_by_another", claim_id=snapshot.claim.claim_id
                )
            if snapshot.terminal is not None:
                cleanup_attempted = True
                store.repair_terminal_suffix(attempt.run_id, snapshot.terminal.event_id)
                return _result(
                    attempt, "terminal", terminal_phase=snapshot.terminal.phase
                )
            lease = snapshot.lease
            child = snapshot.child
            if (
                lease is not None
                and lease.lease_id == attempt.lease_id
                and not lease.open
                and lease.release_reason == "failed"
                and lease.release_event_id is not None
                and child is not None
                and child.instance_id == attempt.child_instance_id
                and child.active
            ):
                code = "interrupted"
                outcome = _before_boundary_outcome(
                    attempt, code=code, resource=None, changed_count=None
                )
            elif not _exact_open_resources(attempt, snapshot):
                return _result(attempt, "invalid", validated_run=False)
            else:
                cleanup_attempted = True
                store.release_lease(
                    {
                        "run_id": attempt.run_id,
                        "lease_id": attempt.lease_id,
                        "reason": "failed",
                        "released_utc": _utc_text(now),
                    }
                )
            cleanup_attempted = True
            store.append_failed(
                {
                    "run_id": attempt.run_id,
                    "error_class": "GoverningRefusal",
                    "failed_utc": _utc_text(now),
                    "governing_outcome": outcome,
                }
            )
            cleanup_attempted = True
            store.release_child(attempt.run_id, attempt.child_instance_id, "failed")
    except GovernedEntryDenied:
        raise
    except LockUnavailable:
        if cleanup_attempted:
            return _result(
                attempt, "outcome_unknown", uncertainty_kind="cleanup"
            )
        return _result(attempt, "lock_unavailable")
    except Exception:
        if cleanup_attempted:
            return _result(
                attempt, "outcome_unknown", uncertainty_kind="cleanup"
            )
        raise
    return _result(attempt, "refused", refusal_code=code)


def _initial_state(store: ExecutionStore, attempt: FrozenAttempt) -> ExecutionResult | None:
    with store.lock():
        snapshot = store.read_verified_attempt(attempt.run_id)
        if not _identity_matches(attempt, snapshot):
            return _result(attempt, "invalid", validated_run=False)
        if snapshot.claim is not None and snapshot.terminal is None:
            return _result(attempt, "in_progress", claim_id=snapshot.claim.claim_id)
        if snapshot.terminal is not None:
            try:
                store.repair_terminal_suffix(attempt.run_id, snapshot.terminal.event_id)
            except GovernedEntryDenied:
                raise
            except Exception:
                return _result(
                    attempt, "outcome_unknown", uncertainty_kind="cleanup"
                )
            return _result(attempt, "terminal", terminal_phase=snapshot.terminal.phase)
        if snapshot.lease is not None and not snapshot.lease.open:
            # Only the exact released/failed prefix may be repaired here.
            if (
                snapshot.lease.lease_id == attempt.lease_id
                and snapshot.lease.release_reason == "failed"
                and snapshot.lease.release_event_id is not None
            ):
                return None
            return _result(attempt, "invalid", validated_run=False)
        if not _exact_open_resources(attempt, snapshot):
            return _result(attempt, "invalid", validated_run=False)
    return None


def execute_governing_attempt(
    attempt: FrozenAttempt,
    *,
    store: ExecutionStore,
    revalidator: Revalidator,
    prepare: Prepare,
    submit: Submit,
    clock: Clock,
    claim_id_factory: ClaimIdFactory,
    max_preparations: int = 3,
) -> ExecutionResult:
    """Run one offline v2 attempt through its exclusive submission boundary."""

    if max_preparations != 3:
        raise GoverningExecutionError("D034 requires exactly three preparation rounds")
    if not isinstance(attempt, FrozenAttempt) or not _frozen_attempt_valid(attempt):
        return _result(attempt, "invalid", validated_run=False)
    try:
        initial = _initial_state(store, attempt)
    except LockUnavailable:
        return _result(attempt, "lock_unavailable", validated_run=False)
    if initial is not None:
        return initial
    # A released/no-terminal crash prefix is repair-only and must never prepare.
    try:
        with store.lock():
            prefix = store.read_verified_attempt(attempt.run_id)
    except LockUnavailable:
        return _result(attempt, "lock_unavailable")
    if prefix.lease is not None and not prefix.lease.open:
        return _guarded_refusal(store, attempt, code="interrupted", now=clock())

    claim_id = claim_id_factory()
    if not isinstance(claim_id, str) or _CLAIM_ID.fullmatch(claim_id) is None:
        raise GoverningExecutionError("claim_id_factory returned an invalid claim ID")

    prepared: object | None = None
    claim_payload: dict[str, Any] | None = None
    claim_attempted = False
    for round_number in range(1, max_preparations + 1):
        evidence: RevalidationEvidence | None = None
        capability_proof: dict[str, Any] | None = None
        fresh_receipt: dict[str, Any] | None = None
        cleanup_attempted = False
        try:
            evidence = revalidator.revalidate(attempt)
            if not _evidence_matches(attempt, evidence):
                raise PreparationRefusal("reconstruction_mismatch")
            prepared = prepare(attempt)
            prepared = _validate_prepared(attempt, prepared)
        except PreparationRefusal as exc:
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            return _guarded_refusal(
                store,
                attempt,
                code=exc.code,
                resource=exc.resource,
                changed_count=exc.changed_count,
                now=clock(),
            )
        except GovernedEntryDenied:
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            raise
        except Exception:
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            return _guarded_refusal(store, attempt, code="unavailable", now=clock())
        try:
            with store.lock():
                snapshot = store.read_verified_attempt(attempt.run_id)
                if not _identity_matches(attempt, snapshot):
                    _discard_prepared(prepared)
                    prepared = None
                    _discard_capability_proof(evidence)
                    return _result(attempt, "invalid", validated_run=False)
                if snapshot.claim is not None:
                    _discard_prepared(prepared)
                    prepared = None
                    _discard_capability_proof(evidence)
                    return _result(
                        attempt, "claimed_by_another", claim_id=snapshot.claim.claim_id
                    )
                if snapshot.terminal is not None:
                    _discard_prepared(prepared)
                    prepared = None
                    _discard_capability_proof(evidence)
                    cleanup_attempted = True
                    store.repair_terminal_suffix(attempt.run_id, snapshot.terminal.event_id)
                    return _result(
                        attempt, "terminal", terminal_phase=snapshot.terminal.phase
                    )
                now = clock()
                if not _exact_open_resources(attempt, snapshot):
                    refusal = "lease_insufficient"
                else:
                    assert snapshot.lease is not None
                    elapsed = (now - snapshot.lease.created_utc).total_seconds()
                    remaining = snapshot.lease.ttl_seconds - elapsed
                    age = elapsed
                    contract_age = (now - attempt.freeze_check_point_utc).total_seconds()
                    minimum_ttl = (
                        attempt.timeout_seconds
                        + attempt.preparation_budget_seconds
                        + attempt.lease_margin_seconds
                    )
                    if (
                        elapsed < 0
                        or snapshot.lease.ttl_seconds < minimum_ttl
                        or remaining < attempt.timeout_seconds + attempt.lease_margin_seconds
                    ):
                        refusal = "lease_insufficient"
                    elif now >= attempt.capability_expires_utc:
                        refusal = "capability_denied"
                    elif age > attempt.preparation_budget_seconds or not (
                        0 <= contract_age <= attempt.contract_window_seconds
                    ):
                        refusal = "stale_window"
                    else:
                        locked_evidence = revalidator.recheck_under_lock(attempt)
                        snapshot_event_seq = _snapshot_event_seq(snapshot)
                        # Revalidation can take time. The authoritative claim
                        # clock is sampled afterward while the lock is held.
                        now = clock()
                        elapsed = (now - snapshot.lease.created_utc).total_seconds()
                        remaining = snapshot.lease.ttl_seconds - elapsed
                        age = elapsed
                        contract_age = (now - attempt.freeze_check_point_utc).total_seconds()
                        if (
                            not _evidence_matches(attempt, locked_evidence)
                            or locked_evidence.snapshot_event_seq != snapshot_event_seq
                            or locked_evidence.snapshot_event_seq
                            < attempt.freeze_snapshot_event_seq
                        ):
                            refusal = "reconstruction_mismatch"
                        elif (
                            elapsed < 0
                            or snapshot.lease.ttl_seconds < minimum_ttl
                            or remaining
                            < attempt.timeout_seconds + attempt.lease_margin_seconds
                        ):
                            refusal = "lease_insufficient"
                        elif age > attempt.preparation_budget_seconds or not (
                            0 <= contract_age <= attempt.contract_window_seconds
                        ):
                            refusal = "stale_window"
                        else:
                            from agent_mesh.dispatch.governing_authority import (
                                consume_capability_revalidation_proof,
                            )

                            try:
                                capability_proof = consume_capability_revalidation_proof(
                                    evidence.capability_proof,
                                    attempt,
                                    round_number=round_number,
                                )
                            except PreparationRefusal:
                                refusal = "capability_denied"
                            else:
                                effective_expiry = _parse_utc(
                                    capability_proof["effective_valid_until_utc"]
                                )
                                fresh_receipt = capability_proof["fresh_receipt"]
                                if effective_expiry != evidence.capability_expires_utc:
                                    refusal = "capability_denied"
                                elif _dependency_changed(
                                    attempt, snapshot, evidence.snapshot_event_seq
                                ):
                                    refusal = "retry"
                                else:
                                    # Time is authoritative only after every expensive
                                    # validation and one-use proof consumption.
                                    now = clock()
                                    elapsed = (now - snapshot.lease.created_utc).total_seconds()
                                    remaining = snapshot.lease.ttl_seconds - elapsed
                                    age = elapsed
                                    contract_age = (
                                        now - attempt.freeze_check_point_utc
                                    ).total_seconds()
                                    if (
                                        elapsed < 0
                                        or remaining
                                        < attempt.timeout_seconds
                                        + attempt.lease_margin_seconds
                                    ):
                                        refusal = "lease_insufficient"
                                    elif age > attempt.preparation_budget_seconds or not (
                                        0 <= contract_age <= attempt.contract_window_seconds
                                    ):
                                        refusal = "stale_window"
                                    elif now >= effective_expiry:
                                        refusal = "capability_denied"
                                    else:
                                        refusal = ""
                        if refusal == "capability_denied":
                            pass
                        elif refusal == "retry":
                            pass
                        elif refusal:
                            pass
                        else:
                            # Variables are established only by the successful proof branch.
                            assert capability_proof is not None
                            assert fresh_receipt is not None
                if refusal == "retry":
                    pass
                elif refusal:
                    # Cleanup must re-read under its own single critical section.
                    pass
                else:
                    assert prepared is not None and snapshot.lease is not None
                    if TYPE_CHECKING:
                        # Empty refusal is reachable only after the existing
                        # successful-proof branch asserted this same invariant.
                        assert fresh_receipt is not None
                    claimed_utc = _utc_text(now)
                    claim_payload = {
                        "run_id": attempt.run_id,
                        "session_uuid": attempt.session_uuid,
                        "started_utc": claimed_utc,
                        "governing_claim": {
                            "claim_id": claim_id,
                            "lease_id": attempt.lease_id,
                            "policy_digest": attempt.policy_digest,
                            "selection_sha256": attempt.selection_sha256,
                            "host_prompt_sha256": attempt.host_prompt_sha256,
                            "claimed_utc": claimed_utc,
                            "claim_check": {
                                "snapshot_event_seq": locked_evidence.snapshot_event_seq,
                                "selection_sha256_observed": locked_evidence.selection_sha256,
                                "contract_age_seconds": int(
                                    contract_age
                                ),
                                "capability_expires_utc": _utc_text(
                                    effective_expiry
                                ),
                                "lease_remaining_seconds": int(remaining),
                                "execution_contract_revision": attempt.execution_contract_revision,
                                "original_receipt_digest": attempt.original_capability_receipt_digest,
                                "fresh_receipt_digest": fresh_receipt["receipt_digest"],
                                "fresh_observed_utc": fresh_receipt["observed_utc"],
                                "effective_capability_expires_utc": _utc_text(effective_expiry),
                            },
                            "adapter_prepared": dict(_adapter_prepared_facts(prepared)),
                        },
                    }
                    # Crossing into the store port is itself the uncertainty
                    # boundary: an exception may arrive after durable append.
                    claim_attempted = True
                    store.append_started(claim_payload)
                    break
        except LockUnavailable:
            if claim_attempted:
                _burn_claimed_prepared(prepared)
                return _result(attempt, "outcome_unknown", claim_id=claim_id)
            if cleanup_attempted:
                _discard_prepared(prepared)
                prepared = None
                return _result(
                    attempt, "outcome_unknown", uncertainty_kind="cleanup"
                )
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            return _result(attempt, "lock_unavailable")
        except GovernedEntryDenied:
            if claim_attempted:
                _burn_claimed_prepared(prepared)
                raise
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            raise
        except Exception:
            if claim_attempted:
                _burn_claimed_prepared(prepared)
                return _result(attempt, "outcome_unknown", claim_id=claim_id)
            if cleanup_attempted:
                _discard_prepared(prepared)
                prepared = None
                return _result(
                    attempt, "outcome_unknown", uncertainty_kind="cleanup"
                )
            _discard_prepared(prepared)
            prepared = None
            _discard_capability_proof(evidence)
            return _guarded_refusal(store, attempt, code="unavailable", now=clock())
        _discard_capability_proof(evidence)
        if refusal == "retry":
            _discard_prepared(prepared)
            prepared = None
            if round_number == max_preparations:
                return _guarded_refusal(store, attempt, code="contention", now=clock())
            continue
        if refusal:
            _discard_prepared(prepared)
            prepared = None
            return _guarded_refusal(store, attempt, code=refusal, now=clock())

    if prepared is None or claim_payload is None:
        raise GoverningExecutionError("claim loop ended without a claim")
    try:
        submission = submit(prepared, attempt.timeout_seconds)
        if (
            not isinstance(submission, SubmissionResult)
            or submission.status not in {"completed", "failed"}
            or not isinstance(submission.error_class, str)
            or not submission.error_class
        ):
            raise GoverningExecutionError("submit returned an invalid result")
        if TYPE_CHECKING:
            # Every successful claim used _validate_prepared; cleanup paths
            # either return or replace this value with None and cannot submit.
            assert isinstance(prepared, (PreparedSubmission, PreparedLaunch))
        transport = _transport_evidence(submission.input_transport, prepared)
    except GovernedEntryDenied:
        _burn_claimed_prepared(prepared)
        raise
    except Exception:
        _burn_claimed_prepared(prepared)
        # The claim is durable and input may have been written. Only cancel or
        # expiry may close an outcome whose submission result is unavailable.
        return _result(
            attempt, "outcome_unknown", claim_id=claim_id, submitted=True
        )
    try:
        with store.lock():
            snapshot = store.read_verified_attempt(attempt.run_id)
            current = (
                _identity_matches(attempt, snapshot)
                and snapshot.claim is not None
                and snapshot.claim.claim_id == claim_id
                and snapshot.terminal is None
                and _exact_open_resources(attempt, snapshot)
            )
            if not current:
                return _result(attempt, "fenced", claim_id=claim_id, submitted=True)
            outcome = {
                "policy_digest": attempt.policy_digest,
                "selection_sha256": attempt.selection_sha256,
                "host_prompt_sha256": attempt.host_prompt_sha256,
                "phase": "after_boundary",
                "closed_by": "claimant",
                "claim_id": claim_id,
                "input_transport": transport,
            }
            published = store.finalize_claimant(
                ClaimantFinalization(
                    run_id=attempt.run_id,
                    claim_id=claim_id,
                    occurred_utc=_utc_text(clock()),
                    governing_outcome=outcome,
                    submission=submission,
                )
            )
            if type(published) is not bool:
                raise GoverningExecutionError("finalizer returned an invalid publication result")
    except GovernedEntryDenied:
        raise
    except Exception:
        return _result(
            attempt, "outcome_unknown", claim_id=claim_id, submitted=True
        )
    return _result(
        attempt,
        submission.status,
        claim_id=claim_id,
        submitted=True,
        response_published=bool(published and submission.status == "completed"),
    )
