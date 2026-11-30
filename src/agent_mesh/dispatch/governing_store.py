"""Read-only canonical store binding for the offline D034 coordinator.

This adapter deliberately has no writer injection point. It owns the repository
mail lock while deriving attempts from a bounded, hash-chain-verified replay;
every mutation method required by ``ExecutionStore`` fails explicitly.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import time
from typing import Any, Iterator

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.dispatch_schema import DispatchSchemaError
from agent_mesh.core.governing_delivery_schema import (
    GoverningDeliveryError,
    read_governing_delivery,
)
from agent_mesh.core.lock import (
    LockHandle,
    MeshLockError,
    acquire,
    is_active_lock_handle,
)
from agent_mesh.dispatch.governing_execution import (
    AttemptSnapshot,
    ChildBindingState,
    ClaimState,
    DependencyEvent,
    FrozenAttempt,
    GoverningExecutionError,
    LeaseState,
    LockUnavailable,
    TerminalState,
)
from agent_mesh.store.read_model import ReadModelUnavailable, open_read_model


DEFAULT_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_EVENTS = 50_000
MAX_READ_SECONDS = 60.0
MAX_LOCK_RETRIES = 1_200
MAX_LOCK_RETRY_MS = 1_000
MAX_LOCK_WAIT_MS = 60_000


class GoverningStoreError(GoverningExecutionError):
    """Canonical evidence cannot establish one exact governed attempt."""


class GoverningWriterDisabled(GoverningStoreError):
    """This binding intentionally has no canonical mutation capability."""


class CanonicalGoverningStore:
    """Bind offline execution reads to the canonical lock and verified replay."""

    def __init__(
        self,
        config: AgentMeshConfig,
        *,
        lock_retries: int = 200,
        lock_retry_ms: int = 50,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_events: int = DEFAULT_MAX_EVENTS,
        read_timeout_seconds: float = 10.0,
    ) -> None:
        if not isinstance(config, AgentMeshConfig):
            raise TypeError("config must be AgentMeshConfig")
        self._bounded_int("lock_retries", lock_retries, maximum=MAX_LOCK_RETRIES)
        self._bounded_int("lock_retry_ms", lock_retry_ms, maximum=MAX_LOCK_RETRY_MS)
        if (lock_retries + 1) * lock_retry_ms > MAX_LOCK_WAIT_MS:
            raise ValueError(
                f"combined lock acquisition budget must not exceed {MAX_LOCK_WAIT_MS} ms"
            )
        self._bounded_int("max_bytes", max_bytes, maximum=DEFAULT_MAX_BYTES, minimum=1)
        self._bounded_int("max_events", max_events, maximum=DEFAULT_MAX_EVENTS, minimum=1)
        if (
            isinstance(read_timeout_seconds, bool)
            or not isinstance(read_timeout_seconds, (int, float))
            or not 0 < read_timeout_seconds <= MAX_READ_SECONDS
        ):
            raise ValueError(f"read_timeout_seconds must be in (0, {MAX_READ_SECONDS}]")
        self.config = config
        self.lock_retries = lock_retries
        self.lock_retry_ms = lock_retry_ms
        self.max_bytes = max_bytes
        self.max_events = max_events
        self.read_timeout_seconds = float(read_timeout_seconds)
        self._lock_handle: LockHandle | None = None

    @staticmethod
    def _bounded_int(name: str, value: object, *, maximum: int, minimum: int = 0) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")

    @property
    def lock_path(self):
        return self.config.agent_dir / ".mail-lock"

    @contextmanager
    def lock(self) -> Iterator[None]:
        if self._lock_handle is not None:
            raise LockUnavailable("canonical governing store lock is not reentrant")
        try:
            handle = acquire(
                self.lock_path,
                retries=self.lock_retries,
                retry_ms=self.lock_retry_ms,
            )
        except MeshLockError as exc:
            raise LockUnavailable("canonical governing store lock is unavailable") from exc
        self._lock_handle = handle
        try:
            yield
        finally:
            self._lock_handle = None
            handle.release()

    def assert_lock_held(self) -> None:
        handle = self._lock_handle
        if handle is None or not is_active_lock_handle(handle, self.lock_path):
            raise LockUnavailable("canonical governing store lock is not held by this thread")

    def _deadline(self) -> float:
        return time.monotonic() + self.read_timeout_seconds

    @contextmanager
    def _verified_snapshot(self):
        self.assert_lock_held()
        try:
            with open_read_model(
                self.config,
                max_bytes=self.max_bytes,
                max_events=self.max_events,
                deadline_monotonic=self._deadline(),
            ) as snapshot:
                read_governing_delivery(
                    snapshot.records,
                    store_id=self.config.store_id,
                    max_events=self.max_events,
                    max_bytes=self.max_bytes,
                )
                yield snapshot
        except (ReadModelUnavailable, GoverningDeliveryError, DispatchSchemaError) as exc:
            raise GoverningStoreError(f"canonical governing snapshot unavailable: {exc}") from exc

    @staticmethod
    def _record_for_run(records, kind: str, run_id: str) -> list[dict[str, Any]]:
        return [
            record
            for record in records
            if record.get("kind") == kind
            and isinstance(record.get("payload"), dict)
            and record["payload"].get("run_id") == run_id
        ]

    @staticmethod
    def _exactly_one(records, *, description: str) -> dict[str, Any]:
        if len(records) != 1:
            raise GoverningStoreError(f"expected exactly one {description}, found {len(records)}")
        return records[0]

    def _attempt_records(self, records, run_id: str, *, conn=None):
        plan = self._exactly_one(
            self._record_for_run(records, "dispatch_run_planned", run_id),
            description=f"plan for run {run_id}",
        )
        policy_id = str(plan["payload"].get("policy_id") or "")
        policies = [
            record
            for record in records
            if record.get("kind") == "dispatch_policy_frozen"
            and record.get("entity_id") == policy_id
            and isinstance(record.get("payload"), dict)
            and record["payload"].get("policy_id") == policy_id
        ]
        policy = self._exactly_one(policies, description=f"policy {policy_id}")
        if policy["payload"].get("contract_version") != "dispatch.v2":
            raise GoverningStoreError(f"run {run_id} is not governed by dispatch.v2")
        binding = self._exactly_one(
            self._record_for_run(records, "agent_instance_launch_bound", run_id),
            description=f"child binding for run {run_id}",
        )
        lease = self._exactly_one(
            self._record_for_run(records, "dispatch_lease_acquired", run_id),
            description=f"lease for run {run_id}",
        )
        if conn is not None:
            run_row = conn.execute(
                "SELECT policy_id FROM dispatch_runs WHERE run_id=?", (run_id,)
            ).fetchone()
            policy_row = conn.execute(
                "SELECT contract_version, policy_digest, event_seq FROM dispatch_policies "
                "WHERE policy_id=?",
                (policy_id,),
            ).fetchone()
            lease_row = conn.execute(
                "SELECT lease_id, status FROM dispatch_leases WHERE run_id=?", (run_id,)
            ).fetchall()
            launch_row = conn.execute(
                "SELECT instance_id, bound_event_seq FROM agent_instance_launch_runs "
                "WHERE run_id=?",
                (run_id,),
            ).fetchone()
            child_row = conn.execute(
                "SELECT status FROM agent_instances WHERE id=?", (binding["entity_id"],)
            ).fetchone()
            if (
                run_row is None
                or str(run_row["policy_id"] or "") != policy_id
                or policy_row is None
                or str(policy_row["contract_version"]) != "dispatch.v2"
                or str(policy_row["policy_digest"]) != policy["payload"]["policy_digest"]
                or int(policy_row["event_seq"]) != int(policy["event_seq"])
                or len(lease_row) != 1
                or str(lease_row[0]["lease_id"]) != lease["payload"]["lease_id"]
                or launch_row is None
                or str(launch_row["instance_id"]) != str(binding["entity_id"])
                or int(launch_row["bound_event_seq"]) != int(binding["event_seq"])
                or child_row is None
            ):
                raise GoverningStoreError(
                    f"canonical projection does not preserve exact identities for run {run_id}"
                )
        return policy, plan, binding, lease

    def execution_context(self, run_id: str):
        """Detach canonical records without inventing a timeout or capability proof."""
        from agent_mesh.dispatch.governing_context import _context_from_verified_snapshot

        self.assert_lock_held()
        if not isinstance(run_id, str) or not run_id:
            raise GoverningStoreError("run_id must be non-empty text")
        with self._verified_snapshot() as snapshot:
            records = self._attempt_records(snapshot.records, run_id, conn=snapshot.conn)
            return _context_from_verified_snapshot(
                store_id=self.config.store_id, run_id=run_id, snapshot=snapshot, records=records,
            )

    def frozen_attempt(self, run_id: str) -> FrozenAttempt:
        from agent_mesh.dispatch.governing_context import verified_child_instance_handle

        self.assert_lock_held()
        if not isinstance(run_id, str) or not run_id:
            raise GoverningStoreError("run_id must be non-empty text")
        with self._verified_snapshot() as snapshot:
            policy, plan, binding, lease = self._attempt_records(
                snapshot.records, run_id, conn=snapshot.conn
            )
            return FrozenAttempt.from_verified_records(
                policy_record=policy,
                planned_record=plan,
                binding_record=binding,
                lease_record=lease,
                child_instance_handle=verified_child_instance_handle(
                    snapshot.records, str(binding["entity_id"])
                ),
            )

    def read_verified_attempt(self, run_id: str) -> AttemptSnapshot:
        self.assert_lock_held()
        if not isinstance(run_id, str) or not run_id:
            raise GoverningStoreError("run_id must be non-empty text")
        with self._verified_snapshot() as snapshot:
            records = snapshot.records
            policy, plan, binding, lease_record = self._attempt_records(
                records, run_id, conn=snapshot.conn
            )
            lease_releases = self._record_for_run(records, "dispatch_lease_released", run_id)
            if len(lease_releases) > 1:
                raise GoverningStoreError(f"multiple lease releases for run {run_id}")
            lease_release = lease_releases[0] if lease_releases else None
            binding_releases = self._record_for_run(
                records, "agent_instance_launch_released", run_id
            )
            if len(binding_releases) > 1:
                raise GoverningStoreError(f"multiple child releases for run {run_id}")
            binding_release = binding_releases[0] if binding_releases else None
            projected_lease = snapshot.conn.execute(
                "SELECT status, reason, event_seq FROM dispatch_leases WHERE run_id=?",
                (run_id,),
            ).fetchone()
            projected_launch = snapshot.conn.execute(
                "SELECT status, released_event_seq FROM agent_instance_launch_runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            projected_child = snapshot.conn.execute(
                "SELECT status FROM agent_instances WHERE id=?", (binding["entity_id"],)
            ).fetchone()
            expected_lease_seq = (
                lease_release["event_seq"]
                if lease_release is not None
                else lease_record["event_seq"]
            )
            if (
                projected_lease is None
                or str(projected_lease["status"])
                != ("released" if lease_release is not None else "open")
                or str(projected_lease["reason"] or "")
                != (str(lease_release["payload"]["reason"]) if lease_release is not None else "")
                or int(projected_lease["event_seq"]) != int(expected_lease_seq)
                or projected_launch is None
                or str(projected_launch["status"])
                != ("released" if binding_release is not None else "active")
                or (
                    int(projected_launch["released_event_seq"])
                    if projected_launch["released_event_seq"] is not None
                    else None
                )
                != (int(binding_release["event_seq"]) if binding_release is not None else None)
                or projected_child is None
                or (binding_release is None and str(projected_child["status"]) != "active")
            ):
                raise GoverningStoreError(
                    f"canonical projection lifecycle differs for run {run_id}"
                )
            starts = self._record_for_run(records, "dispatch_run_started", run_id)
            if len(starts) > 1:
                raise GoverningStoreError(f"multiple claims for run {run_id}")
            start = starts[0] if starts else None
            terminal_records = [
                record
                for kind in (
                    "dispatch_run_completed",
                    "dispatch_run_failed",
                    "dispatch_run_terminated",
                )
                for record in self._record_for_run(records, kind, run_id)
            ]
            if len(terminal_records) > 1:
                raise GoverningStoreError(f"multiple terminal records for run {run_id}")
            terminal_record = terminal_records[0] if terminal_records else None

            lease_payload = lease_record["payload"]
            child_id = str(binding.get("entity_id") or "")
            claim_payload = start["payload"].get("governing_claim") if start else None
            outcome = (
                terminal_record["payload"].get("governing_outcome") if terminal_record else None
            )
            if start and not isinstance(claim_payload, dict):
                raise GoverningStoreError("v2 claim evidence is missing")
            if terminal_record and not isinstance(outcome, dict):
                raise GoverningStoreError("v2 terminal evidence is missing")
            return AttemptSnapshot(
                run_id=run_id,
                policy_event_id=str(policy["event_id"]),
                planned_event_id=str(plan["event_id"]),
                policy_digest=str(policy["payload"]["policy_digest"]),
                selection_sha256=str(policy["payload"]["governing_scope"]["selection_sha256"]),
                host_prompt_sha256=str(plan["payload"]["governing_host"]["host_prompt_sha256"]),
                lease=LeaseState(
                    lease_id=str(lease_payload["lease_id"]),
                    created_utc=self._utc(lease_payload["created_utc"]),
                    ttl_seconds=int(lease_payload["ttl_seconds"]),
                    open=lease_release is None,
                    release_reason=(
                        str(lease_release["payload"]["reason"])
                        if lease_release is not None
                        else None
                    ),
                    release_event_id=(
                        str(lease_release["event_id"]) if lease_release is not None else None
                    ),
                ),
                child=ChildBindingState(
                    instance_id=child_id,
                    active=binding_release is None,
                    released_event_id=(
                        str(binding_release["event_id"]) if binding_release is not None else None
                    ),
                ),
                claim=(
                    ClaimState(
                        event_id=str(start["event_id"]),
                        claim_id=str(claim_payload["claim_id"]),
                    )
                    if start is not None
                    else None
                ),
                terminal=(
                    TerminalState(
                        event_id=str(terminal_record["event_id"]),
                        phase=outcome["phase"],
                    )
                    if terminal_record is not None
                    else None
                ),
                dependency_events=tuple(
                    DependencyEvent(
                        event_seq=int(record["event_seq"]),
                        kind=str(record["kind"]),
                        entity_id=str(record["entity_id"]),
                    )
                    for record in records
                ),
                verified_event_seq=snapshot.event_seq,
            )

    @staticmethod
    def _utc(value: object) -> datetime:
        if not isinstance(value, str) or not value.endswith("Z"):
            raise GoverningStoreError("canonical timestamp must be RFC3339 UTC")
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)
        except ValueError as exc:
            raise GoverningStoreError("canonical timestamp is invalid") from exc

    @staticmethod
    def _writer_disabled(*_args, **_kwargs):
        raise GoverningWriterDisabled("canonical governing writer is disabled")

    append_started = _writer_disabled
    release_lease = _writer_disabled
    append_failed = _writer_disabled
    release_child = _writer_disabled
    repair_terminal_suffix = _writer_disabled
    finalize_claimant = _writer_disabled
