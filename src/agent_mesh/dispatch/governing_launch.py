"""One-use in-memory launch preparation for the governed D038 path.

This module is deliberately not connected to CLI or canonical writers.  It
freezes a fully built one-shot launch before claim, then permits exactly one
post-claim spawn and input submission without rereading configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import stat
import threading
import uuid
from typing import Callable, Mapping, Protocol

from agent_mesh.core.agent_instances import INSTANCE_ENV_VAR
from agent_mesh.dispatch.governed_entry import assert_governed_identity
from agent_mesh.dispatch.governing_execution import FrozenAttempt, SubmissionResult
from agent_mesh.dispatch.governing_transport import (
    InputTransportObservation,
    PreparedSubmission,
    submit_prepared,
)
from agent_mesh.dispatch.process_io import (
    BoundedProcessResult,
    BoundedSpawnError,
    BoundedSpawnOutcomeUnknown,
    spawn_bounded_pty,
)
from agent_mesh.dispatch.runtime import MAX_AGENT_PROCESS_STDOUT_BYTES, finalize_launch_spec
from agent_mesh.dispatch.types import AgentLaunchSpec


class GoverningLaunchError(RuntimeError):
    """Launch preparation or a known post-claim launch failure."""


class LaunchOutcomeUnknown(GoverningLaunchError):
    """The spawned process could not be confirmed stopped after a failure."""


class SpawnedLaunch(Protocol):
    def write(self, data: bytes) -> int: ...
    def close(self) -> None: ...
    def finish(self) -> BoundedProcessResult: ...
    def abort(self) -> bool: ...


Spawn = Callable[..., SpawnedLaunch]


@dataclass(frozen=True, slots=True)
class PreparedLaunch:
    """Privacy-safe immutable description of one reserved process launch."""

    run_id: str
    store_id: str
    argv: tuple[str, ...]
    cwd: Path
    timeout_seconds: int
    output_path: Path
    host_prompt_sha256: str
    host_prompt_bytes: int
    adapter_prompt_sha256: str
    adapter_prompt_bytes: int
    transport_sha256: str
    transport_bytes: int
    implementation_identity_sha256: str
    runtime_profile_digest: str
    driver_authority_sha256: str
    child_instance_handle: str
    _token: str = field(repr=False, compare=False)

@dataclass(frozen=True, slots=True)
class _LaunchEntry:
    owner_pid: int
    owner_thread: int
    environment: tuple[tuple[str, str], ...] = field(repr=False)
    prepared: PreparedSubmission = field(repr=False)
    output_path: Path
    output_identity: tuple[int, int]
    launch_fingerprint: tuple[object, ...]


_registry_lock = threading.Lock()
_registry: dict[str, _LaunchEntry] = {}
_MAX_PREPARED_LAUNCHES = 32


def _deny(code: str) -> GoverningLaunchError:
    return GoverningLaunchError(code)


def _reserve_output(path: Path) -> tuple[int, int]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise _deny("output_reservation_unavailable") from exc
    try:
        observed = os.fstat(descriptor)
        current_uid = getattr(os, "getuid", lambda: observed.st_uid)()
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_uid != current_uid
            or stat.S_IMODE(observed.st_mode) & 0o077
        ):
            raise _deny("output_reservation_unsafe")
        return observed.st_dev, observed.st_ino
    finally:
        os.close(descriptor)


def _same_output(path: Path, identity: tuple[int, int]) -> bool:
    try:
        observed = path.lstat()
    except OSError:
        return False
    return (
        stat.S_ISREG(observed.st_mode)
        and not stat.S_ISLNK(observed.st_mode)
        and (observed.st_dev, observed.st_ino) == identity
    )


def _cleanup_output(path: Path, identity: tuple[int, int]) -> bool:
    if not _same_output(path, identity):
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def _safe_output(path: Path, identity: tuple[int, int]) -> str:
    if not _same_output(path, identity):
        raise _deny("output_reservation_changed")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        observed = os.fstat(descriptor)
        current_uid = getattr(os, "getuid", lambda: observed.st_uid)()
        if (
            (observed.st_dev, observed.st_ino) != identity
            or observed.st_uid != current_uid
            or stat.S_IMODE(observed.st_mode) & 0o077
        ):
            raise _deny("output_reservation_changed")
        chunks: list[bytes] = []
        remaining = MAX_AGENT_PROCESS_STDOUT_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        if len(payload) > MAX_AGENT_PROCESS_STDOUT_BYTES:
            raise _deny("output_too_large")
        return payload.decode("utf-8", errors="replace")
    finally:
        os.close(descriptor)


def _fingerprint(launch: PreparedLaunch) -> tuple[object, ...]:
    return (
        launch.run_id,
        launch.store_id,
        launch.argv,
        str(launch.cwd),
        launch.timeout_seconds,
        str(launch.output_path),
        launch.host_prompt_sha256,
        launch.host_prompt_bytes,
        launch.adapter_prompt_sha256,
        launch.adapter_prompt_bytes,
        launch.transport_sha256,
        launch.transport_bytes,
        launch.implementation_identity_sha256,
        launch.runtime_profile_digest,
        launch.driver_authority_sha256,
        launch.child_instance_handle,
    )


def _validated_prepared_facts(launch: PreparedLaunch) -> dict[str, str | int]:
    """Read claim-safe facts from the hidden entry without consuming it."""

    if type(launch) is not PreparedLaunch:
        raise TypeError("prepared launch is required")
    with _registry_lock:
        entry = _registry.get(launch._token)
    if entry is None:
        raise _deny("prepared_launch_unavailable")
    if entry.owner_pid != os.getpid() or entry.owner_thread != threading.get_ident():
        raise _deny("prepared_launch_wrong_owner")
    if entry.launch_fingerprint != _fingerprint(launch):
        raise _deny("prepared_launch_mismatch")
    prepared = entry.prepared
    return {
        "host_prompt_sha256": prepared.host_prompt_sha256,
        "host_prompt_bytes": prepared.host_prompt_bytes,
        "adapter_prompt_sha256": prepared.adapter_prompt_sha256,
        "adapter_prompt_bytes": prepared.adapter_prompt_bytes,
        "transport_sha256": prepared.transport_sha256,
        "transport_bytes": prepared.transport_bytes,
    }


def _freeze_prepared_launch(
    attempt: FrozenAttempt,
    spec: AgentLaunchSpec,
    prepared: PreparedSubmission,
) -> PreparedLaunch:
    """Freeze executable material and reserve output before a canonical claim."""

    if type(attempt) is not FrozenAttempt or type(spec) is not AgentLaunchSpec:
        raise TypeError("frozen attempt and launch spec are required")
    if type(prepared) is not PreparedSubmission:
        raise TypeError("prepared submission is required")
    expected = attempt.implementation_identity_sha256
    assert_governed_identity(expected)
    if spec.child_instance_handle != attempt.child_instance_handle:
        raise _deny("child_identity_mismatch")
    try:
        finalized = finalize_launch_spec(spec)
    except Exception as exc:
        raise _deny("launch_identity_invalid") from exc
    if (
        not finalized.requires_pty
        or attempt.launcher != "pty_stdout_pipe_stdin"
        or finalized.timeout_seconds != attempt.timeout_seconds
        or finalized.prompt_sha != prepared.adapter_prompt_sha256
        or finalized.stdin_text.encode("utf-8") != prepared.payload
    ):
        raise _deny("launch_contract_mismatch")
    cwd = Path(finalized.cwd)
    if not cwd.is_absolute() or not cwd.is_dir() or cwd.resolve() != cwd:
        raise _deny("launch_cwd_invalid")
    raw_argv = tuple(finalized.argv)
    if not raw_argv or any(
        not isinstance(value, str) or not value or "\x00" in value for value in raw_argv
    ):
        raise _deny("launch_argv_invalid")
    raw_output_path = finalized.stdout_file
    if (
        raw_output_path is None
        or not raw_output_path.is_absolute()
        or raw_argv.count(str(raw_output_path)) != 1
    ):
        raise _deny("output_reservation_invalid")
    output_path = raw_output_path.parent.resolve() / raw_output_path.name
    argv = tuple(
        str(output_path) if value == str(raw_output_path) else value for value in raw_argv
    )
    private_text = (
        prepared.host_prompt.decode("utf-8"),
        prepared.adapter_prompt.decode("utf-8"),
    )
    if any(secret and secret in argument for argument in argv for secret in private_text):
        raise _deny("launch_argv_invalid")
    executable = Path(argv[0])
    if not executable.is_absolute() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise _deny("launch_executable_invalid")
    environment = finalized.environment
    if not isinstance(environment, Mapping) or environment.get(INSTANCE_ENV_VAR) != attempt.child_instance_handle:
        raise _deny("child_identity_mismatch")
    environment_items: list[tuple[str, str]] = []
    for key, value in environment.items():
        if (
            not isinstance(key, str)
            or not isinstance(value, str)
            or not key
            or "\x00" in key
            or "\x00" in value
        ):
            raise _deny("launch_environment_invalid")
        environment_items.append((key, value))
    if any(
        secret and secret in value
        for _key, value in environment_items
        for secret in private_text
    ):
        raise _deny("launch_environment_invalid")
    output_identity = _reserve_output(output_path)
    try:
        assert_governed_identity(expected)
        token = uuid.uuid4().hex
        launch = PreparedLaunch(
            run_id=attempt.run_id,
            store_id=attempt.store_id,
            argv=argv,
            cwd=cwd,
            timeout_seconds=attempt.timeout_seconds,
            output_path=output_path,
            host_prompt_sha256=prepared.host_prompt_sha256,
            host_prompt_bytes=prepared.host_prompt_bytes,
            adapter_prompt_sha256=prepared.adapter_prompt_sha256,
            adapter_prompt_bytes=prepared.adapter_prompt_bytes,
            transport_sha256=prepared.transport_sha256,
            transport_bytes=prepared.transport_bytes,
            implementation_identity_sha256=expected,
            runtime_profile_digest=attempt.runtime_profile_digest,
            driver_authority_sha256=attempt.driver_authority_sha256,
            child_instance_handle=attempt.child_instance_handle,
            _token=token,
        )
        entry = _LaunchEntry(
            owner_pid=os.getpid(),
            owner_thread=threading.get_ident(),
            environment=tuple(sorted(environment_items)),
            prepared=prepared,
            output_path=output_path,
            output_identity=output_identity,
            launch_fingerprint=_fingerprint(launch),
        )
        with _registry_lock:
            if len(_registry) >= _MAX_PREPARED_LAUNCHES:
                raise _deny("prepared_launch_capacity")
            _registry[token] = entry
        return launch
    except Exception:
        _cleanup_output(output_path, output_identity)
        raise


def discard_prepared_launch(launch: PreparedLaunch) -> None:
    """Consume an unused preparation and remove only its original reservation."""

    if type(launch) is not PreparedLaunch:
        raise TypeError("prepared launch is required")
    with _registry_lock:
        entry = _registry.get(launch._token)
        if (
            entry is not None
            and entry.owner_pid == os.getpid()
            and entry.owner_thread == threading.get_ident()
        ):
            _registry.pop(launch._token)
    if entry is None:
        raise _deny("prepared_launch_unavailable")
    if entry.owner_pid != os.getpid() or entry.owner_thread != threading.get_ident():
        raise _deny("prepared_launch_wrong_owner")
    if entry.launch_fingerprint != _fingerprint(launch):
        _cleanup_output(entry.output_path, entry.output_identity)
        raise _deny("prepared_launch_mismatch")
    if not _cleanup_output(entry.output_path, entry.output_identity):
        raise _deny("output_reservation_changed")


def _abandon_claimed_launch(launch: PreparedLaunch) -> None:
    """Burn a claimed launch token while retaining its output for recovery."""

    if type(launch) is not PreparedLaunch:
        raise TypeError("prepared launch is required")
    with _registry_lock:
        entry = _registry.get(launch._token)
        if (
            entry is not None
            and entry.owner_pid == os.getpid()
            and entry.owner_thread == threading.get_ident()
            and entry.launch_fingerprint == _fingerprint(launch)
        ):
            _registry.pop(launch._token)
            return
    raise _deny("prepared_launch_unavailable")


def submit_prepared_launch(
    launch: PreparedLaunch,
    *,
    spawn: Spawn = spawn_bounded_pty,
) -> SubmissionResult:
    """Consume one prepared launch, spawn once, then write the frozen input once."""

    if type(launch) is not PreparedLaunch:
        raise TypeError("prepared launch is required")
    with _registry_lock:
        entry = _registry.get(launch._token)
        if (
            entry is not None
            and entry.owner_pid == os.getpid()
            and entry.owner_thread == threading.get_ident()
        ):
            _registry.pop(launch._token)
    if entry is None:
        raise _deny("prepared_launch_unavailable")
    if entry.owner_pid != os.getpid() or entry.owner_thread != threading.get_ident():
        raise _deny("prepared_launch_wrong_owner")
    if (
        entry.prepared.transport_sha256 != launch.transport_sha256
        or entry.launch_fingerprint != _fingerprint(launch)
    ):
        _cleanup_output(entry.output_path, entry.output_identity)
        raise _deny("prepared_launch_mismatch")
    expected = launch.implementation_identity_sha256
    process: SpawnedLaunch | None = None
    observation: InputTransportObservation | None = None
    cleanup_output = True
    try:
        assert_governed_identity(expected)
        process = spawn(
            launch.argv,
            cwd=launch.cwd,
            environment=dict(entry.environment),
            timeout_seconds=launch.timeout_seconds,
            output_limit=MAX_AGENT_PROCESS_STDOUT_BYTES,
        )
        assert_governed_identity(expected)
        observation = submit_prepared(entry.prepared, process)
        result = process.finish()
        response = _safe_output(entry.output_path, entry.output_identity)
        status = (
            "completed"
            if observation.fully_written and result.status == "completed" and result.returncode == 0
            else "failed"
        )
        return SubmissionResult(
            status=status,
            input_transport=observation,
            response_material=response,
            error_class="none" if status == "completed" else result.status,
        )
    except Exception as exc:
        from agent_mesh.dispatch.governed_entry import GovernedEntryDenied

        if isinstance(exc, GovernedEntryDenied):
            if process is not None and not process.abort():
                cleanup_output = False
                raise LaunchOutcomeUnknown("launch_outcome_unknown") from exc
            raise
        if process is None:
            if isinstance(exc, BoundedSpawnOutcomeUnknown):
                cleanup_output = False
                raise LaunchOutcomeUnknown("launch_outcome_unknown") from exc
            if not isinstance(exc, BoundedSpawnError):
                cleanup_output = False
                raise LaunchOutcomeUnknown("launch_outcome_unknown") from exc
            return SubmissionResult(
                status="failed",
                input_transport=InputTransportObservation(
                    entry.prepared.transport_sha256,
                    entry.prepared.transport_bytes,
                    0,
                    0,
                    False,
                    "write_error",
                ),
                error_class="launch_error",
            )
        if not process.abort():
            cleanup_output = False
            raise LaunchOutcomeUnknown("launch_outcome_unknown") from exc
        if observation is not None:
            return SubmissionResult(
                status="failed",
                input_transport=observation,
                error_class="runtime_failure",
            )
        raise
    finally:
        if cleanup_output:
            _cleanup_output(entry.output_path, entry.output_identity)
