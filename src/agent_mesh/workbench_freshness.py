"""Bounded code-generation fingerprinting for long-running Workbench servers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence


MAX_WORKBENCH_CODE_FILES = 512
MAX_WORKBENCH_CODE_ENTRIES = 4096
MAX_WORKBENCH_CODE_BYTES = 32 * 1024 * 1024
MAX_READER_IDENTITY_BYTES = 16 * 1024
READER_IDENTITY_TIMEOUT_SECONDS = 5.0
_READ_CHUNK_BYTES = 64 * 1024
_RUNTIME_IDENTITY_SCHEMA = "agent-mesh.runtime-identity.v1"
_READER_PARITY_SCHEMA = "agent-mesh.workbench-reader-parity.v1"
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PROJECTION_RE = re.compile(r"^[0-9]{1,18}$")
_ACTIVE_READER_PARITY_LOCK = threading.RLock()
_ACTIVE_READER_PARITY: WorkbenchReaderParity | None = None
_ACTIVE_READER_PARITY_FAILURE: str | None = None
_ACTIVE_READER_PARITY_GENERATION = object()


_RUNTIME_IDENTITY_PROBE = """\
import json
import pathlib
import sys

try:
    import agent_mesh
except ModuleNotFoundError as exc:
    if exc.name == "agent_mesh":
        print(json.dumps({"schema": "agent-mesh.runtime-identity.v1", "status": "absent"}))
        raise SystemExit(0)
    raise

from agent_mesh import __version__
from agent_mesh.store.rebuild import PROJECTION_VERSION
from agent_mesh.workbench_freshness import workbench_code_fingerprint

package_root = pathlib.Path(agent_mesh.__file__).resolve().parent
print(json.dumps({
    "schema": "agent-mesh.runtime-identity.v1",
    "status": "available",
    "package_version": __version__,
    "projection_version": PROJECTION_VERSION,
    "code_fingerprint": workbench_code_fingerprint(package_root),
    "package_root": str(package_root),
    "python_executable": sys.executable,
}, sort_keys=True))
"""


class WorkbenchCodeError(RuntimeError):
    """Raised when the installed Agent Mesh source inventory is unsafe or unavailable."""


@dataclass(eq=False)
class _CodeFreshnessTicket:
    done: bool = False
    result: str | None = None
    error: BaseException | None = None


class CodeFreshnessBatcher:
    """Share one scan only among callers registered before that scan begins."""

    def __init__(
        self,
        provider: Callable[[], str],
        expected: str,
        *,
        wait_seconds: float = 5.0,
    ) -> None:
        self._provider = provider
        self._expected = expected
        self._wait_seconds = wait_seconds
        self._condition = threading.Condition()
        self._pending: list[_CodeFreshnessTicket] = []
        self._scanner_active = False
        self._stale = threading.Event()

    def check(self) -> str:
        if self._stale.is_set():
            return "stale"
        ticket = _CodeFreshnessTicket()
        deadline = time.monotonic() + self._wait_seconds
        with self._condition:
            if self._stale.is_set():
                return "stale"
            self._pending.append(ticket)
            self._condition.notify_all()
            while True:
                if self._stale.is_set():
                    if ticket in self._pending:
                        self._pending.remove(ticket)
                    return "stale"
                if ticket.done:
                    if ticket.error is not None:
                        raise ticket.error
                    assert ticket.result is not None
                    return ticket.result
                if not self._scanner_active and ticket in self._pending:
                    batch = tuple(self._pending)
                    self._pending.clear()
                    self._scanner_active = True
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if ticket in self._pending:
                        self._pending.remove(ticket)
                    return "unavailable"
                self._condition.wait(remaining)

        result: str | None = None
        error: BaseException | None = None
        try:
            fingerprint = self._provider()
            result = "current" if fingerprint == self._expected else "stale"
        except (OSError, WorkbenchCodeError):
            result = "unavailable"
        except BaseException as exc:
            error = exc
        with self._condition:
            if result == "stale":
                self._stale.set()
            for member in batch:
                member.result = result
                member.error = error
                member.done = True
            self._scanner_active = False
            self._condition.notify_all()
        if error is not None:
            raise error
        assert result is not None
        return "stale" if self._stale.is_set() else result


@dataclass(frozen=True)
class WorkbenchRuntimeIdentity:
    """Content-bound identity for one loaded Agent Mesh reader runtime."""

    package_version: str
    projection_version: str
    code_fingerprint: str
    package_root: str
    python_executable: str

    def as_dict(self) -> dict[str, str]:
        return {
            "package_version": self.package_version,
            "projection_version": self.projection_version,
            "code_fingerprint": self.code_fingerprint,
            "package_root": self.package_root,
            "python_executable": self.python_executable,
        }


@dataclass(frozen=True)
class WorkbenchReaderParity:
    """Frozen source-versus-machine-reader comparison for one Workbench process."""

    status: str
    source: WorkbenchRuntimeIdentity
    reader: WorkbenchRuntimeIdentity | None
    diagnostic: str

    @property
    def required(self) -> bool:
        return self.status != "not_required"

    @property
    def aligned(self) -> bool:
        return self.status == "aligned"

    def as_invocation_dict(self) -> dict[str, Any]:
        if not self.required:
            raise WorkbenchCodeError("reader parity is not required for this runtime")
        return {
            "schema": _READER_PARITY_SCHEMA,
            "status": self.status,
            "source": self.source.as_dict(),
            "reader": self.reader.as_dict() if self.reader is not None else None,
        }

    def as_public_dict(self) -> dict[str, Any]:
        """Return bounded authenticated-health diagnostics without local filesystem paths."""

        def public_identity(identity: WorkbenchRuntimeIdentity | None) -> dict[str, str] | None:
            if identity is None:
                return None
            return {
                "package_version": identity.package_version,
                "projection_version": identity.projection_version,
                "code_fingerprint": identity.code_fingerprint,
            }

        return {
            "schema": _READER_PARITY_SCHEMA,
            "status": self.status,
            "required": self.required,
            "aligned": self.aligned,
            "writes_allowed": not self.required or self.aligned,
            "source": public_identity(self.source),
            "reader": public_identity(self.reader),
            "diagnostic": self.diagnostic,
        }


def source_checkout_for_package(package_root: Path | None = None) -> Path | None:
    """Return the checkout root only when the loaded package is its exact ``src`` tree."""

    root = (package_root or Path(__file__).resolve().parent).resolve()
    if len(root.parents) < 2:
        return None
    candidate = root.parents[1]
    try:
        return candidate if (candidate / "src" / "agent_mesh").resolve() == root else None
    except OSError:
        return None


def discover_machine_reader_python(
    *,
    package_root: Path | None = None,
    path_value: str | None = None,
) -> Path | None:
    """Find the exact Python shebang behind the machine-visible ``agent-q`` reader.

    Ambiguous shims, relative or ``env`` shebangs, symlinks, and Windows launchers
    are deliberately not guessed.  Those cases require ``--reader-python``.
    """

    if source_checkout_for_package(package_root) is None:
        return None
    path_reader = shutil.which("agent-q", path=path_value)
    if not path_reader:
        return None
    candidate = _console_script_python(Path(path_reader).expanduser().absolute())
    if candidate is None:
        return None
    candidate = candidate.expanduser().absolute()
    return candidate if candidate.is_file() and os.access(candidate, os.X_OK) else None


def observe_workbench_reader_parity(
    *,
    source_code_fingerprint: str,
    source_projection_version: str,
    source_package_version: str,
    reader_python: Path | None = None,
    discover_reader: bool = True,
    require_reader: bool = False,
    _probe: Callable[[Path], WorkbenchRuntimeIdentity] | None = None,
) -> WorkbenchReaderParity:
    """Compare source-checkout Workbench code with one machine-visible reader."""

    source_root = Path(__file__).resolve().parent
    source = WorkbenchRuntimeIdentity(
        package_version=str(source_package_version),
        projection_version=str(source_projection_version),
        code_fingerprint=str(source_code_fingerprint),
        package_root=str(source_root),
        python_executable=sys.executable,
    )
    if source_checkout_for_package(source_root) is None:
        return WorkbenchReaderParity(
            status="not_required",
            source=source,
            reader=None,
            diagnostic="the Workbench is running from an installed package",
        )
    selected = reader_python
    if selected is None and discover_reader:
        selected = discover_machine_reader_python(package_root=source_root)
    if selected is None:
        if require_reader:
            return WorkbenchReaderParity(
                status="legacy_definition_inactive",
                source=source,
                reader=None,
                diagnostic=(
                    "WORKBENCH_READER_PARITY_UNCONFIGURED: this source-checkout Workbench has "
                    "no pinned machine-reader Python; reads remain available, but service "
                    "repair with --reader-python is required before canonical writes"
                ),
            )
        return WorkbenchReaderParity(
            status="not_required",
            source=source,
            reader=None,
            diagnostic="no distinct machine-visible Agent Mesh reader was discovered",
        )
    selected = selected.expanduser().absolute()
    try:
        reader = (_probe or _probe_reader_runtime)(selected)
    except WorkbenchCodeError:
        return WorkbenchReaderParity(
            status="unavailable",
            source=source,
            reader=None,
            diagnostic=(
                "WORKBENCH_READER_PARITY_UNAVAILABLE: the configured machine reader identity "
                "could not be verified; align the installed Agent Mesh runtime and restart "
                "Workbench before writing canonical state"
            ),
        )
    mismatches: list[str] = []
    if reader.package_version != source.package_version:
        mismatches.append("package version")
    if reader.projection_version != source.projection_version:
        mismatches.append("projection contract")
    if reader.code_fingerprint != source.code_fingerprint:
        mismatches.append("code fingerprint")
    if mismatches:
        return WorkbenchReaderParity(
            status="mismatch",
            source=source,
            reader=reader,
            diagnostic=(
                "WORKBENCH_READER_PARITY_MISMATCH: the source Workbench and machine reader "
                f"differ in {', '.join(mismatches)}; align the installed Agent Mesh runtime "
                "and restart Workbench before writing canonical state"
            ),
        )
    return WorkbenchReaderParity(
        status="aligned",
        source=source,
        reader=reader,
        diagnostic="source Workbench and machine reader identities match",
    )


@contextmanager
def workbench_reader_parity_guard(
    *,
    source_code_fingerprint: str,
    source_projection_version: str,
    source_package_version: str,
    reader_python: Path | None = None,
    discover_reader: bool = True,
    require_reader: bool = False,
) -> Iterator[WorkbenchReaderParity]:
    """Activate one immutable parity observation for the server process lifetime."""

    observation = observe_workbench_reader_parity(
        source_code_fingerprint=source_code_fingerprint,
        source_projection_version=source_projection_version,
        source_package_version=source_package_version,
        reader_python=reader_python,
        discover_reader=discover_reader,
        require_reader=require_reader,
    )
    global _ACTIVE_READER_PARITY, _ACTIVE_READER_PARITY_FAILURE, _ACTIVE_READER_PARITY_GENERATION
    with _ACTIVE_READER_PARITY_LOCK:
        previous = _ACTIVE_READER_PARITY
        previous_failure = _ACTIVE_READER_PARITY_FAILURE
        previous_generation = _ACTIVE_READER_PARITY_GENERATION
        _ACTIVE_READER_PARITY = observation
        _ACTIVE_READER_PARITY_FAILURE = None
        _ACTIVE_READER_PARITY_GENERATION = object()
    try:
        yield observation
    finally:
        with _ACTIVE_READER_PARITY_LOCK:
            _ACTIVE_READER_PARITY = previous
            _ACTIVE_READER_PARITY_FAILURE = previous_failure
            _ACTIVE_READER_PARITY_GENERATION = previous_generation


def active_workbench_reader_parity() -> WorkbenchReaderParity | None:
    """Return the process-lifetime parity observation, if the runner activated one."""

    with _ACTIVE_READER_PARITY_LOCK:
        return _ACTIVE_READER_PARITY


def require_workbench_reader_parity(
    observation: WorkbenchReaderParity | None = None,
) -> WorkbenchReaderParity | None:
    """Fail closed before a Workbench canonical-write lease is admitted."""

    global _ACTIVE_READER_PARITY_FAILURE
    with _ACTIVE_READER_PARITY_LOCK:
        active = _ACTIVE_READER_PARITY
        generation = _ACTIVE_READER_PARITY_GENERATION
        using_active = observation is None or observation is active
        current = observation if observation is not None else active
        if current is None or not current.required:
            return current
        sticky_failure = _ACTIVE_READER_PARITY_FAILURE if using_active else None
        if sticky_failure is not None:
            raise WorkbenchCodeError(sticky_failure)
    failure: str | None = None
    try:
        _require_live_reader_parity(current)
    except WorkbenchCodeError as exc:
        failure = str(exc)
    # A probe runs outside the lock. Publish both success and failure against
    # the exact guard generation that admitted it, never a replacement guard.
    with _ACTIVE_READER_PARITY_LOCK:
        if using_active:
            if (
                _ACTIVE_READER_PARITY is not current
                or _ACTIVE_READER_PARITY_GENERATION is not generation
            ):
                raise WorkbenchCodeError(
                    "WORKBENCH_READER_PARITY_UNAVAILABLE: the pinned reader observation "
                    "is no longer active; restart Workbench before writing canonical state"
                )
            if _ACTIVE_READER_PARITY_FAILURE is None and failure is not None:
                _ACTIVE_READER_PARITY_FAILURE = failure
            failure = _ACTIVE_READER_PARITY_FAILURE
        if failure is not None:
            raise WorkbenchCodeError(failure)
        return current


def workbench_reader_parity_from_mapping(value: Mapping[str, Any]) -> WorkbenchReaderParity:
    """Validate the marker-bound parity identity inherited by a Workbench child."""

    if value.get("schema") != _READER_PARITY_SCHEMA:
        raise WorkbenchCodeError("Workbench reader parity schema is invalid")
    status = value.get("status")
    if status not in {
        "aligned",
        "mismatch",
        "unavailable",
        "legacy_definition_inactive",
    }:
        raise WorkbenchCodeError("Workbench reader parity status is invalid")
    raw_source = value.get("source")
    raw_reader = value.get("reader")
    if not isinstance(raw_source, Mapping):
        raise WorkbenchCodeError("Workbench source runtime identity is invalid")
    source = _validated_runtime_identity(raw_source)
    reader = _validated_runtime_identity(raw_reader) if isinstance(raw_reader, Mapping) else None
    if status == "aligned" and reader is None:
        raise WorkbenchCodeError("Workbench machine reader identity is missing")
    diagnostic = (
        "source Workbench and machine reader identities match"
        if status == "aligned"
        else "WORKBENCH_READER_PARITY_MISMATCH: the parent Workbench did not have an aligned "
        "machine reader"
    )
    return WorkbenchReaderParity(
        status=str(status),
        source=source,
        reader=reader,
        diagnostic=diagnostic,
    )


def _require_live_reader_parity(current: WorkbenchReaderParity) -> None:
    if not current.aligned or current.reader is None:
        raise WorkbenchCodeError(current.diagnostic)
    try:
        from agent_mesh import __version__
        from agent_mesh.store.rebuild import PROJECTION_VERSION

        source_root = Path(__file__).resolve().parent
        live_source = WorkbenchRuntimeIdentity(
            package_version=str(__version__),
            projection_version=str(PROJECTION_VERSION),
            code_fingerprint=workbench_code_fingerprint(source_root),
            package_root=str(source_root),
            python_executable=sys.executable,
        )
        live_reader = _probe_reader_runtime(Path(current.reader.python_executable))
    except (ImportError, OSError, WorkbenchCodeError) as exc:
        raise WorkbenchCodeError(
            "WORKBENCH_READER_PARITY_UNAVAILABLE: source or machine reader identity could not "
            "be reverified; restart Workbench before writing canonical state"
        ) from exc
    if live_source != current.source:
        raise WorkbenchCodeError(
            "WORKBENCH_READER_PARITY_STALE_SOURCE: the source runtime changed after parity was "
            "established; restart Workbench before writing canonical state"
        )
    if live_reader != current.reader:
        raise WorkbenchCodeError(
            "WORKBENCH_READER_PARITY_STALE_READER: the machine reader changed after parity was "
            "established; restart Workbench before writing canonical state"
        )
    if (
        live_source.package_version != live_reader.package_version
        or live_source.projection_version != live_reader.projection_version
        or live_source.code_fingerprint != live_reader.code_fingerprint
    ):
        raise WorkbenchCodeError(
            "WORKBENCH_READER_PARITY_MISMATCH: source Workbench and machine reader identities "
            "differ; align the installed Agent Mesh runtime and restart Workbench"
        )


def _probe_reader_runtime(reader_python: Path) -> WorkbenchRuntimeIdentity:
    executable = reader_python.expanduser().absolute()
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise WorkbenchCodeError("configured machine reader Python is unavailable")
    environment = dict(os.environ)
    for name in ("PYTHONHOME", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT"):
        environment.pop(name, None)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        returncode, raw = _run_bounded_probe(
            [str(executable), "-I", "-B", "-c", _RUNTIME_IDENTITY_PROBE],
            environment=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkbenchCodeError("machine reader identity probe failed") from exc
    if len(raw) > MAX_READER_IDENTITY_BYTES:
        raise WorkbenchCodeError("machine reader identity probe output was oversized")
    if returncode != 0:
        raise WorkbenchCodeError("machine reader identity probe was unavailable")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkbenchCodeError("machine reader identity probe returned invalid JSON") from exc
    if not isinstance(payload, dict) or payload.get("schema") != _RUNTIME_IDENTITY_SCHEMA:
        raise WorkbenchCodeError("machine reader identity probe returned an invalid schema")
    if payload.get("status") != "available":
        raise WorkbenchCodeError("machine reader Agent Mesh package is unavailable")
    identity = _validated_runtime_identity(payload)
    try:
        if Path(identity.python_executable).resolve() != executable.resolve():
            raise WorkbenchCodeError("machine reader identity used an unexpected Python runtime")
    except OSError as exc:
        raise WorkbenchCodeError("machine reader Python identity could not be resolved") from exc
    return identity


def _run_bounded_probe(
    command: Sequence[str],
    *,
    environment: Mapping[str, str],
    max_bytes: int = MAX_READER_IDENTITY_BYTES,
    timeout_seconds: float = READER_IDENTITY_TIMEOUT_SECONDS,
) -> tuple[int, bytes]:
    """Capture a child probe without allowing unbounded output or an unreaped child."""

    if max_bytes < 1 or timeout_seconds <= 0:
        raise ValueError("bounded probe limits must be positive")
    process = subprocess.Popen(
        list(command),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=dict(environment),
        bufsize=0,
    )
    stdout = process.stdout
    if stdout is None:  # pragma: no cover - PIPE above guarantees this contract.
        process.kill()
        process.wait()
        raise OSError("bounded probe stdout pipe is unavailable")

    retained = bytearray()
    oversized = threading.Event()
    drain_errors: list[BaseException] = []

    def drain_stdout() -> None:
        try:
            while True:
                chunk = stdout.read(_READ_CHUNK_BYTES)
                if not chunk:
                    return
                remaining = max_bytes + 1 - len(retained)
                if remaining > 0:
                    retained.extend(chunk[:remaining])
                if len(retained) > max_bytes and not oversized.is_set():
                    oversized.set()
                    try:
                        process.kill()
                    except OSError:
                        pass
        except (OSError, ValueError) as exc:
            drain_errors.append(exc)

    drain = threading.Thread(
        target=drain_stdout,
        name="agent-mesh-reader-identity-drain",
        daemon=True,
    )
    drain.start()
    timed_out = False
    try:
        try:
            returncode = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                process.kill()
            except OSError:
                pass
            returncode = process.wait()
    finally:
        drain.join(timeout=min(max(timeout_seconds, 0.1), 1.0))
        if drain.is_alive():
            try:
                stdout.close()
            except OSError:
                pass
            drain.join(timeout=0.1)
        elif not stdout.closed:
            stdout.close()

    if timed_out:
        raise subprocess.TimeoutExpired(list(command), timeout_seconds)
    if drain.is_alive() or drain_errors:
        raise OSError("bounded probe output could not be drained")
    return returncode, bytes(retained)


def _validated_runtime_identity(value: Mapping[str, Any]) -> WorkbenchRuntimeIdentity:
    package_version = value.get("package_version")
    projection_version = value.get("projection_version")
    code_fingerprint = value.get("code_fingerprint")
    package_root = value.get("package_root")
    python_executable = value.get("python_executable")
    if (
        not isinstance(package_version, str)
        or not package_version.strip()
        or len(package_version) > 128
        or not isinstance(projection_version, str)
        or _PROJECTION_RE.fullmatch(projection_version) is None
        or not isinstance(code_fingerprint, str)
        or _HEX_SHA256_RE.fullmatch(code_fingerprint) is None
        or not isinstance(package_root, str)
        or not package_root
        or len(package_root) > 4096
        or not Path(package_root).is_absolute()
        or not isinstance(python_executable, str)
        or not python_executable
        or len(python_executable) > 4096
        or not Path(python_executable).is_absolute()
    ):
        raise WorkbenchCodeError("Agent Mesh runtime identity is invalid")
    return WorkbenchRuntimeIdentity(
        package_version=package_version,
        projection_version=projection_version,
        code_fingerprint=code_fingerprint,
        package_root=package_root,
        python_executable=python_executable,
    )


def _console_script_python(script: Path) -> Path | None:
    """Read one bounded absolute Python shebang without executing the script."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(script, flags)
    except OSError:
        return None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            return None
        raw = os.read(descriptor, 4096)
    except OSError:
        return None
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    first_line = raw.splitlines()[0] if raw else b""
    try:
        line = first_line.decode("utf-8")
        argv = shlex.split(line[2:].strip()) if line.startswith("#!") else []
    except (UnicodeDecodeError, ValueError):
        return None
    if len(argv) != 1:
        return None
    candidate = Path(argv[0])
    return candidate if candidate.is_absolute() else None


def workbench_code_fingerprint(package_root: Path | None = None) -> str:
    """Digest Python sources with hard inventory and read bounds."""

    root = (package_root or Path(__file__).resolve().parent).resolve()
    if not root.is_dir():
        raise WorkbenchCodeError("Agent Mesh package source directory is unavailable")

    directories = [root]
    records: list[tuple[str, int, bytes]] = []
    entry_count = 0
    total_bytes = 0
    while directories:
        directory = directories.pop()
        try:
            iterator = os.scandir(directory)
        except OSError as exc:
            raise WorkbenchCodeError("Agent Mesh package sources could not be inventoried") from exc
        try:
            with iterator:
                for entry in iterator:
                    entry_count += 1
                    if entry_count > MAX_WORKBENCH_CODE_ENTRIES:
                        raise WorkbenchCodeError(
                            "Agent Mesh package source inventory exceeds its entry bound"
                        )
                    try:
                        if entry.is_symlink():
                            raise WorkbenchCodeError(
                                "Agent Mesh package source inventory contains a symlink"
                            )
                        if entry.is_dir(follow_symlinks=False):
                            directories.append(Path(entry.path))
                            continue
                        if not entry.name.endswith(".py"):
                            continue
                        metadata = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise WorkbenchCodeError(
                            "Agent Mesh package source inventory could not be inspected"
                        ) from exc
                    if not stat.S_ISREG(metadata.st_mode):
                        raise WorkbenchCodeError(
                            "Agent Mesh package source inventory is not regular"
                        )
                    if len(records) >= MAX_WORKBENCH_CODE_FILES:
                        raise WorkbenchCodeError(
                            "Agent Mesh package source inventory exceeds its file bound"
                        )
                    if (
                        metadata.st_size < 0
                        or total_bytes + metadata.st_size > MAX_WORKBENCH_CODE_BYTES
                    ):
                        raise WorkbenchCodeError(
                            "Agent Mesh package source inventory exceeds its byte bound"
                        )
                    file_digest, actual_bytes = _bounded_file_digest(
                        Path(entry.path),
                        expected=metadata,
                        remaining_bytes=MAX_WORKBENCH_CODE_BYTES - total_bytes,
                    )
                    try:
                        # DirEntry.stat() may return metadata cached by the first call.
                        # Use a fresh pathname lookup to detect atomic replacement after
                        # the opened descriptor was hashed.
                        after = os.stat(entry.path, follow_symlinks=False)
                    except OSError as exc:
                        raise WorkbenchCodeError(
                            "Agent Mesh package source changed during fingerprinting"
                        ) from exc
                    before_identity = (
                        metadata.st_dev,
                        metadata.st_ino,
                        metadata.st_mode,
                        metadata.st_size,
                        metadata.st_mtime_ns,
                    )
                    after_identity = (
                        after.st_dev,
                        after.st_ino,
                        after.st_mode,
                        after.st_size,
                        after.st_mtime_ns,
                    )
                    if before_identity != after_identity or actual_bytes != metadata.st_size:
                        raise WorkbenchCodeError(
                            "Agent Mesh package source changed during fingerprinting"
                        )
                    total_bytes += actual_bytes
                    relative = Path(entry.path).relative_to(root).as_posix()
                    records.append((relative, actual_bytes, file_digest))
        except OSError as exc:
            raise WorkbenchCodeError("Agent Mesh package sources could not be inventoried") from exc

    if not records:
        raise WorkbenchCodeError("Agent Mesh package source inventory is empty")
    records.sort(key=lambda item: item[0])
    digest = hashlib.sha256(b"agent-mesh.workbench-code.v2\0")
    for relative, size, file_digest in records:
        relative_bytes = relative.encode("utf-8")
        digest.update(len(relative_bytes).to_bytes(4, "big"))
        digest.update(relative_bytes)
        digest.update(size.to_bytes(8, "big"))
        digest.update(file_digest)
    return digest.hexdigest()


def _bounded_file_digest(
    path: Path,
    *,
    expected: os.stat_result,
    remaining_bytes: int,
) -> tuple[bytes, int]:
    digest = hashlib.sha256()
    size = 0
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if os.name == "nt":  # pragma: no cover - Windows-specific binary mode
        flags |= getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise WorkbenchCodeError("Agent Mesh package source could not be opened") from exc
    try:
        opened = os.fstat(descriptor)
        opened_identity = (
            opened.st_dev,
            opened.st_ino,
            opened.st_mode,
            opened.st_size,
            opened.st_mtime_ns,
        )
        expected_identity = (
            expected.st_dev,
            expected.st_ino,
            expected.st_mode,
            expected.st_size,
            expected.st_mtime_ns,
        )
        if opened_identity != expected_identity or not stat.S_ISREG(opened.st_mode):
            raise WorkbenchCodeError("Agent Mesh package source changed before fingerprinting")
        while True:
            allowed = remaining_bytes - size
            chunk = os.read(descriptor, min(_READ_CHUNK_BYTES, allowed + 1))
            if not chunk:
                break
            size += len(chunk)
            if size > remaining_bytes:
                raise WorkbenchCodeError(
                    "Agent Mesh package source inventory exceeds its byte bound"
                )
            digest.update(chunk)
        after = os.fstat(descriptor)
        after_identity = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
        )
        if after_identity != opened_identity or size != opened.st_size:
            raise WorkbenchCodeError("Agent Mesh package source changed during fingerprinting")
    except OSError as exc:
        raise WorkbenchCodeError("Agent Mesh package source could not be read") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    return digest.digest(), size
