"""Owner-aware write lock for the agent-mesh pipeline."""
from __future__ import annotations

import errno
import os
import secrets
import shutil
import socket
import stat
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

try:
    import fcntl
except ImportError:  # pragma: no cover - POSIX CI covers the lock hardening path.
    fcntl = None  # type: ignore[assignment]

OwnerStatus = Literal["live", "stale_pid_dead", "stale_age_exceeded", "cannot_verify"]
WriterLockState = Literal[
    "absent",
    "initializing",
    "live",
    "stale",
    "unverifiable",
    "ownerless",
    "invalid",
]

STALE_LOCK_SECONDS = 600
LOCK_METADATA_GRACE_SECONDS = 0.25
MAX_LOCK_OWNER_BYTES = 4 * 1024
OS_LOCK_PROTOCOL = "os-lock-v1"
DIRECTORY_LOCK_PROTOCOL = "directory-lock-v1"
_ACTIVE_LOCKS_LOCK = threading.Lock()


def _read_boot_id(*, timeout_seconds: float = 2.0) -> str:
    """Return a system identifier that changes at every boot.

    Used to detect PID reuse across reboots: if our recorded boot_id differs from
    the current boot_id, any same-host PID liveness check is unreliable and the
    lock should be treated as stale (boot wiped the prior owner regardless of pid).

    Linux: /proc/sys/kernel/random/boot_id
    macOS: sysctl kern.boottime epoch (best stdlib-only approximation)
    Other: empty string (boot_id check is best-effort)
    """
    proc_path = Path("/proc/sys/kernel/random/boot_id")
    try:
        return proc_path.read_text(encoding="utf-8").strip()
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["sysctl", "-n", "kern.boottime"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    return ""


class MeshLockError(RuntimeError):
    """Base exception for mail lock failures."""


class MeshLockTimeout(MeshLockError):
    """Raised when a live or unverifiable lock outlives the retry budget."""


@dataclass(frozen=True)
class LockHandle:
    """Acquired lock metadata."""

    lock_dir: Path
    queue_depth: int
    lock_file_fd: int | None = None
    _capability: str = field(default="", repr=False, compare=False)

    def release(self, last_event_seq: int | None = None) -> None:
        if not _consume_lock_handle(self):
            return
        release(self.lock_dir, last_event_seq=last_event_seq, lock_file_fd=self.lock_file_fd)


@dataclass(frozen=True)
class _ActiveLock:
    path: Path
    pid: int
    thread_id: int
    lock_file_fd: int | None


_ACTIVE_LOCKS: dict[str, _ActiveLock] = {}


@dataclass(frozen=True)
class LockOwner:
    """Parsed owner.txt fields."""

    pid: int | None
    hostname: str | None
    start_utc: str | None
    last_event_seq: str | None
    boot_id: str | None
    lock_protocol: str | None


@dataclass(frozen=True)
class WriterLockObservation:
    """Content-free, mutation-free observation of writer coordination state."""

    state: WriterLockState
    owner_status: OwnerStatus | Literal["missing", "invalid"] | None
    metadata_complete: bool
    retry_after_ms: int | None
    safe_to_retry: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "owner_status": self.owner_status,
            "metadata_complete": self.metadata_complete,
            "retry_after_ms": self.retry_after_ms,
            "safe_to_retry": self.safe_to_retry,
        }


def acquire(lock_dir: str | Path, retries: int = 200, retry_ms: int = 50) -> LockHandle:
    """Acquire the repo-local mail lock using atomic mkdir."""
    path = Path(lock_dir)
    queue_depth = 0

    for _ in range(retries + 1):
        lock_file_fd = _try_acquire_lock_file(path)
        if lock_file_fd is None:
            queue_depth += 1
            time.sleep(retry_ms / 1000)
            continue

        try:
            path.mkdir()
        except FileExistsError:
            queue_depth += 1
            owner = _read_owner(path)
            if (
                lock_file_fd >= 0
                and owner.lock_protocol == OS_LOCK_PROTOCOL
                and not _path_has_active_lock(path)
            ):
                # Holding the supported OS lock proves that no current-protocol
                # writer owns this diagnostic directory. This remains safe even
                # if the recorded PID has since been reused.
                force_unlock(path, operator_action=True)
                _release_lock_file(lock_file_fd)
                continue
            owner_status = check_owner(path)
            if owner_status in {"stale_pid_dead", "stale_age_exceeded"}:
                force_unlock(path, operator_action=True)
                _release_lock_file(lock_file_fd)
                continue
            _release_lock_file(lock_file_fd)
            time.sleep(retry_ms / 1000)
            continue

        try:
            _write_owner(path, last_event_seq=None, lock_file_fd=lock_file_fd)
            _fsync_dir(path.parent)
        except BaseException:
            force_unlock(path, operator_action=True)
            _release_lock_file(lock_file_fd)
            raise
        capability = secrets.token_urlsafe(32)
        handle = LockHandle(
            lock_dir=path,
            queue_depth=queue_depth,
            lock_file_fd=lock_file_fd,
            _capability=capability,
        )
        with _ACTIVE_LOCKS_LOCK:
            _ACTIVE_LOCKS[capability] = _ActiveLock(
                path=path.resolve(),
                pid=os.getpid(),
                thread_id=threading.get_ident(),
                lock_file_fd=lock_file_fd,
            )
        return handle

    raise MeshLockTimeout(f"could not acquire live mail lock: {path}")


def is_active_lock_handle(handle: LockHandle, expected_path: str | Path) -> bool:
    """Return whether this exact factory-minted handle owns the lock in this thread."""

    if not handle._capability:
        return False
    with _ACTIVE_LOCKS_LOCK:
        active = _ACTIVE_LOCKS.get(handle._capability)
    return bool(
        active is not None
        and active.path == Path(expected_path).resolve()
        and active.pid == os.getpid()
        and active.thread_id == threading.get_ident()
        and active.lock_file_fd == handle.lock_file_fd
        and handle.lock_dir.resolve() == active.path
        and active.path.is_dir()
    )


def _consume_lock_handle(handle: LockHandle) -> bool:
    """Atomically revoke this exact active capability before releasing its resources."""

    if not handle._capability:
        return False
    with _ACTIVE_LOCKS_LOCK:
        active = _ACTIVE_LOCKS.get(handle._capability)
        if (
            active is None
            or active.path != handle.lock_dir.resolve()
            or active.pid != os.getpid()
            or active.thread_id != threading.get_ident()
            or active.lock_file_fd != handle.lock_file_fd
        ):
            return False
        del _ACTIVE_LOCKS[handle._capability]
    return True


def _consume_lock_handles_for_path(path: Path) -> list[int | None]:
    """Revoke process-local capabilities invalidated by an explicit path unlock."""

    resolved = path.resolve()
    with _ACTIVE_LOCKS_LOCK:
        capabilities = [
            capability
            for capability, active in _ACTIVE_LOCKS.items()
            if active.path == resolved
        ]
        active_fds = [
            _ACTIVE_LOCKS.pop(capability).lock_file_fd for capability in capabilities
        ]
    return active_fds


def _path_has_active_lock(path: Path) -> bool:
    resolved = path.resolve()
    with _ACTIVE_LOCKS_LOCK:
        return any(active.path == resolved for active in _ACTIVE_LOCKS.values())


def release(
    lock_dir: str | Path,
    last_event_seq: int | None = None,
    lock_file_fd: int | None = None,
) -> None:
    """Release the lock after recording the latest event sequence for diagnostics."""
    path = Path(lock_dir)
    try:
        if not path.exists():
            return
        _write_owner(
            path,
            last_event_seq=last_event_seq,
            lock_file_fd=lock_file_fd,
        )
        owner_path = path / "owner.txt"
        if owner_path.exists():
            owner_path.unlink()
        _fsync_dir(path)
        path.rmdir()
        _fsync_dir(path.parent)
    finally:
        _release_lock_file(lock_file_fd)


def check_owner(
    lock_dir: str | Path,
    *,
    boot_id_timeout_seconds: float = 2.0,
) -> OwnerStatus:
    """Return the lock owner status using the stale-lock rules.

    Detect PID reuse across reboots via boot_id. If the recorded boot_id differs
    from the current boot_id, the prior process cannot exist, so treat it as
    stale_pid_dead regardless of what os.kill reports.
    """
    path = Path(lock_dir)
    owner = _read_owner(path)
    local_hostname = socket.gethostname()
    current_boot_id = _read_boot_id(timeout_seconds=boot_id_timeout_seconds)

    if owner.hostname == local_hostname and owner.pid is not None:
        # Boot-id check first: if known and changed, the lock is provably stale.
        if owner.boot_id and current_boot_id and owner.boot_id != current_boot_id:
            return "stale_pid_dead"
        return "live" if _pid_is_alive(owner.pid) else "stale_pid_dead"

    age = time.time() - _mtime(path)
    if age > STALE_LOCK_SECONDS:
        return "stale_age_exceeded"
    return "cannot_verify"


def observe_writer_lock(lock_dir: str | Path) -> WriterLockObservation:
    """Inspect writer metadata without creating, acquiring, repairing, or deleting it."""

    path = Path(lock_dir)
    try:
        lock_stat = path.lstat()
    except FileNotFoundError:
        return WriterLockObservation(
            state="absent",
            owner_status=None,
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )
    except OSError:
        return WriterLockObservation(
            state="invalid",
            owner_status="invalid",
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )
    if not stat.S_ISDIR(lock_stat.st_mode):
        return WriterLockObservation(
            state="invalid",
            owner_status="invalid",
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )

    owner_path = path / "owner.txt"
    try:
        owner_stat = owner_path.lstat()
    except FileNotFoundError:
        age = max(0.0, time.time() - lock_stat.st_mtime)
        initializing = age <= LOCK_METADATA_GRACE_SECONDS
        return WriterLockObservation(
            state="initializing" if initializing else "ownerless",
            owner_status="missing",
            metadata_complete=False,
            retry_after_ms=(
                max(1, round((LOCK_METADATA_GRACE_SECONDS - age) * 1000))
                if initializing
                else None
            ),
            safe_to_retry=initializing,
        )
    except OSError:
        return WriterLockObservation(
            state="invalid",
            owner_status="invalid",
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )
    if not stat.S_ISREG(owner_stat.st_mode) or owner_stat.st_size > MAX_LOCK_OWNER_BYTES:
        return WriterLockObservation(
            state="invalid",
            owner_status="invalid",
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )

    owner = _read_owner(path)
    if owner.pid is None or not owner.hostname:
        return WriterLockObservation(
            state="ownerless",
            owner_status="invalid",
            metadata_complete=False,
            retry_after_ms=None,
            safe_to_retry=False,
        )
    status = check_owner(path, boot_id_timeout_seconds=0.05)
    if status == "live":
        state: WriterLockState = "live"
        retry_after_ms = 100
        safe_to_retry = True
    elif status in {"stale_pid_dead", "stale_age_exceeded"}:
        state = "stale"
        retry_after_ms = None
        safe_to_retry = False
    else:
        state = "unverifiable"
        retry_after_ms = 250
        safe_to_retry = True
    return WriterLockObservation(
        state=state,
        owner_status=status,
        metadata_complete=True,
        retry_after_ms=retry_after_ms,
        safe_to_retry=safe_to_retry,
    )


def force_unlock(lock_dir: str | Path, operator_action: bool = True) -> None:
    """Remove an existing lock directory.

    `operator_action` is retained in the public API because different-host recent locks require
    an explicit operator path. Internal stale releases pass through the same primitive.
    """
    if not operator_action:
        status = check_owner(lock_dir)
        if status == "live" or status == "cannot_verify":
            raise MeshLockError(f"refusing to force-unlock {status} lock: {lock_dir}")

    path = Path(lock_dir)
    active_fds = _consume_lock_handles_for_path(path)
    try:
        if path.exists():
            shutil.rmtree(path)
            _fsync_dir(path.parent)
    finally:
        for active_fd in active_fds:
            _release_lock_file(active_fd)


def _write_owner(
    lock_dir: Path,
    last_event_seq: int | None,
    *,
    lock_file_fd: int | None,
) -> None:
    lock_dir.mkdir(exist_ok=True)
    owner_path = lock_dir / "owner.txt"
    lines = [
        f"pid={os.getpid()}",
        f"hostname={socket.gethostname()}",
        f"start_utc={datetime.now(UTC).replace(microsecond=0).isoformat().replace('+00:00', 'Z')}",
        f"last_event_seq={'' if last_event_seq is None else last_event_seq}",
        f"boot_id={_read_boot_id()}",
        (
            f"lock_protocol={OS_LOCK_PROTOCOL}"
            if lock_file_fd is not None and lock_file_fd >= 0
            else f"lock_protocol={DIRECTORY_LOCK_PROTOCOL}"
        ),
    ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    temporary = lock_dir / f".owner.{secrets.token_hex(8)}.tmp"
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError(errno.EIO, "cannot write writer-lock owner metadata")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, owner_path)
        _fsync_dir(lock_dir)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _read_owner(lock_dir: Path) -> LockOwner:
    fields: dict[str, str] = {}
    owner_path = lock_dir / "owner.txt"
    descriptor: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(owner_path, flags)
        owner_stat = os.fstat(descriptor)
        if not stat.S_ISREG(owner_stat.st_mode) or owner_stat.st_size > MAX_LOCK_OWNER_BYTES:
            raise OSError(errno.EINVAL, "invalid writer-lock owner metadata")
        payload = os.read(descriptor, MAX_LOCK_OWNER_BYTES + 1)
        if len(payload) > MAX_LOCK_OWNER_BYTES:
            raise OSError(errno.EFBIG, "writer-lock owner metadata is too large")
        text = payload.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return LockOwner(
            pid=None,
            hostname=None,
            start_utc=None,
            last_event_seq=None,
            boot_id=None,
            lock_protocol=None,
        )
    finally:
        if descriptor is not None:
            os.close(descriptor)

    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key] = value

    pid: int | None
    try:
        pid = int(fields["pid"])
    except (KeyError, ValueError):
        pid = None

    return LockOwner(
        pid=pid,
        hostname=fields.get("hostname"),
        start_utc=fields.get("start_utc"),
        last_event_seq=fields.get("last_event_seq"),
        boot_id=fields.get("boot_id"),
        lock_protocol=fields.get("lock_protocol"),
    )


def _pid_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
        if exc.errno == errno.EPERM:
            return True
        raise
    return True


def _try_acquire_lock_file(lock_dir: Path) -> int | None:
    if fcntl is None:
        return -1
    lock_file = lock_dir.parent / f"{lock_dir.name}.fd"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o666)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise
    return fd


def _release_lock_file(lock_file_fd: int | None) -> None:
    if lock_file_fd is None or lock_file_fd < 0:
        return
    try:
        if fcntl is not None:
            fcntl.flock(lock_file_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_file_fd)


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
