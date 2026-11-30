"""Trusted, local, synchronous host boundary. This is NOT an MCP execute tool.

The embedding host authenticates its identity before calling bind; none of this
module's providers, identity fields or callbacks may be selected by tool input.
Callbacks are trusted application services and must not retain borrowed snapshot
objects. Only detached JSON results leave run(). No registration/recovery occurs.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from pathlib import Path
import time
from typing import Any, Callable

from agent_mesh.config import AgentMeshConfig, load_config
from agent_mesh.core.lock import LockHandle, acquire, is_active_lock_handle
from agent_mesh.core.mcp_host_state import FileHostStateStore, HostStateError
from agent_mesh.core.mcp_session import (
    CapabilityGrantWitness, SessionBinding, SessionAuthorityError,
    TrustedSessionSnapshot, bind_trusted_session,
)
from agent_mesh.store.read_model import CanonicalEventSnapshot, ReadModelUnavailable, capture_event_snapshot


class HostBoundaryError(SessionAuthorityError):
    """Closed diagnostics with no canonical payload or filesystem path."""


@dataclass(frozen=True)
class SnapshotBounds:
    max_bytes: int = 16 * 1024 * 1024
    max_events: int = 50_000
    timeout_seconds: float = 5.0
    max_result_bytes: int = 32 * 1024

    def __post_init__(self):
        if (type(self.max_result_bytes) is not int or self.max_result_bytes <= 0
                or type(self.max_bytes) is not int or self.max_bytes <= 0
                or type(self.max_events) is not int or self.max_events <= 0
                or isinstance(self.timeout_seconds, bool)
                or not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0):
            raise HostBoundaryError("invalid_snapshot_bounds")


class LockedSessionContext:
    """Borrowed INTERNAL callback context, valid only on the lock owner's thread."""

    def __init__(self, snapshot: TrustedSessionSnapshot, binding: SessionBinding,
                 handle: LockHandle, lock_path: Path, *, recapture=None,
                 cursor_signing_key: bytes | None = None):
        self._snapshot = snapshot
        self._binding = binding
        self._handle = handle
        self._lock_path = lock_path
        self._closed = False
        self._recapture = recapture
        self._cursor_signing_key = cursor_signing_key

    def require_active(self) -> None:
        if (self._closed or not isinstance(self._handle, LockHandle)
                or not is_active_lock_handle(self._handle, self._lock_path)):
            raise HostBoundaryError("lock_authority_unavailable")

    def recapture_canonical(self, *, require_unchanged: bool = False,
                            allow_pending_journal: bool = False) -> CanonicalEventSnapshot:
        """Verify current bytes using the ORIGINAL host bounds and deadline.

        The initial borrowed snapshot never changes. New appends are allowed only
        without require_unchanged; a prewrite guard must set that flag. Pending
        journals may be ignored only for post-append canonical commitment evidence,
        never admission or recovery. Returned records grant no write authority.
        """
        self.require_active()
        if (self._recapture is None or type(require_unchanged) is not bool
                or type(allow_pending_journal) is not bool
                or (require_unchanged and allow_pending_journal)):
            raise HostBoundaryError("canonical_recapture_invalid")
        result = self._recapture(require_unchanged, allow_pending_journal)
        self.require_active()
        return result

    @property
    def snapshot(self) -> TrustedSessionSnapshot:
        self.require_active()
        return self._snapshot

    @property
    def config(self) -> AgentMeshConfig:
        return self.snapshot.config

    @property
    def records(self):
        return self.snapshot.records

    @property
    def binding(self) -> SessionBinding:
        self.require_active()
        return self._binding

    @property
    def lock_handle(self) -> LockHandle:
        self.require_active()
        return self._handle

    def sign_change_cursor(self, payload: bytes) -> bytes:
        """Authenticate an internal cursor using protected, host-owned durable keying."""
        self.require_active()
        if self._cursor_signing_key is None:
            raise HostBoundaryError("cursor_signing_unavailable")
        if type(payload) is not bytes or len(payload) > 4096:
            raise HostBoundaryError("cursor_payload_invalid")
        return hmac.new(self._cursor_signing_key,
                        b"agent-mesh.mcp-change-cursor.v1\x00" + payload,
                        hashlib.sha256).digest()

    def verify_change_cursor(self, payload: bytes, tag: bytes) -> bool:
        self.require_active()
        if type(tag) is not bytes or len(tag) != 32:
            return False
        return hmac.compare_digest(self.sign_change_cursor(payload), tag)


class TrustedMCPHost:
    """Host-owned provider wiring and optional durable rollback fence.

    Pins paths from protected initial configuration; loads current configuration
    again under the canonical events-directory lock on every call. A restart does
    not preserve the in-memory high-water mark. An explicitly provisioned state
    adapter can retain a prefix and cursor key across restarts. It also fences
    an entire run before its callback, leaving outcome unknown after a crash or
    callback failure until an operator resolves it. Selecting and protecting
    the state root remains the embedding host's responsibility. The lock
    protects cooperating writers, not hostile same-UID processes.
    """

    def __init__(self, project_root: Path, *,
                 config_loader: Callable[[Path], AgentMeshConfig] = load_config,
                 grant_provider: Callable[[AgentMeshConfig], CapabilityGrantWitness] | None = None,
                 bounds: SnapshotBounds = SnapshotBounds(),
                 cursor_signing_key: bytes | None = None,
                 durable_state: FileHostStateStore | None = None):
        self._root = Path(project_root).resolve()
        self._config_loader = config_loader
        self._grant_provider = grant_provider or (lambda config: CapabilityGrantWitness())
        self._bounds = bounds
        if (cursor_signing_key is not None and
                (type(cursor_signing_key) is not bytes or not 32 <= len(cursor_signing_key) <= 64)):
            raise HostBoundaryError("cursor_signing_key_invalid")
        if durable_state is not None and cursor_signing_key is not None:
            raise HostBoundaryError("cursor_signing_key_conflict")
        if durable_state is not None:
            try:
                durable_state.require_external_project(self._root)
            except HostStateError as exc:
                raise HostBoundaryError(str(exc)) from None
        self._cursor_signing_key = cursor_signing_key
        self._durable_state = durable_state
        initial = self._load_config()
        self._paths = self._config_paths(initial)
        if self._paths[0] != self._root:
            raise HostBoundaryError("store_path_mismatch")
        self._lock_path = initial.events_path.parent.resolve() / ".mail-lock"
        self._prefix_bytes = 0
        self._prefix_sha256 = hashlib.sha256(b"").hexdigest()

    def _load_config(self):
        try:
            return self._config_loader(self._root)
        except Exception:
            raise HostBoundaryError("host_configuration_unavailable") from None

    @staticmethod
    def _config_paths(config):
        try:
            paths = (config.project_root.resolve(), config.agent_dir.resolve(), config.events_path.resolve())
        except (OSError, ValueError, AttributeError):
            raise HostBoundaryError("store_path_unavailable") from None
        if paths[2].parent != paths[1]:
            raise HostBoundaryError("unsupported_canonical_lock_layout")
        return paths

    def _locked(self, callback):
        bounds = self._bounds
        deadline = time.monotonic() + bounds.timeout_seconds
        # Bound lock waiting too. acquire's stale-lock cleanup never recovers events.
        try:
            handle = acquire(self._lock_path, retries=max(0, int(bounds.timeout_seconds * 20)), retry_ms=50)
        except Exception:
            raise HostBoundaryError("canonical_lock_unavailable") from None
        try:
            if not is_active_lock_handle(handle, self._lock_path):
                raise HostBoundaryError("lock_authority_unavailable")
            config = self._load_config()
            if self._config_paths(config) != self._paths:
                raise HostBoundaryError("store_path_mismatch")
            if any(config.events_path.parent.glob(".events-journal-*")):
                raise HostBoundaryError("canonical_recovery_required")
            try:
                canonical = capture_event_snapshot(config, max_bytes=bounds.max_bytes,
                    max_events=bounds.max_events, deadline_monotonic=deadline,
                    retain_source_bytes=True)
            except (ReadModelUnavailable, OSError, ValueError):
                raise HostBoundaryError("canonical_source_unavailable") from None
            if (canonical.source_log_bytes < self._prefix_bytes or
                    hashlib.sha256(canonical.source_bytes[:self._prefix_bytes]).hexdigest() != self._prefix_sha256):
                raise HostBoundaryError("canonical_prefix_changed")
            try:
                grant = self._grant_provider(config)
            except Exception:
                raise HostBoundaryError("host_authorization_unavailable") from None
            snapshot = TrustedSessionSnapshot(config, canonical.records, True, True, grant)
            if time.monotonic() >= deadline:
                raise HostBoundaryError("snapshot_deadline_exceeded")
            if not is_active_lock_handle(handle, self._lock_path):
                raise HostBoundaryError("lock_authority_unavailable")
            # Record every successfully observed prefix even if the domain callback fails.
            cursor_key = self._cursor_signing_key
            if self._durable_state is not None:
                try:
                    cursor_key = self._durable_state.observe(
                        config.store_id, canonical.source_bytes, deadline_monotonic=deadline)
                except HostStateError as exc:
                    raise HostBoundaryError(str(exc)) from None
            if time.monotonic() >= deadline:
                raise HostBoundaryError("snapshot_deadline_exceeded")
            self._prefix_bytes = canonical.source_log_bytes
            self._prefix_sha256 = canonical.source_log_sha256
            return callback(snapshot, handle, canonical, bounds, deadline, cursor_key)
        finally:
            handle.release()

    def bind(self, *, participant: str, instance_id: str, public_handle: str) -> SessionBinding:
        """Bind only identity already authenticated by the trusted embedding host."""
        return self._locked(lambda snapshot, handle, canonical, bounds, deadline, cursor_key: bind_trusted_session(snapshot,
            participant=participant, instance_id=instance_id, public_handle=public_handle))

    def run(self, binding: SessionBinding, callback: Callable[[LockedSessionContext], Any]) -> Any:
        """Revalidate then call an INTERNAL service under the continuously held lock."""
        def protected(snapshot, handle, original, bounds, deadline, cursor_key):
            binding.require_current(snapshot)
            if self._durable_state is not None:
                try:
                    self._durable_state.begin_run(
                        snapshot.config.store_id, original.source_bytes, cursor_key,
                        deadline_monotonic=deadline)
                except HostStateError as exc:
                    raise HostBoundaryError(str(exc)) from None
                if time.monotonic() >= deadline:
                    raise HostBoundaryError("snapshot_deadline_exceeded")

            def recapture(require_unchanged, allow_pending_journal):
                if not is_active_lock_handle(handle, self._lock_path):
                    raise HostBoundaryError("lock_authority_unavailable")
                config = self._load_config()
                if self._config_paths(config) != self._paths:
                    raise HostBoundaryError("store_path_mismatch")
                if not allow_pending_journal and any(config.events_path.parent.glob(".events-journal-*")):
                    raise HostBoundaryError("canonical_recovery_required")
                try:
                    current = capture_event_snapshot(config, max_bytes=bounds.max_bytes,
                        max_events=bounds.max_events, deadline_monotonic=deadline,
                        retain_source_bytes=True)
                except (ReadModelUnavailable, OSError, ValueError):
                    raise HostBoundaryError("canonical_source_unavailable") from None
                for size, digest in ((original.source_log_bytes, original.source_log_sha256),
                                     (self._prefix_bytes, self._prefix_sha256)):
                    if (current.source_log_bytes < size
                            or hashlib.sha256(current.source_bytes[:size]).hexdigest() != digest):
                        raise HostBoundaryError("canonical_prefix_changed")
                if require_unchanged and current.source_log_sha256 != original.source_log_sha256:
                    raise HostBoundaryError("canonical_boundary_changed")
                if require_unchanged:
                    try:
                        grant = self._grant_provider(config)
                    except Exception:
                        raise HostBoundaryError("host_authorization_unavailable") from None
                    binding.require_current(TrustedSessionSnapshot(
                        config, current.records, True, True, grant))
                    if time.monotonic() >= deadline:
                        raise HostBoundaryError("snapshot_deadline_exceeded")
                if not is_active_lock_handle(handle, self._lock_path):
                    raise HostBoundaryError("lock_authority_unavailable")
                if self._durable_state is not None:
                    try:
                        self._durable_state.verify_pending(
                            config.store_id, current.source_bytes, cursor_key,
                            deadline_monotonic=deadline)
                    except HostStateError as exc:
                        raise HostBoundaryError(str(exc)) from None
                if time.monotonic() >= deadline:
                    raise HostBoundaryError("snapshot_deadline_exceeded")
                self._prefix_bytes = current.source_log_bytes
                self._prefix_sha256 = current.source_log_sha256
                return current

            context = LockedSessionContext(snapshot, binding, handle, self._lock_path,
                                           recapture=recapture,
                                           cursor_signing_key=cursor_key)
            try:
                context.require_active()
                try:
                    result = callback(context)
                except HostBoundaryError:
                    raise
                except Exception:
                    # A callback may already have committed. This is NOT a
                    # not-committed receipt or permission to retry automatically.
                    raise HostBoundaryError("callback_failed_outcome_unknown") from None
                context.require_active()
                # No lazy generator, coroutine, snapshot, lock handle or mutable
                # borrowed source escapes as a supposedly protected future action.
                try:
                    encoded = json.dumps(result, allow_nan=False)
                    if len(encoded.encode("utf-8")) > bounds.max_result_bytes:
                        raise HostBoundaryError("callback_result_too_large_outcome_unknown")
                    detached = json.loads(encoded)
                except HostBoundaryError:
                    raise
                except (TypeError, ValueError):
                    raise HostBoundaryError("callback_result_not_json_outcome_unknown") from None
                if self._durable_state is not None:
                    # A callback can append again after any earlier recapture.
                    # Only the final complete snapshot may clear its fence.
                    complete = recapture(False, False)
                    try:
                        self._durable_state.finish_run(
                            snapshot.config.store_id, complete.source_bytes, cursor_key,
                            deadline_monotonic=deadline)
                    except HostStateError as exc:
                        raise HostBoundaryError(str(exc)) from None
                    if time.monotonic() >= deadline:
                        raise HostBoundaryError("snapshot_deadline_exceeded")
                return detached
            finally:
                context._closed = True
        return self._locked(protected)
