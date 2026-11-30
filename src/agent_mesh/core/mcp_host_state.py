"""Optional, host-provisioned MCP cursor key and canonical prefix anchor.

This is a source-only storage component, not a production trust decision. The
embedding host must choose and protect the root outside the canonical store,
provision it once, and inject the adapter. A same-UID process that can replace
both this file and the event log is outside this adapter's protection.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time

from agent_mesh.workbench_service import (
    WorkbenchOwnershipError,
    _atomic_write,
    _bounded_regular_file_at,
    _private_advisory_lock,
)


_STATE_FILE = "mcp-host-state.json"
_MAX_STATE_BYTES = 1024
_SCHEMA = "agent-mesh.mcp-host-state.v2"
_HEX_256 = re.compile(r"[0-9a-f]{64}\Z")


class HostStateError(Exception):
    """A closed host diagnostic, never a filesystem path or stored key."""


class FileHostStateStore:
    """Explicitly injected, no-follow private-file adapter for one store.

    Provisioning is separate from ordinary observation. Missing state is never
    silently initialized by a restarted host. The canonical lock must already
    be held by the caller; this adapter serializes state-file access separately.
    """

    def __init__(self, root: Path):
        self._root = Path(root).expanduser().absolute()

    def require_external_project(self, project_root: Path) -> None:
        """Reject a known project-local anchor without selecting a host root."""
        project = Path(project_root).resolve()
        if self._root == project or project in self._root.parents:
            raise HostStateError("durable_host_state_scope_invalid")

    @staticmethod
    def _validate_inputs(store_id: str, source: bytes) -> None:
        if (type(store_id) is not str or not 1 <= len(store_id) <= 128
                or type(source) is not bytes):
            raise HostStateError("durable_host_state_invalid")

    def _read(self, root_fd: int) -> dict[str, object] | None:
        state, payload = _bounded_regular_file_at(root_fd, _STATE_FILE, _MAX_STATE_BYTES)
        if state == "missing":
            return None
        if state != "ok" or payload is None:
            raise HostStateError("durable_host_state_unavailable")
        try:
            info = os.stat(_STATE_FILE, dir_fd=root_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                raise ValueError("unsafe state file")
            value = json.loads(payload)
            if (type(value) is not dict or set(value) != {
                    "schema", "store_id", "prefix_bytes", "prefix_sha256", "cursor_key", "pending_run"}
                    or value["schema"] != _SCHEMA
                    or type(value["store_id"]) is not str
                    or type(value["prefix_bytes"]) is not int or value["prefix_bytes"] < 0
                    or type(value["prefix_sha256"]) is not str
                    or _HEX_256.fullmatch(value["prefix_sha256"]) is None
                    or type(value["cursor_key"]) is not str
                    or _HEX_256.fullmatch(value["cursor_key"]) is None
                    or type(value["pending_run"]) is not bool):
                raise ValueError("invalid state")
            if len(bytes.fromhex(value["cursor_key"])) != 32:
                raise ValueError("invalid cursor key")
            return value
        except (OSError, ValueError, TypeError, KeyError):
            raise HostStateError("durable_host_state_unavailable") from None

    def _locked(self, callback, *, deadline_monotonic: float | None = None):
        try:
            with _private_advisory_lock(self._root, ".mcp-host-state-lock",
                                        deadline_monotonic=deadline_monotonic) as root_fd:
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    raise HostStateError("snapshot_deadline_exceeded")
                info = os.fstat(root_fd)
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise HostStateError("durable_host_state_unavailable")
                return callback(root_fd)
        except (OSError, WorkbenchOwnershipError):
            diagnostic = ("snapshot_deadline_exceeded" if deadline_monotonic is not None
                          and time.monotonic() >= deadline_monotonic
                          else "durable_host_state_unavailable")
            raise HostStateError(diagnostic) from None

    def provision(self, store_id: str, source: bytes) -> None:
        """Explicit one-time trusted-host setup; never called by observation."""
        self._validate_inputs(store_id, source)

        def create(root_fd: int) -> None:
            if self._read(root_fd) is not None:
                raise HostStateError("durable_host_state_already_provisioned")
            value = {
                "schema": _SCHEMA,
                "store_id": store_id,
                "prefix_bytes": len(source),
                "prefix_sha256": hashlib.sha256(source).hexdigest(),
                "cursor_key": secrets.token_hex(32),
                "pending_run": False,
            }
            self._write(value)

        self._locked(create)

    def _write(self, value: dict[str, object]) -> None:
        _atomic_write(self._root / _STATE_FILE,
                      (json.dumps(value, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    def _check(self, root_fd: int, store_id: str, source: bytes, *, pending: bool) -> dict[str, object]:
        value = self._read(root_fd)
        if value is None:
            raise HostStateError("durable_host_state_unavailable")
        if value["store_id"] != store_id:
            raise HostStateError("durable_host_state_store_mismatch")
        if value["pending_run"] is not pending:
            raise HostStateError("durable_host_state_outcome_unknown")
        size = value["prefix_bytes"]
        if len(source) < size or hashlib.sha256(source[:size]).hexdigest() != value["prefix_sha256"]:
            raise HostStateError("canonical_prefix_changed")
        return value

    def observe(self, store_id: str, source: bytes, *, deadline_monotonic: float | None = None) -> bytes:
        """Check saved prefix and advance external appends only with no pending run."""
        self._validate_inputs(store_id, source)

        def check(root_fd: int) -> bytes:
            value = self._check(root_fd, store_id, source, pending=False)
            size = value["prefix_bytes"]
            if len(source) > size:
                value["prefix_bytes"] = len(source)
                value["prefix_sha256"] = hashlib.sha256(source).hexdigest()
                self._write(value)
            return bytes.fromhex(value["cursor_key"])

        return self._locked(check, deadline_monotonic=deadline_monotonic)

    def begin_run(self, store_id: str, source: bytes, key: bytes, *,
                  deadline_monotonic: float | None = None) -> None:
        """Persist the uncertainty fence before a host callback can mutate."""
        self._validate_inputs(store_id, source)
        if type(key) is not bytes or len(key) != 32:
            raise HostStateError("durable_host_state_unavailable")

        def begin(root_fd: int) -> None:
            value = self._check(root_fd, store_id, source, pending=False)
            if key != bytes.fromhex(value["cursor_key"]):
                raise HostStateError("durable_host_state_unavailable")
            value["pending_run"] = True
            self._write(value)

        self._locked(begin, deadline_monotonic=deadline_monotonic)

    def verify_pending(self, store_id: str, source: bytes, key: bytes, *,
                       deadline_monotonic: float | None = None) -> None:
        """Recapture may verify but never clear or advance a pending run."""
        self._validate_inputs(store_id, source)

        def check(root_fd: int) -> None:
            value = self._check(root_fd, store_id, source, pending=True)
            if key != bytes.fromhex(value["cursor_key"]):
                raise HostStateError("durable_host_state_unavailable")

        self._locked(check, deadline_monotonic=deadline_monotonic)

    def finish_run(self, store_id: str, source: bytes, key: bytes, *,
                   deadline_monotonic: float | None = None) -> None:
        """Atomically anchor the complete source and clear the pending fence."""
        self._validate_inputs(store_id, source)

        def finish(root_fd: int) -> None:
            value = self._check(root_fd, store_id, source, pending=True)
            if key != bytes.fromhex(value["cursor_key"]):
                raise HostStateError("durable_host_state_unavailable")
            value["prefix_bytes"] = len(source)
            value["prefix_sha256"] = hashlib.sha256(source).hexdigest()
            value["pending_run"] = False
            self._write(value)

        self._locked(finish, deadline_monotonic=deadline_monotonic)
