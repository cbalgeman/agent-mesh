"""Source-only, fail-closed one-launch grant reservation primitive.

The embedding broker must authenticate the human issuer, protect this state from
agent code running as the same OS account, and reconcile the native run before
it can offer a grant. This module neither issues grants nor launches children.
In particular, a reservation is never refunded from a missing result or a
canonical dispatch terminal event.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat

from agent_mesh.workbench_service import (
    WorkbenchOwnershipError, _atomic_write, _bounded_regular_file_at,
    _private_advisory_lock,
)


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_STATE_FILE = "mcp-grant-ledger.json"
_STATE_SCHEMA = "agent-mesh.mcp-grant-ledger.v1"
_MAX_STATE_BYTES = 8192


class GrantLedgerError(ValueError):
    """Closed diagnostic without private grant or runtime data."""


@dataclass(frozen=True)
class GrantPolicy:
    """Human-reviewed, exact single-store and single-profile policy snapshot."""

    grant_id: str
    store_id: str
    profile_name: str
    profile_revision_sha256: str
    code_revision_sha256: str
    participant: str
    instance_id: str
    purpose: str
    role: str
    permission_mode: str
    authentication_mode: str
    billing_mode: str
    issuer: str
    issued_at: datetime
    expires_at: datetime
    revocation_generation: int = 0

    def __post_init__(self) -> None:
        values = (self.grant_id, self.store_id, self.profile_name, self.participant,
                  self.instance_id, self.purpose, self.role, self.permission_mode,
                  self.authentication_mode, self.billing_mode, self.issuer)
        if (any(type(value) is not str or not value or len(value) > 128 for value in values)
                or any(type(value) is not str or not _DIGEST.fullmatch(value) for value in
                       (self.profile_revision_sha256, self.code_revision_sha256))
                or type(self.revocation_generation) is not int or self.revocation_generation < 0
                or not isinstance(self.issued_at, datetime)
                or not isinstance(self.expires_at, datetime)
                or self.issued_at.utcoffset() is None or self.expires_at.utcoffset() is None
                or self.expires_at.astimezone(timezone.utc) <=
                   self.issued_at.astimezone(timezone.utc)
                or (self.expires_at.astimezone(timezone.utc) -
                    self.issued_at.astimezone(timezone.utc)) > timedelta(hours=24)):
            raise GrantLedgerError("invalid_grant_policy")
        object.__setattr__(self, "issued_at", self.issued_at.astimezone(timezone.utc))
        object.__setattr__(self, "expires_at", self.expires_at.astimezone(timezone.utc))


@dataclass(frozen=True)
class GrantLaunchScope:
    """Trusted host's frozen dispatch inputs, never MCP tool arguments."""

    store_id: str
    profile_name: str
    profile_revision_sha256: str
    code_revision_sha256: str
    participant: str
    instance_id: str
    purpose: str
    role: str
    permission_mode: str
    authentication_mode: str
    billing_mode: str
    parent_operation_key: str
    run_id: str


@dataclass(frozen=True)
class GrantReservation:
    """One exact parent/run consumes the pilot's total slot conservatively."""

    policy: GrantPolicy
    parent_operation_key: str
    run_id: str


def reserve_one_launch(policy: GrantPolicy, scope: GrantLaunchScope, *, now: datetime,
                       prior: GrantReservation | None = None,
                       revoked_generation: int | None = None) -> GrantReservation:
    """Validate a reservation transition; caller must durably commit before prelaunch.

    This pure operation deliberately has no refund or concurrency-release path.
    A protected broker ledger must serialize this transition with revocation and
    persist it before a runtime launch. A replay returns the same reservation
    only for its exact parent and run, after current policy validation.
    """
    if (not isinstance(policy, GrantPolicy) or not isinstance(scope, GrantLaunchScope)
            or not isinstance(now, datetime) or now.utcoffset() is None
            or type(revoked_generation) not in (int, type(None))):
        raise GrantLedgerError("grant_context_invalid")
    if revoked_generation is not None and revoked_generation >= policy.revocation_generation:
        raise GrantLedgerError("grant_revoked")
    if now.astimezone(timezone.utc) < policy.issued_at.astimezone(timezone.utc):
        raise GrantLedgerError("grant_not_yet_valid")
    if now.astimezone(timezone.utc) >= policy.expires_at.astimezone(timezone.utc):
        raise GrantLedgerError("grant_expired")
    for name in ("store_id", "profile_name", "profile_revision_sha256", "code_revision_sha256",
                 "participant", "instance_id", "purpose", "role", "permission_mode",
                 "authentication_mode", "billing_mode"):
        if getattr(policy, name) != getattr(scope, name):
            raise GrantLedgerError("grant_scope_mismatch")
    if (type(scope.parent_operation_key) is not str
            or _TOKEN.fullmatch(scope.parent_operation_key) is None
            or type(scope.run_id) is not str or _TOKEN.fullmatch(scope.run_id) is None):
        raise GrantLedgerError("grant_context_invalid")
    if prior is None:
        return GrantReservation(policy, scope.parent_operation_key, scope.run_id)
    if (not isinstance(prior, GrantReservation) or prior.policy != policy
            or prior.parent_operation_key != scope.parent_operation_key
            or prior.run_id != scope.run_id):
        raise GrantLedgerError("grant_exhausted_or_conflict")
    return prior


class FileGrantLedger:
    """Optional one-grant storage adapter; the broker must protect its root.

    File permissions and advisory locking prevent accidental replacement and
    concurrent local writers, not rollback or same-UID attacker access. No
    production broker, human issuance surface, or refund proof exists here.
    """

    def __init__(self, root: Path):
        self._root = Path(root).expanduser().absolute()

    def require_external_project(self, project_root: Path) -> None:
        project = Path(project_root).resolve()
        if self._root == project or project in self._root.parents:
            raise GrantLedgerError("grant_ledger_scope_invalid")

    def _read(self, root_fd: int) -> tuple[GrantPolicy, GrantReservation | None, int | None] | None:
        state, payload = _bounded_regular_file_at(root_fd, _STATE_FILE, _MAX_STATE_BYTES)
        if state == "missing":
            return None
        if state != "ok" or payload is None:
            raise GrantLedgerError("grant_ledger_unavailable")
        try:
            info = os.stat(_STATE_FILE, dir_fd=root_fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                raise ValueError("unsafe grant state")
            value = json.loads(payload)
            if (type(value) is not dict or set(value) != {"schema", "policy", "reservation",
                                                      "revoked_generation"}
                    or value["schema"] != _STATE_SCHEMA or type(value["policy"]) is not dict
                    or set(value["policy"]) != set(GrantPolicy.__dataclass_fields__)
                    or (value["revoked_generation"] is not None and
                        (type(value["revoked_generation"]) is not int or
                         value["revoked_generation"] < 0))):
                raise ValueError("invalid grant state")
            raw = dict(value["policy"])
            raw["issued_at"] = datetime.fromisoformat(raw["issued_at"])
            raw["expires_at"] = datetime.fromisoformat(raw["expires_at"])
            policy = GrantPolicy(**raw)
            reservation = value["reservation"]
            if reservation is not None:
                if (type(reservation) is not dict or set(reservation) !=
                        {"parent_operation_key", "run_id"}
                        or any(type(part) is not str or _TOKEN.fullmatch(part) is None
                               for part in reservation.values())):
                    raise ValueError("invalid reservation")
                reservation = GrantReservation(policy, reservation["parent_operation_key"],
                                               reservation["run_id"])
            return policy, reservation, value["revoked_generation"]
        except (ValueError, TypeError, KeyError, OSError, OverflowError):
            raise GrantLedgerError("grant_ledger_unavailable") from None

    @staticmethod
    def _serialize(policy: GrantPolicy, reservation: GrantReservation | None,
                   revoked_generation: int | None) -> bytes:
        raw = asdict(policy)
        raw["issued_at"] = policy.issued_at.isoformat()
        raw["expires_at"] = policy.expires_at.isoformat()
        value = {"schema": _STATE_SCHEMA, "policy": raw,
                 "reservation": None if reservation is None else {
                     "parent_operation_key": reservation.parent_operation_key,
                     "run_id": reservation.run_id},
                 "revoked_generation": revoked_generation}
        encoded = (json.dumps(value, sort_keys=True) + "\n").encode()
        if len(encoded) > _MAX_STATE_BYTES:
            raise GrantLedgerError("grant_ledger_size_invalid")
        return encoded

    def _write(self, policy: GrantPolicy, reservation: GrantReservation | None,
               revoked_generation: int | None) -> None:
        encoded = self._serialize(policy, reservation, revoked_generation)
        _atomic_write(self._root / _STATE_FILE, encoded, mode=0o600)

    def _locked(self, callback):
        try:
            with _private_advisory_lock(self._root, ".mcp-grant-ledger-lock") as root_fd:
                info = os.fstat(root_fd)
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise GrantLedgerError("grant_ledger_unavailable")
                return callback(root_fd)
        except (OSError, WorkbenchOwnershipError):
            raise GrantLedgerError("grant_ledger_unavailable") from None

    def provision(self, policy: GrantPolicy) -> None:
        """Low-level storage operation; caller must prove direct human authority."""
        if not isinstance(policy, GrantPolicy):
            raise GrantLedgerError("invalid_grant_policy")
        # A successful issue must leave enough space for any valid reservation.
        worst_reservation = GrantReservation(policy, "x" * 128, "x" * 128)
        self._serialize(policy, worst_reservation, None)
        self._serialize(policy, worst_reservation, policy.revocation_generation)

        def create(root_fd: int) -> None:
            if self._read(root_fd) is not None:
                raise GrantLedgerError("grant_already_provisioned")
            self._write(policy, None, None)

        self._locked(create)

    def reserve(self, policy: GrantPolicy, scope: GrantLaunchScope, *,
                now: datetime) -> GrantReservation:
        """Atomically persist one exact reservation before prelaunch."""
        def commit(root_fd: int) -> GrantReservation:
            stored = self._read(root_fd)
            if stored is None:
                raise GrantLedgerError("grant_ledger_unavailable")
            current_policy, prior, revoked_generation = stored
            if policy != current_policy:
                raise GrantLedgerError("grant_policy_changed")
            reservation = reserve_one_launch(current_policy, scope, now=now,
                                             prior=prior, revoked_generation=revoked_generation)
            if prior is None:
                self._write(current_policy, reservation, revoked_generation)
            return reservation

        return self._locked(commit)

    def revoke(self, policy: GrantPolicy) -> None:
        """Low-level storage operation; caller must prove direct human authority."""
        def commit(root_fd: int) -> None:
            stored = self._read(root_fd)
            if stored is None:
                raise GrantLedgerError("grant_ledger_unavailable")
            current_policy, prior, revoked_generation = stored
            if policy != current_policy:
                raise GrantLedgerError("grant_policy_changed")
            if revoked_generation is None:
                self._write(current_policy, prior, current_policy.revocation_generation)

        self._locked(commit)
