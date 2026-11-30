"""In-memory MCP session authority; no authentication, registration, or execution grant.

Only trusted host code may construct snapshots and call ``bind_trusted_session``.
It must first authenticate the integration, pin its configuration/store, and verify
that records are the complete canonical history at one consistent boundary. The
booleans below are explicit attestations by that host, NOT evidence a tool caller
can supply. Never deserialize these types from tool arguments. Revalidation must
run at the same locked snapshot as the addressed read or mutation it protects;
this pure primitive cannot close a caller's check/use race.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.agent_instances import (
    INSTANCE_EVENT_KINDS, AgentInstanceError, resolve_agent_instance_from_records,
)

from agent_mesh.dispatch.profiles import runtime_profile_revision

_SCHEMA = "agent-mesh.mcp-session-authority.v1"
_AUTHORITY_KINDS = INSTANCE_EVENT_KINDS - {
    "agent_instance_launch_bound", "agent_instance_launch_released",
}


class SessionAuthorityError(ValueError):
    """Privacy-safe failure: never includes source payloads or provider references."""


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False, allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True)
class CapabilityGrantWitness:
    """Host-supplied revision only; constructing this does not mint a grant."""
    status: str = "unavailable"
    revision_sha256: str | None = None
    reason_code: str | None = "host_authorization_unavailable"

    def __post_init__(self) -> None:
        if (self.status not in {"available", "denied", "unavailable"}
                or (self.revision_sha256 is not None and not re.fullmatch(
                    r"[0-9a-f]{64}", self.revision_sha256))
                or (self.status == "available" and (
                    self.revision_sha256 is None or self.reason_code is not None))
                or (self.status != "available" and (
                    not isinstance(self.reason_code, str)
                    or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", self.reason_code)))):
            raise SessionAuthorityError("invalid_grant_witness")


@dataclass(frozen=True, repr=False)
class TrustedSessionSnapshot:
    """Consistent source supplied by trusted code; not a tool-input DTO.

    Source containers are borrowed only during each call and never retained in a
    SessionBinding. The host must prevent concurrent modification while in use.
    """
    config: AgentMeshConfig
    records: Sequence[Mapping[str, Any]]
    source_complete: bool
    source_verified: bool
    capability_grant: CapabilityGrantWitness = field(default_factory=CapabilityGrantWitness)


@dataclass(frozen=True)
class SessionBinding:
    project_key: str
    store_id: str
    participant: str
    instance_id: str = field(repr=False)
    public_instance_handle: str
    identity_authority_sha256: str
    runtime_profile_revision_sha256: str
    capability_grant: CapabilityGrantWitness
    expected_authority_sha256: str
    _store_paths: tuple[str, str] = field(repr=False)
    _host_profile_sha256: str = field(repr=False)

    def revalidate(self, snapshot: TrustedSessionSnapshot) -> dict[str, Any]:
        """Return closed diagnosis; invalidation never silently rebinds the session."""
        _require_source(snapshot)
        reasons: list[str] = []
        config = snapshot.config
        if (config.project_key != self.project_key or config.store_id != self.store_id
                or _paths(config) != self._store_paths):
            reasons.append("store_mismatch")
        current = None
        try:
            current = bind_trusted_session(snapshot, participant=self.participant,
                instance_id=self.instance_id, public_handle=self.public_instance_handle)
        except SessionAuthorityError as exc:
            if str(exc) == "profile_changed":
                reasons.append("profile_changed")
            elif str(exc) == "identity_changed":
                reasons.append("identity_changed")
            else:
                raise
        if current is not None:
            if current.identity_authority_sha256 != self.identity_authority_sha256:
                reasons.append("identity_changed")
            if (current.runtime_profile_revision_sha256 != self.runtime_profile_revision_sha256
                    or current._host_profile_sha256 != self._host_profile_sha256):
                reasons.append("profile_changed")
        if snapshot.capability_grant != self.capability_grant:
            reasons.append("grant_changed")
            if snapshot.capability_grant.status != "available" and self.capability_grant.status == "available":
                reasons.append("grant_unavailable")
        return {
            "status": "invalidated" if reasons else "current",
            "reason_codes": list(dict.fromkeys(reasons)),
            "current_store_id": config.store_id or None,
            "current_identity_authority_sha256": current.identity_authority_sha256 if current else None,
            "current_runtime_profile_revision_sha256": current.runtime_profile_revision_sha256 if current else None,
            "current_capability_grant_revision_sha256": snapshot.capability_grant.revision_sha256,
            "current_authority_sha256": current.expected_authority_sha256 if current else None,
        }

    def require_current(self, snapshot: TrustedSessionSnapshot) -> None:
        if self.revalidate(snapshot)["status"] != "current":
            raise SessionAuthorityError("session_invalidated")

    def public_witness(self, snapshot: TrustedSessionSnapshot) -> dict[str, Any]:
        """Closed output schema excludes hidden ID, source history and host paths."""
        return {"schema": _SCHEMA, "project_key": self.project_key,
            "store_id": self.store_id, "participant": self.participant,
            "public_instance_handle": self.public_instance_handle,
            "identity_authority_sha256": self.identity_authority_sha256,
            "runtime_profile_revision_sha256": self.runtime_profile_revision_sha256,
            "capability_grant": asdict(self.capability_grant),
            "expected_authority_sha256": self.expected_authority_sha256,
            "validation": self.revalidate(snapshot)}


def _paths(config: AgentMeshConfig) -> tuple[str, str]:
    return str(config.project_root.resolve()), str(config.agent_dir.resolve())


def _require_source(snapshot: TrustedSessionSnapshot) -> None:
    if (not isinstance(snapshot, TrustedSessionSnapshot)
            or snapshot.source_complete is not True or snapshot.source_verified is not True):
        raise SessionAuthorityError("source_unavailable")
    if not isinstance(snapshot.capability_grant, CapabilityGrantWitness):
        raise SessionAuthorityError("invalid_grant_witness")


def bind_trusted_session(snapshot: TrustedSessionSnapshot, *, participant: str,
                         instance_id: str, public_handle: str) -> SessionBinding:
    """Freeze a previously authenticated host binding; never authenticates arguments."""
    _require_source(snapshot)
    config = snapshot.config
    if not config.project_key or not config.store_id:
        raise SessionAuthorityError("store_unavailable")
    try:
        # Detach mutable input, preserve event order and require full source sequence.
        records = json.loads(json.dumps(snapshot.records, allow_nan=False))
        if (any(type(r.get("event_seq")) is not int for r in records)
                or [r.get("event_seq") for r in records] != list(range(1, len(records) + 1))):
            raise SessionAuthorityError("source_unavailable")
        event_ids = [r.get("event_id") for r in records]
        if any(not isinstance(v, str) or not v for v in event_ids) or len(set(event_ids)) != len(event_ids):
            raise SessionAuthorityError("source_unavailable")
        instance = resolve_agent_instance_from_records(records, public_handle)
        if (instance is None or instance.id != instance_id or instance.participant != participant
                or instance.status != "active" or public_handle not in instance.aliases
                or participant not in config.participants
                or instance.registration_origin not in {"integration", "dispatch"}
                or instance.adapter_trust not in {"configured", "project-local", "dispatcher"}):
            raise SessionAuthorityError("identity_changed")
        profile = config.runtime_profiles.get(instance.runtime_profile)
        if profile is None or not profile.enabled:
            raise SessionAuthorityError("profile_changed")
        expected = {"participant": profile.target, "capabilities": profile.required_capabilities}
        for name in ("provider", "durable_role", "role", "permission_mode", "authentication_mode",
                     "billing_mode", "adapter_trust", "session_identity_mode", "resumable",
                     "concurrent_attachment", "terminal_observation"):
            expected[name] = getattr(profile, name)
        if any(getattr(instance, k) != v for k, v in expected.items()):
            raise SessionAuthorityError("profile_changed")
        history = [r for r in records if r.get("kind") in _AUTHORITY_KINDS
                   and (r.get("payload", {}).get("id") or r.get("entity_id")) == instance.id]
        # Complete records include canonical event identity and payload; projection
        # intentionally omits launch state and timestamps changed by launch events.
        identity_sha = _digest({"schema": "agent-mesh.mcp-identity-authority.v1",
                                "events": history, "public_handle": instance.label,
                                "aliases": instance.aliases})
        # Public revision is identical to dispatch routing authority. The private
        # guard additionally fences binary, enabled state, credential denylist and
        # other host configuration omitted from that privacy-safe public revision.
        profile_sha = str(runtime_profile_revision(profile)["digest"])
        host_profile_sha = _digest(asdict(profile))
        grant = snapshot.capability_grant
        # Closed digest shape from authority-recovery.md. Non-available states are
        # explicit sentinels; include status to prevent denied/available collisions.
        grant_revision = (grant.revision_sha256 if grant.status == "available" else
                          f"{grant.status}:{grant.revision_sha256 or 'unavailable'}:{grant.reason_code}")
        witness = {"schema": _SCHEMA, "project_key": config.project_key, "store_id": config.store_id,
                   "participant": participant, "instance_id": instance.id, "public_handle": instance.label,
                   "identity_authority_sha256": identity_sha, "runtime_profile_revision_sha256": profile_sha,
                   "capability_grant_revision_sha256": grant_revision}
        return SessionBinding(config.project_key, config.store_id, participant, instance.id,
                              instance.label, identity_sha, profile_sha, grant, _digest(witness), _paths(config), host_profile_sha)
    except SessionAuthorityError:
        raise
    except (AgentInstanceError, ValueError, TypeError, KeyError, AttributeError):
        raise SessionAuthorityError("source_unavailable") from None
