"""Pure contracts for bounded cross-project REQ/RES routing.

XM1 deliberately contains no canonical writer.  The types and validators here
can be used by later query and mutation slices without granting cross-project
write authority on their own.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from agent_mesh.config import ConfigError, PROJECT_KEY_RE, SHA256_RE, STORE_ID_RE, load_config
from agent_mesh.core.agent_instances import (
    AgentInstanceError,
    INSTANCE_ID_RE,
    normalize_handle_component,
    normalize_new_instance_handle,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.project_registry import (
    MAX_PROJECT_REGISTRY_BYTES,
    ProjectRegistryError,
    ProjectRegistrySnapshotError,
    RegisteredProjectSnapshot,
    read_project_registry_snapshot,
    validate_registered_project_storage,
)


CROSS_PROJECT_ADDRESS_SCHEMA = "agent-mesh.cross-project-instance-address.v1"
SUPPORTED_READERS_SCHEMA = "agent-mesh.cross-project-supported-readers.v1"
SUPPORTED_READER_SCOPE_SCHEMA = "agent-mesh.cross-project-reader-scope.v1"
SUPPORTED_READER_EVIDENCE_STATE = "private_candidate"
INSTANCE_AUTHORITY_SCHEMA = "agent-mesh.instance-authority-revision.v1"
DELIVERY_SCOPE_CROSS_PROJECT = "cross_project"
MAIL_SCHEMA_VERSION = 4
PROJECT_RESOLUTION_STATUSES = frozenset(
    {"resolved", "empty", "unavailable", "excluded", "stale", "ambiguous", "incompatible"}
)
SUPPORTED_ARTIFACT_KINDS = frozenset({"wheel", "sdist"})
MAIL_PROVENANCE_FIELDS = frozenset(
    {
        "body_authority",
        "body_fidelity",
        "causal_edges",
        "source_context_refs",
        "source_context_status",
        "source_selection",
        "workflow_origin",
    }
)
CROSS_PROJECT_REQUEST_FIELDS = frozenset(
    {
        "body",
        "delivery_scope",
        "external_to_instances",
        "feature",
        "from",
        "human_action_delegation",
        "mail_schema_version",
        "original_to",
        "refs",
        "response_mode",
        "ruling_scope",
        "title",
        "to",
    }
) | MAIL_PROVENANCE_FIELDS
CROSS_PROJECT_RESPONSE_FIELDS = frozenset(
    {
        "body",
        "external_actor",
        "from",
        "mail_schema_version",
        "parent_id",
        "parent_kind",
        "refs",
        "request_id",
        "response_id",
        "summary",
    }
) | MAIL_PROVENANCE_FIELDS
MAX_SUPPORTED_READER_MANIFEST_BYTES = 1024 * 1024
MAX_SUPPORTED_READER_ARTIFACT_BYTES = 256 * 1024 * 1024
_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:[a-z0-9.-]+)?$")
_DECISION_ID_RE = re.compile(r"^D[0-9]{3,}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class CrossProjectMessageError(ValueError):
    """A cross-project address, schema, or compatibility contract is invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class CrossProjectInstanceAddress:
    """Public, revision-bound address for one instance in another project."""

    project_key: str
    project_store_id: str
    project_registry_entry_revision: str
    participant: str
    instance_handle: str
    instance_authority_revision: str
    schema: str = CROSS_PROJECT_ADDRESS_SCHEMA

    @property
    def display(self) -> str:
        return f"{self.project_key}/{self.instance_handle}"

    def as_dict(self) -> dict[str, str]:
        return {
            "schema": self.schema,
            "project_key": self.project_key,
            "project_store_id": self.project_store_id,
            "project_registry_entry_revision": self.project_registry_entry_revision,
            "participant": self.participant,
            "instance_handle": self.instance_handle,
            "instance_authority_revision": self.instance_authority_revision,
        }


@dataclass(frozen=True)
class ResolvedProjectAuthority:
    """One registry entry revalidated against its project configuration."""

    project_key: str
    project_store_id: str
    project_name: str
    project_root: Path
    registry_revision_sha256: str
    registry_entry_revision_sha256: str
    registry_file_device: int
    registry_file_inode: int
    registry_file_size: int
    registry_file_mtime_ns: int


@dataclass(frozen=True)
class ProjectAuthorityResolution:
    """Explicit result; incomplete states are never represented as an empty match."""

    status: str
    reason: str
    registry_revision_sha256: str = ""
    candidate_count: int = 0
    project: ResolvedProjectAuthority | None = None

    def __post_init__(self) -> None:
        if self.status not in PROJECT_RESOLUTION_STATUSES:
            raise ValueError(f"unsupported project resolution status: {self.status}")
        if (self.status == "resolved") != (self.project is not None):
            raise ValueError("only a resolved project authority may carry a project")


@dataclass(frozen=True)
class SupportedReaderArtifact:
    package: str
    version: str
    platform: str
    artifact_kind: str
    sha256: str
    location: str


@dataclass(frozen=True)
class SupportedReaderManifest:
    evidence_state: str
    decision_id: str
    decision_revision_sha256: str
    scope_revision_sha256: str
    package: str
    versions: tuple[str, ...]
    platforms: tuple[str, ...]
    required_artifact_kinds: tuple[str, ...]
    artifacts: tuple[SupportedReaderArtifact, ...]
    schema: str = SUPPORTED_READERS_SCHEMA


@dataclass(frozen=True)
class SupportedReaderArtifactVerification:
    artifact: SupportedReaderArtifact
    path: Path
    size_bytes: int


def parse_cross_project_address(value: Mapping[str, Any]) -> CrossProjectInstanceAddress:
    """Validate the closed public address schema and reject hidden identities."""

    if not isinstance(value, Mapping):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_ADDRESS_INVALID", "address must be an object"
        )
    expected = {
        "schema",
        "project_key",
        "project_store_id",
        "project_registry_entry_revision",
        "participant",
        "instance_handle",
        "instance_authority_revision",
    }
    if set(value) != expected:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_ADDRESS_INVALID",
            "address fields must match the closed v1 schema",
        )
    schema = _exact_text(value["schema"], field="schema")
    if schema != CROSS_PROJECT_ADDRESS_SCHEMA:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_ADDRESS_SCHEMA_UNSUPPORTED", schema
        )
    project_key = _exact_text(value["project_key"], field="project_key")
    if not PROJECT_KEY_RE.fullmatch(project_key):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_PROJECT_KEY_INVALID", project_key
        )
    store_id = _exact_text(value["project_store_id"], field="project_store_id")
    if not STORE_ID_RE.fullmatch(store_id):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_STORE_ID_INVALID", "stable store_<ULID> identity required"
        )
    participant = _exact_text(value["participant"], field="participant")
    handle = _exact_text(value["instance_handle"], field="instance_handle")
    if INSTANCE_ID_RE.fullmatch(handle):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_HIDDEN_INSTANCE_ID_FORBIDDEN", "raw AI instance IDs cannot cross projects"
        )
    try:
        normalized_participant = normalize_handle_component(
            participant, field_name="cross-project participant"
        )
        normalized_handle = normalize_new_instance_handle(handle, participant=participant)
    except AgentInstanceError as exc:
        raise CrossProjectMessageError("CROSS_PROJECT_INSTANCE_HANDLE_INVALID", str(exc)) from exc
    if participant != normalized_participant or handle != normalized_handle:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_ADDRESS_NOT_CANONICAL",
            "participant and handle must already be canonical lowercase values",
        )
    registry_revision = _sha256_text(
        value["project_registry_entry_revision"],
        field="project_registry_entry_revision",
    )
    instance_revision = _sha256_text(
        value["instance_authority_revision"],
        field="instance_authority_revision",
    )
    return CrossProjectInstanceAddress(
        project_key=project_key,
        project_store_id=store_id,
        project_registry_entry_revision=registry_revision,
        participant=participant,
        instance_handle=handle,
        instance_authority_revision=instance_revision,
    )


def instance_authority_revision(
    *,
    participant: str,
    instance_handle: str,
    lifecycle_status: str,
    addressable: bool,
    canonical_lifecycle_revision_sha256: str,
) -> str:
    """Bind a public handle to its exact participant and lifecycle authority."""

    address = parse_cross_project_address(
        {
            "schema": CROSS_PROJECT_ADDRESS_SCHEMA,
            "project_key": "authority-check",
            "project_store_id": "store_00000000000000000000000000",
            "project_registry_entry_revision": "0" * 64,
            "participant": participant,
            "instance_handle": instance_handle,
            "instance_authority_revision": "0" * 64,
        }
    )
    status = _exact_text(lifecycle_status, field="lifecycle_status")
    if status not in {"active", "retired", "terminal"}:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_INSTANCE_STATUS_INVALID", status
        )
    if not isinstance(addressable, bool):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_INSTANCE_ADDRESSABLE_INVALID", "addressable must be a boolean"
        )
    if status != "active" and addressable:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_INSTANCE_AUTHORITY_INVALID",
            "only an active instance may be addressable",
        )
    lifecycle_revision = _sha256_text(
        canonical_lifecycle_revision_sha256,
        field="canonical_lifecycle_revision_sha256",
    )
    material = {
        "schema": INSTANCE_AUTHORITY_SCHEMA,
        "participant": address.participant,
        "instance_handle": address.instance_handle,
        "lifecycle_status": status,
        "addressable": addressable,
        "canonical_lifecycle_revision_sha256": lifecycle_revision,
    }
    return hashlib.sha256(
        b"agent-mesh:instance-authority:v1\x00" + canonical_json(material)
    ).hexdigest()


def build_cross_project_address(
    project: ResolvedProjectAuthority,
    *,
    participant: str,
    instance_handle: str,
    instance_authority_revision_sha256: str,
) -> CrossProjectInstanceAddress:
    return parse_cross_project_address(
        {
            "schema": CROSS_PROJECT_ADDRESS_SCHEMA,
            "project_key": project.project_key,
            "project_store_id": project.project_store_id,
            "project_registry_entry_revision": project.registry_entry_revision_sha256,
            "participant": participant,
            "instance_handle": instance_handle,
            "instance_authority_revision": instance_authority_revision_sha256,
        }
    )


def validate_cross_project_request_payload(
    payload: Mapping[str, Any],
) -> CrossProjectInstanceAddress | None:
    """Validate only the additive external-target fields on a request payload."""

    has_scope = "delivery_scope" in payload
    has_targets = "external_to_instances" in payload
    if not has_scope and not has_targets:
        return None
    if not has_scope or not has_targets:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_REQUEST_SHAPE_INVALID",
            "delivery_scope and external_to_instances must appear together",
        )
    if payload.get("delivery_scope") != DELIVERY_SCOPE_CROSS_PROJECT:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_DELIVERY_SCOPE_INVALID", "delivery_scope must be cross_project"
        )
    if payload.get("mail_schema_version") != MAIL_SCHEMA_VERSION:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_MAIL_SCHEMA_INVALID",
            f"cross-project requests require mail_schema_version={MAIL_SCHEMA_VERSION}",
        )
    targets = payload.get("external_to_instances")
    if not isinstance(targets, list) or len(targets) != 1:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_TARGET_COUNT_INVALID", "exactly one external target is required"
        )
    target = targets[0]
    if not isinstance(target, Mapping) or set(target) != {"address"}:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_TARGET_INVALID", "target must contain only address"
        )
    address_value = target.get("address")
    if not isinstance(address_value, Mapping):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_TARGET_INVALID", "target address must be an object"
        )
    address = parse_cross_project_address(address_value)
    if payload.get("response_mode") != "single":
        raise CrossProjectMessageError(
            "CROSS_PROJECT_RESPONSE_MODE_INVALID", "v0.5.0 requires response_mode=single"
        )
    if payload.get("to_instances") or payload.get("original_to_instances"):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_MIXED_RECIPIENTS_FORBIDDEN",
            "local and external instance recipients cannot be mixed",
        )
    unknown_fields = set(payload) - CROSS_PROJECT_REQUEST_FIELDS
    if unknown_fields:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_REQUEST_FIELD_FORBIDDEN",
            "unsupported request fields: " + ", ".join(sorted(unknown_fields)),
        )
    recipients = payload.get("to")
    if recipients != [address.participant]:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_RECIPIENT_MISMATCH",
            "request recipient must equal the external address participant",
        )
    return address


def validate_cross_project_response_attribution(
    payload: Mapping[str, Any],
    *,
    event_actor: str,
    actor_instance_id: str,
    entity_id: str,
    thread_id: str,
    expected_request_id: str,
    expected_address: CrossProjectInstanceAddress,
) -> CrossProjectInstanceAddress:
    """Validate the closed external response identity and direct-parent contract."""

    unknown_fields = set(payload) - CROSS_PROJECT_RESPONSE_FIELDS
    if unknown_fields:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_RESPONSE_FIELD_FORBIDDEN",
            "unsupported response fields: " + ", ".join(sorted(unknown_fields)),
        )
    if payload.get("mail_schema_version") != MAIL_SCHEMA_VERSION:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_MAIL_SCHEMA_INVALID",
            f"cross-project responses require mail_schema_version={MAIL_SCHEMA_VERSION}",
        )
    raw_actor = payload.get("external_actor")
    if not isinstance(raw_actor, Mapping):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_EXTERNAL_ACTOR_REQUIRED", "external_actor must be an object"
        )
    address = parse_cross_project_address(raw_actor)
    if address != expected_address:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_EXTERNAL_ACTOR_MISMATCH",
            "response author does not match the exact addressed instance authority",
        )
    if actor_instance_id:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_LOCAL_INSTANCE_ID_FORBIDDEN",
            "external responses cannot carry a source-local actor_instance_id",
        )
    if event_actor != address.participant or payload.get("from") != address.participant:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_ACTOR_SHADOW_MISMATCH",
            "event and payload authorship must equal the home participant",
        )
    if (
        payload.get("request_id") != expected_request_id
        or payload.get("parent_id") != expected_request_id
        or payload.get("parent_kind") != "request"
        or thread_id != expected_request_id
    ):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_DIRECT_PARENT_REQUIRED",
            "request_id, thread_id, and direct request parent must match",
        )
    if payload.get("response_id") != entity_id:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_RESPONSE_ID_MISMATCH",
            "response_id must equal the event entity_id",
        )
    return address


def resolve_registered_project_authority(
    identifier: str,
    *,
    deadline: float,
    max_entries: int = 256,
    max_bytes: int = MAX_PROJECT_REGISTRY_BYTES,
    expected_store_id: str = "",
    expected_entry_revision_sha256: str = "",
    excluded_store_ids: frozenset[str] = frozenset(),
) -> ProjectAuthorityResolution:
    """Resolve one exact registered project without migration or persistent repair."""

    requested = identifier.strip()
    if not requested:
        return ProjectAuthorityResolution(
            status="incompatible", reason="project identifier must be non-empty"
        )
    if time.monotonic() >= deadline:
        return ProjectAuthorityResolution(
            status="unavailable", reason="project resolution deadline expired"
        )
    try:
        snapshot = read_project_registry_snapshot(
            max_entries=max_entries,
            max_bytes=max_bytes,
            deadline=deadline,
        )
    except ProjectRegistrySnapshotError as exc:
        status = exc.category if exc.category in PROJECT_RESOLUTION_STATUSES else "incompatible"
        return ProjectAuthorityResolution(status=status, reason=str(exc))
    if not snapshot.entries:
        return ProjectAuthorityResolution(
            status="empty",
            reason="no registered projects",
            registry_revision_sha256=snapshot.revision_sha256,
        )
    matches = [
        entry for entry in snapshot.entries if requested in {entry.id, entry.key}
    ]
    if not matches:
        return ProjectAuthorityResolution(
            status="unavailable",
            reason=f"registered project not found: {requested}",
            registry_revision_sha256=snapshot.revision_sha256,
        )
    if len(matches) != 1:
        return ProjectAuthorityResolution(
            status="ambiguous",
            reason=f"project identifier matches {len(matches)} registry rows",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=len(matches),
        )
    entry = matches[0]
    candidate_real_root = Path(os.path.realpath(entry.root))
    collisions = [
        other
        for other in snapshot.entries
        if other is not entry
        and (
            other.id == entry.id
            or other.key == entry.key
            or other.root == entry.root
            or Path(os.path.realpath(other.root)) == candidate_real_root
        )
    ]
    if collisions:
        return ProjectAuthorityResolution(
            status="ambiguous",
            reason="registry row collides on store ID, project key, or root",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1 + len(collisions),
        )
    if entry.id in excluded_store_ids:
        return ProjectAuthorityResolution(
            status="excluded",
            reason=f"registered project is excluded: {entry.key}",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    if expected_store_id and entry.id != expected_store_id:
        return _stale_resolution(snapshot.revision_sha256, "project store ID changed")
    if expected_entry_revision_sha256:
        try:
            expected_revision = _sha256_text(
                expected_entry_revision_sha256,
                field="expected_entry_revision_sha256",
            )
        except CrossProjectMessageError as exc:
            return ProjectAuthorityResolution(status="incompatible", reason=str(exc))
        if entry.revision_sha256 != expected_revision:
            return _stale_resolution(
                snapshot.revision_sha256, "project registry entry revision changed"
            )
    structural_error = _validate_registry_entry_identity(entry)
    if structural_error:
        return ProjectAuthorityResolution(
            status="incompatible",
            reason=structural_error,
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    path_status = _validate_absolute_directory_without_symlinks(entry.root)
    if path_status is not None:
        status, reason = path_status
        return ProjectAuthorityResolution(
            status=status,
            reason=reason,
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    try:
        config = load_config(entry.root)
        validate_registered_project_storage(config)
    except ConfigError as exc:
        return ProjectAuthorityResolution(
            status="incompatible",
            reason=f"registered project configuration is incompatible: {exc}",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    except ProjectRegistryError as exc:
        return ProjectAuthorityResolution(
            status="incompatible",
            reason=f"registered project storage is incompatible: {exc}",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return ProjectAuthorityResolution(
            status="unavailable",
            reason=f"registered project is unavailable: {exc}",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    if config.store_id != entry.id or config.project_key != entry.key:
        return _stale_resolution(
            snapshot.revision_sha256,
            "registry identity no longer matches the project configuration",
        )
    if (
        snapshot.file_device is None
        or snapshot.file_inode is None
        or snapshot.file_mtime_ns is None
    ):
        return ProjectAuthorityResolution(
            status="unavailable",
            reason="registered project authority has no registry file identity",
            registry_revision_sha256=snapshot.revision_sha256,
            candidate_count=1,
        )
    return ProjectAuthorityResolution(
        status="resolved",
        reason="exact registered project resolved",
        registry_revision_sha256=snapshot.revision_sha256,
        candidate_count=1,
        project=ResolvedProjectAuthority(
            project_key=entry.key,
            project_store_id=entry.id,
            project_name=entry.name,
            project_root=config.project_root.resolve(),
            registry_revision_sha256=snapshot.revision_sha256,
            registry_entry_revision_sha256=entry.revision_sha256,
            registry_file_device=snapshot.file_device,
            registry_file_inode=snapshot.file_inode,
            registry_file_size=snapshot.file_size,
            registry_file_mtime_ns=snapshot.file_mtime_ns,
        ),
    )


def load_supported_reader_manifest(path: str | Path) -> SupportedReaderManifest:
    """Load closed private-candidate evidence; omissions and unknown fields fail closed."""

    manifest_path = Path(path)
    payload = _read_regular_file_no_follow(
        manifest_path, maximum=MAX_SUPPORTED_READER_MANIFEST_BYTES
    )
    try:
        raw = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INVALID", str(exc)
        ) from exc
    if not isinstance(raw, dict) or set(raw) != {
        "schema",
        "evidence_state",
        "support_scope",
        "artifacts",
    }:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INVALID",
            "manifest fields must match the closed v1 schema",
        )
    if raw.get("schema") != SUPPORTED_READERS_SCHEMA:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_UNSUPPORTED", str(raw.get("schema") or "")
        )
    evidence_state = _exact_text(raw.get("evidence_state"), field="evidence_state")
    if evidence_state != SUPPORTED_READER_EVIDENCE_STATE:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_STATE_UNSUPPORTED",
            "v1 records private candidate evidence only; published bindings require review",
        )
    scope = raw.get("support_scope")
    if not isinstance(scope, dict) or set(scope) != {
        "schema",
        "decision_id",
        "decision_revision_sha256",
        "scope_revision_sha256",
        "package",
        "versions",
        "platforms",
        "required_artifact_kinds",
    }:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID",
            "support_scope fields must match the closed v1 schema",
        )
    if scope.get("schema") != SUPPORTED_READER_SCOPE_SCHEMA:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", "unsupported support scope schema"
        )
    decision_id = _exact_text(scope.get("decision_id"), field="decision_id")
    if not _DECISION_ID_RE.fullmatch(decision_id):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", "decision_id is invalid"
        )
    decision_revision = _sha256_text(
        scope.get("decision_revision_sha256"), field="decision_revision_sha256"
    )
    scope_revision = _sha256_text(
        scope.get("scope_revision_sha256"), field="scope_revision_sha256"
    )
    package = _safe_token(scope.get("package"), field="package")
    versions = _closed_string_list(scope.get("versions"), field="versions")
    platforms = _closed_string_list(scope.get("platforms"), field="platforms")
    kinds = _closed_string_list(
        scope.get("required_artifact_kinds"), field="required_artifact_kinds"
    )
    if any(not _VERSION_RE.fullmatch(version) for version in versions):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", "versions must be exact package versions"
        )
    if any(not _SAFE_TOKEN_RE.fullmatch(platform) for platform in platforms):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", "platform identifiers are invalid"
        )
    if set(kinds) - SUPPORTED_ARTIFACT_KINDS:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", "unsupported artifact kind"
        )
    observed_scope_revision = supported_reader_scope_revision(
        package=package,
        versions=versions,
        platforms=platforms,
        required_artifact_kinds=kinds,
    )
    if observed_scope_revision != scope_revision:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_REVISION_MISMATCH",
            "support scope does not match its declared revision",
        )
    raw_artifacts = raw.get("artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INCOMPLETE",
            "at least one supported reader artifact is required",
        )
    artifacts = tuple(
        _parse_supported_reader_artifact(item, index=index)
        for index, item in enumerate(raw_artifacts)
    )
    identities = [
        (item.version, item.platform, item.artifact_kind) for item in artifacts
    ]
    if len(set(identities)) != len(identities):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INCOMPLETE", "artifact identities must be unique"
        )
    expected = {
        (version, platform, artifact_kind)
        for version in versions
        for platform in platforms
        for artifact_kind in kinds
    }
    if set(identities) != expected:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INCOMPLETE",
            "artifact rows must exactly cover versions x platforms x required kinds",
        )
    for artifact in artifacts:
        if artifact.package != package:
            raise CrossProjectMessageError(
                "CROSS_PROJECT_READER_MANIFEST_INCOMPLETE",
                "artifact package must match the closed support scope",
            )
    return SupportedReaderManifest(
        evidence_state=evidence_state,
        decision_id=decision_id,
        decision_revision_sha256=decision_revision,
        scope_revision_sha256=scope_revision,
        package=package,
        versions=versions,
        platforms=platforms,
        required_artifact_kinds=kinds,
        artifacts=artifacts,
    )


def supported_reader_scope_revision(
    *,
    package: str,
    versions: tuple[str, ...],
    platforms: tuple[str, ...],
    required_artifact_kinds: tuple[str, ...],
) -> str:
    """Return the revision independently recorded by the release-scope decision."""

    material = {
        "schema": SUPPORTED_READER_SCOPE_SCHEMA,
        "package": package,
        "versions": list(versions),
        "platforms": list(platforms),
        "required_artifact_kinds": list(required_artifact_kinds),
    }
    return hashlib.sha256(
        b"agent-mesh:cross-project-reader-scope:v1\x00" + canonical_json(material)
    ).hexdigest()


def verify_supported_reader_artifacts(
    manifest: SupportedReaderManifest,
    *,
    repository_root: str | Path,
    maximum_artifact_bytes: int = MAX_SUPPORTED_READER_ARTIFACT_BYTES,
) -> tuple[SupportedReaderArtifactVerification, ...]:
    """Verify every manifest artifact exists inside the repo and matches its digest."""

    root = Path(repository_root).resolve()
    verified: list[SupportedReaderArtifactVerification] = []
    for artifact in manifest.artifacts:
        candidate = root.joinpath(*PurePosixPath(artifact.location).parts)
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise CrossProjectMessageError(
                "CROSS_PROJECT_READER_ARTIFACT_INVALID",
                f"artifact escapes repository root: {artifact.location}",
            ) from exc
        try:
            payload = _read_regular_file_no_follow(
                candidate, maximum=maximum_artifact_bytes
            )
        except CrossProjectMessageError as exc:
            raise CrossProjectMessageError(
                "CROSS_PROJECT_READER_ARTIFACT_UNAVAILABLE",
                f"{artifact.location}: {exc}",
            ) from exc
        observed = hashlib.sha256(payload).hexdigest()
        if observed != artifact.sha256:
            raise CrossProjectMessageError(
                "CROSS_PROJECT_READER_ARTIFACT_DIGEST_MISMATCH",
                artifact.location,
            )
        verified.append(
            SupportedReaderArtifactVerification(
                artifact=artifact,
                path=candidate,
                size_bytes=len(payload),
            )
        )
    return tuple(verified)


def _parse_supported_reader_artifact(
    value: Any, *, index: int
) -> SupportedReaderArtifact:
    expected = {"package", "version", "platform", "artifact_kind", "sha256", "location"}
    if not isinstance(value, dict) or set(value) != expected:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INVALID",
            f"artifact {index} fields must match the closed schema",
        )
    package = _safe_token(value.get("package"), field=f"artifacts[{index}].package")
    version = _exact_text(value.get("version"), field=f"artifacts[{index}].version")
    platform = _safe_token(value.get("platform"), field=f"artifacts[{index}].platform")
    artifact_kind = _exact_text(
        value.get("artifact_kind"), field=f"artifacts[{index}].artifact_kind"
    )
    digest = _sha256_text(value.get("sha256"), field=f"artifacts[{index}].sha256")
    location = _exact_text(value.get("location"), field=f"artifacts[{index}].location")
    if not _VERSION_RE.fullmatch(version) or artifact_kind not in SUPPORTED_ARTIFACT_KINDS:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INVALID", f"artifact {index} identity is invalid"
        )
    pure_location = PurePosixPath(location)
    if (
        pure_location.is_absolute()
        or "\\" in location
        or any(part in {"", ".", ".."} for part in pure_location.parts)
    ):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_MANIFEST_INVALID",
            f"artifact {index} location must be a normalized repository-relative path",
        )
    return SupportedReaderArtifact(
        package=package,
        version=version,
        platform=platform,
        artifact_kind=artifact_kind,
        sha256=digest,
        location=location,
    )


def _validate_registry_entry_identity(entry: RegisteredProjectSnapshot) -> str:
    if not STORE_ID_RE.fullmatch(entry.id):
        return "cross-project routing requires a stable store_<ULID> registry identity"
    if not PROJECT_KEY_RE.fullmatch(entry.key):
        return "registered project key is not canonical"
    return ""


def _validate_absolute_directory_without_symlinks(
    path: Path,
) -> tuple[str, str] | None:
    if not path.is_absolute():
        return "incompatible", "registered project root must be absolute"
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except OSError as exc:
            return "unavailable", f"registered project path is unavailable: {exc}"
        if stat.S_ISLNK(info.st_mode):
            return "incompatible", f"registered project path uses a symlink: {current}"
    if not path.is_dir():
        return "unavailable", f"registered project root is not a directory: {path}"
    return None


def _stale_resolution(registry_revision: str, reason: str) -> ProjectAuthorityResolution:
    return ProjectAuthorityResolution(
        status="stale",
        reason=reason,
        registry_revision_sha256=registry_revision,
        candidate_count=1,
    )


def _read_regular_file_no_follow(path: Path, *, maximum: int) -> bytes:
    if maximum < 1:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FILE_BOUND_INVALID", "maximum must be positive"
        )
    absolute = path.expanduser().absolute()
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = _open_file_through_no_follow_directories(absolute, flags=flags)
    except OSError as exc:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FILE_UNAVAILABLE", f"cannot open {absolute}: {exc}"
        ) from exc
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise CrossProjectMessageError(
                "CROSS_PROJECT_FILE_INVALID", f"not a regular file: {path}"
            )
        if before.st_size > maximum:
            raise CrossProjectMessageError(
                "CROSS_PROJECT_FILE_TOO_LARGE", f"file exceeds {maximum} bytes: {path}"
            )
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 64 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    payload = b"".join(chunks)
    if len(payload) > maximum:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FILE_TOO_LARGE", f"file exceeds {maximum} bytes: {path}"
        )
    if (
        before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FILE_STALE", f"file changed while it was read: {path}"
        )
    return payload


def _open_file_through_no_follow_directories(path: Path, *, flags: int) -> int:
    """Open an absolute file while rejecting symlinks in every path component."""

    if not path.is_absolute() or path.anchor != os.sep:
        raise OSError(f"path must be absolute: {path}")
    if not (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and os.open in os.supports_dir_fd
    ):
        current = Path(path.anchor)
        for part in path.parts[1:]:
            current = current / part
            if current.is_symlink():
                raise OSError(f"path uses a symlink: {current}")
        return os.open(path, flags)

    directory_flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    directory_fd = os.open(path.anchor, directory_flags)
    try:
        for part in path.parts[1:-1]:
            if part in {"", ".", ".."} or Path(part).name != part:
                raise OSError(f"invalid path component: {part}")
            next_fd = os.open(part, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        return os.open(path.name, flags, dir_fd=directory_fd)
    finally:
        os.close(directory_fd)


def _closed_string_list(value: Any, *, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", f"{field} must be a non-empty list"
        )
    result = tuple(_exact_text(item, field=field) for item in value)
    if len(set(result)) != len(result):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_READER_SCOPE_INVALID", f"{field} must be unique"
        )
    return result


def _safe_token(value: Any, *, field: str) -> str:
    result = _exact_text(value, field=field)
    if not _SAFE_TOKEN_RE.fullmatch(result):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FIELD_INVALID", f"{field} contains unsupported characters"
        )
    return result


def _sha256_text(value: Any, *, field: str) -> str:
    result = _exact_text(value, field=field)
    if not SHA256_RE.fullmatch(result):
        raise CrossProjectMessageError(
            "CROSS_PROJECT_REVISION_INVALID", f"{field} must be lowercase SHA-256 hex"
        )
    return result


def _exact_text(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise CrossProjectMessageError(
            "CROSS_PROJECT_FIELD_INVALID", f"{field} must be an exact non-empty string"
        )
    return value
