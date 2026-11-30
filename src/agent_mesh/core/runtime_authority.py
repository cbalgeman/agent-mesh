"""Closed, versioned runtime authority projections for the disabled v2 seam.

These are replay validators, not evidence that the current process is governed.
Only the bootstrap-backed runtime resolver can establish that live fact.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from agent_mesh.core.hashing import canonical_json

DRIVER_SCHEMA = "agent-mesh.runtime-driver-authority.v1"
IMPLEMENTATION_SCHEMA = "agent-mesh.implementation-identity.v1"
ADAPTER_SCHEMA = "agent-mesh.governing-adapter-authority.v2"
PRIVACY_CLASSES = frozenset({"public_project", "project_private", "sensitive_private"})


class RuntimeAuthorityError(ValueError):
    """A closed authority projection is invalid or does not bind its contents."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise RuntimeAuthorityError(reason)


def _object(value: Any, keys: set[str]) -> None:
    _require(type(value) is dict and set(value) == keys, "closed authority fields")


def _text(value: Any, maximum: int = 128) -> None:
    try:
        encoded = value.encode("utf-8") if isinstance(value, str) else b""
    except UnicodeEncodeError as error:
        raise RuntimeAuthorityError("bounded authority text") from error
    _require(isinstance(value, str) and 0 < len(encoded) <= maximum
             and all(ord(c) >= 32 and c not in "\x7f\x85\u2028\u2029" for c in value),
             "bounded authority text")


def _hash(value: Any) -> None:
    _require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
             "authority sha256")


def authority_digest(schema: str, projection: dict[str, Any]) -> str:
    """Hash a named projection with the contract's domain separator."""
    return hashlib.sha256(schema.encode("utf-8") + b"\0" + canonical_json(projection)).hexdigest()


def validate_driver_authority(value: Any) -> None:
    _object(value, {"schema", "agent_mesh_version", "adapter_id", "ownership", "model_policy",
                    "providers", "lifecycle_modes", "additional_required_checks",
                    "resumable_check", "content_privacy_class"})
    _require(value["schema"] == DRIVER_SCHEMA, "driver schema")
    for field in ("agent_mesh_version", "adapter_id"):
        _text(value[field])
    _require(value["ownership"] == "agent-mesh-built-in" and
             value["model_policy"] == "runtime-catalog", "built-in runtime authority")
    for field in ("providers", "additional_required_checks"):
        items = value[field]
        _require(type(items) is list and len(items) <= 64, "driver list bound")
        for item in items:
            _text(item)
        _require(items == sorted(set(items)), "canonical driver list")
    _require(bool(value["providers"]), "driver providers required")
    modes = value["lifecycle_modes"]
    _require(type(modes) is list and 0 < len(modes) <= 16, "driver lifecycle bound")
    for mode in modes:
        _require(type(mode) is list and len(mode) == 4, "driver lifecycle tuple")
        _require(mode[0] in ("none", "exact") and type(mode[1]) is bool and
                 type(mode[2]) is bool and mode[3] in ("process", "provider", "none") and
                 (not mode[1] or mode[0] == "exact"), "driver lifecycle mode")
    encoded = [canonical_json(mode) for mode in modes]
    _require(encoded == sorted(set(encoded)), "canonical driver lifecycle order")
    if value["resumable_check"] is not None:
        _text(value["resumable_check"])
    _require(not any(mode[1] for mode in modes) or value["resumable_check"] is not None,
             "resumable driver requires check")
    _require(isinstance(value["content_privacy_class"], str) and
             value["content_privacy_class"] in PRIVACY_CLASSES, "driver privacy class")


def validate_implementation_identity(value: Any) -> None:
    _object(value, {"schema", "distribution", "version", "install_kind",
                    "package_record_sha256", "package_file_count", "python_implementation",
                    "python_version", "python_executable_sha256", "bootstrap_sha256",
                    "bytecode_policy"})
    _require(value["schema"] == IMPLEMENTATION_SCHEMA and
             value["distribution"] == "my-agent-mesh" and value["install_kind"] == "wheel" and
             value["bytecode_policy"] == "source_only_never_read_cache", "implementation kind")
    for field in ("version", "python_implementation", "python_version"):
        _text(value[field], 100)
    _require(type(value["package_file_count"]) is int and
             1 <= value["package_file_count"] <= 2048, "implementation file count")
    for field in ("package_record_sha256", "python_executable_sha256", "bootstrap_sha256"):
        _hash(value[field])


def validate_adapter_authority(value: Any) -> None:
    _object(value, {"schema", "runtime_adapter_id", "delivery_level", "launcher",
                    "input_transport_contract", "resumable", "driver_authority",
                    "driver_authority_sha256", "implementation_identity",
                    "implementation_identity_sha256", "content_privacy_class",
                    "privacy_provenance", "runtime_profile_digest", "repository_scope"})
    for field, expected in {
        "schema": ADAPTER_SCHEMA,
        "runtime_adapter_id": "codex-cli",
        "delivery_level": "host_input_only",
        "launcher": "pty_stdout_pipe_stdin",
        "input_transport_contract": "agent-mesh.launch-input-transport.v1",
        "privacy_provenance": "runtime_driver_declaration",
        "repository_scope": "project",
    }.items():
        _require(value[field] == expected, "unsupported adapter authority: " + field)
    _require(value["resumable"] is False, "resumable delivery unsupported")
    validate_driver_authority(value["driver_authority"])
    validate_implementation_identity(value["implementation_identity"])
    for field in ("driver_authority_sha256", "implementation_identity_sha256",
                  "runtime_profile_digest"):
        _hash(value[field])
    _require(value["driver_authority_sha256"] ==
             authority_digest(DRIVER_SCHEMA, value["driver_authority"]), "driver digest mismatch")
    _require(value["implementation_identity_sha256"] ==
             authority_digest(IMPLEMENTATION_SCHEMA, value["implementation_identity"]),
             "implementation digest mismatch")
    _require(value["runtime_adapter_id"] == value["driver_authority"]["adapter_id"],
             "runtime adapter identity mismatch")
    _require(value["driver_authority"]["agent_mesh_version"] ==
             value["implementation_identity"]["version"], "package version mismatch")
    _require(value["content_privacy_class"] in ("project_private", "sensitive_private") and
             value["content_privacy_class"] == value["driver_authority"]["content_privacy_class"],
             "privacy provenance mismatch")


def validate_authority_profile(authority: Any, profile: Any) -> None:
    """Require equality without translating registry identifiers or lifecycle modes."""
    validate_adapter_authority(authority)
    _require(isinstance(profile, dict), "profile object")
    driver = authority["driver_authority"]
    _require(profile.get("governing_delivery") == "required" and
             profile.get("adapter") == authority["runtime_adapter_id"] == driver["adapter_id"] and
             profile.get("provider") in driver["providers"] and
             profile.get("resumable") is False and profile.get("permission_mode") == "read-only" and
             profile.get("repository_scope") == "project" and
             profile.get("digest") == authority["runtime_profile_digest"],
             "ineligible frozen profile")
    mode = [profile.get(k) for k in ("session_identity_mode", "resumable",
                                    "concurrent_attachment", "terminal_observation")]
    _require(type(mode[1]) is bool and type(mode[2]) is bool and mode in driver["lifecycle_modes"],
             "unsupported frozen lifecycle")
