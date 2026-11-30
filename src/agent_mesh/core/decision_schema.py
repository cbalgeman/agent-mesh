"""Shared decision-domain policy and projection helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from dataclasses import dataclass
from pathlib import Path
from pathlib import PurePosixPath
from typing import Any, Iterable, Mapping

from agent_mesh.core.decision_glob import DecisionGlobError, validate_decision_patterns

DECISION_TIERS = (
    "note",
    "implementation_plan",
    "architecture_contract",
    "production_invariant",
    "compliance_security",
)

DECISION_TIER_ENFORCEMENT = {
    "note": "none",
    "implementation_plan": "none",
    "architecture_contract": "advisory",
    "production_invariant": "required",
    "compliance_security": "required",
}

DECISION_IN_FORCE_TIERS = frozenset(
    tier for tier, enforcement in DECISION_TIER_ENFORCEMENT.items() if enforcement != "none"
)

DECISION_APPLICABILITY_SCOPES = ("paths", "repository", "manual")

DECISION_EVIDENCE_KINDS = (
    "source_request",
    "authoring_response",
    "driving_observation",
    "commit",
    "test_artifact",
    "reference_screenshot",
    "prior_art_link",
    "verification_run",
    "agent_ruling_revision",
)

DECISION_CONTRACT_VERSION = 7
DECISION_V8_CONTRACT_DISCRIMINATOR = "agent-mesh.decision.v8"
MAX_DECISION_CONTRACT_DOCUMENTS = 32
MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES = 4096
DECISION_FILE_EVIDENCE_KINDS = frozenset({"test_artifact", "reference_screenshot"})
DECISION_FILE_EVIDENCE_SEPARATOR = "@sha256:"
MAX_DECISION_FILE_EVIDENCE_BYTES = 64 * 1024 * 1024
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

_ASSUMPTION_ID_RE = re.compile(r"A[1-9][0-9]*")

VERIFICATION_EXECUTION_MODE_ARGV = "argv"
VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1 = "safe_argv_v1"
VERIFICATION_EXECUTION_MODE_LEGACY_ARGV = "legacy_argv"
VERIFICATION_EXECUTION_MODE_LEGACY_SHELL = "legacy_shell"
VERIFICATION_EXECUTABLE_STATUSES = frozenset({"accepted", "in_force"})
_SHELL_CONTROL_CHARS = frozenset("();<>|&")
SAFE_VERIFICATION_SCHEMA = "agent-mesh.decision-verification.v1"
SAFE_VERIFICATION_FIELDS = frozenset(
    {
        "schema",
        "argv",
        "executable",
        "cwd",
        "environment_allowlist",
        "credential_policy",
        "network_policy",
        "timeout_seconds",
        "output_ceiling_bytes",
        "mutation_policy",
        "expected_exit_codes",
    }
)
SAFE_VERIFICATION_DERIVED_FIELDS = frozenset(
    {"command", "execution_mode", "expected_signal"}
)
SAFE_VERIFICATION_MAX_TIMEOUT_SECONDS = 3600
SAFE_VERIFICATION_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_ENVIRONMENT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_CREDENTIAL_NAME_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
DECISION_BODY_FORMAT_GENERATED_V1 = "generated_v1"
DECISION_BODY_FORMAT_CUSTOM = "custom"
DECISION_BODY_FORMAT_UNKNOWN = "unknown"


class DecisionVerificationError(ValueError):
    """Raised when a verification definition cannot be executed as explicit argv."""


class DecisionBodyIntegrityError(ValueError):
    """Raised when an approval body does not match its canonical metadata."""


def generated_decision_body(
    human_id: str,
    *,
    title: str,
    context: str,
    decision: str,
) -> str:
    """Render the package-owned Markdown form used when no custom body is supplied."""

    return f"# {human_id} — {title}\n\n## Context\n{context}\n\n## Decision\n{decision}\n"


def parse_generated_decision_body(body: str, *, human_id: str) -> dict[str, str] | None:
    """Parse only the exact package-owned body form, leaving custom Markdown untouched."""

    match = re.fullmatch(
        rf"\# {re.escape(human_id)} — (?P<title>[^\n]*)\n\n"
        r"\#\# Context\n(?P<context>.*?)\n\n"
        r"\#\# Decision\n(?P<decision>.*)\n",
        body,
        flags=re.DOTALL,
    )
    if match is None:
        return None
    return {
        "title": match.group("title"),
        "context": match.group("context"),
        "decision": match.group("decision"),
    }


def decision_body_format_for_proposal(payload: Mapping[str, Any]) -> str:
    """Infer historical proposal provenance from its exact generated-body digest."""

    expected = generated_decision_body(
        str(payload.get("human_id") or ""),
        title=str(payload.get("title") or ""),
        context=str(payload.get("context") or ""),
        decision=str(payload.get("decision") or ""),
    ).encode("utf-8")
    expected_sha = hashlib.sha256(expected).hexdigest()
    return (
        DECISION_BODY_FORMAT_GENERATED_V1
        if str(payload.get("body_sha") or "") == expected_sha
        else DECISION_BODY_FORMAT_CUSTOM
    )


def read_verified_decision_body(
    agent_dir: Path,
    *,
    body_path: str,
    body_sha: str,
    body_bytes: int,
    max_bytes: int | None = None,
) -> bytes:
    """Read a stable repository body only when path, size, and digest all agree."""

    if not body_path:
        raise DecisionBodyIntegrityError("canonical body path is missing")
    relative = Path(body_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise DecisionBodyIntegrityError("canonical body path is not repository-local")
    root = agent_dir.resolve()
    candidate = (agent_dir / relative).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise DecisionBodyIntegrityError("canonical body path escapes .agent-mesh") from exc
    if max_bytes is not None and max_bytes < 0:
        raise DecisionBodyIntegrityError("canonical body read limit must not be negative")
    try:
        with candidate.open("rb") as handle:
            before = os.fstat(handle.fileno())
            if max_bytes is not None and before.st_size > max_bytes:
                raise DecisionBodyIntegrityError(
                    f"canonical body exceeds the {max_bytes}-byte read limit"
                )
            data = handle.read(-1 if max_bytes is None else max_bytes + 1)
            after = os.fstat(handle.fileno())
    except OSError as exc:
        raise DecisionBodyIntegrityError(f"canonical body cannot be read: {exc}") from exc
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        raise DecisionBodyIntegrityError("canonical body changed during integrity verification")
    if max_bytes is not None and len(data) > max_bytes:
        raise DecisionBodyIntegrityError(
            f"canonical body exceeds the {max_bytes}-byte read limit"
        )
    if len(data) != int(body_bytes):
        raise DecisionBodyIntegrityError(
            f"canonical body size mismatch: expected {body_bytes}, found {len(data)}"
        )
    observed_sha = hashlib.sha256(data).hexdigest()
    if observed_sha != str(body_sha):
        raise DecisionBodyIntegrityError(
            f"canonical body digest mismatch: expected {body_sha}, found {observed_sha}"
        )
    return data


def is_valid_decision_tier(tier: str) -> bool:
    """Return whether *tier* is one of the five package-defined values."""

    return tier in DECISION_TIER_ENFORCEMENT


def enforcement_for_tier(tier: str) -> str:
    """Return conservative enforcement for both current and historical tiers."""

    return DECISION_TIER_ENFORCEMENT.get(tier, "none")


def normalize_decision_strings(values: Iterable[Any] | None) -> list[str]:
    """Return stable, non-empty decision metadata strings without duplicates."""

    normalized: list[str] = []
    seen: set[str] = set()
    for value in values or ():
        item = str(value).strip()
        if not item or item in seen:
            continue
        normalized.append(item)
        seen.add(item)
    return normalized


def normalize_decision_assumptions(values: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Return canonical authored assumption definitions with stable identities."""

    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_text: set[str] = set()
    for index, value in enumerate(values or (), start=1):
        if isinstance(value, Mapping):
            assumption_id = str(
                value.get("id") or value.get("assumption_id") or f"A{index}"
            ).strip()
            text = str(value.get("text") or value.get("statement") or "").strip()
            raw_references = value.get("references", value.get("references_decisions", []))
            if isinstance(raw_references, str):
                raw_references = [raw_references]
            if not isinstance(raw_references, list):
                raise ValueError(f"assumption {assumption_id or index} references must be an array")
            references = normalize_decision_strings(raw_references)
        else:
            assumption_id = f"A{index}"
            text = str(value).strip()
            references = []
        if not _ASSUMPTION_ID_RE.fullmatch(assumption_id):
            raise ValueError(f"invalid assumption id: {assumption_id or '[empty]'}")
        if not text:
            raise ValueError(f"assumption {assumption_id} text must not be empty")
        if assumption_id in seen_ids:
            raise ValueError(f"duplicate assumption id: {assumption_id}")
        if text in seen_text:
            raise ValueError(f"duplicate assumption text: {text}")
        normalized.append({"id": assumption_id, "text": text, "references": references})
        seen_ids.add(assumption_id)
        seen_text.add(text)
    return normalized


def normalize_decision_file_evidence_reference(
    value: Any,
    *,
    require_digest: bool,
) -> tuple[str, str | None]:
    """Return one normalized repository path and its optional SHA-256 binding."""

    reference = str(value).strip()
    path_value, separator, digest = reference.rpartition(DECISION_FILE_EVIDENCE_SEPARATOR)
    if separator:
        if _SHA256_RE.fullmatch(digest) is None:
            raise ValueError(
                "file evidence SHA-256 must be exactly 64 lowercase hexadecimal characters"
            )
    else:
        path_value = reference
        digest = ""
        if require_digest:
            raise ValueError(
                "file evidence must use PATH@sha256:DIGEST with a 64-character "
                "lowercase SHA-256 digest"
            )

    if not path_value or "\x00" in path_value:
        raise ValueError("file evidence path must be a non-empty repository-relative path")
    if "\\" in path_value:
        raise ValueError("file evidence path must use '/' separators")
    if path_value.startswith("/") or re.match(r"^[A-Za-z]:/", path_value):
        raise ValueError(f"file evidence path must be repository-relative: {path_value}")
    path = PurePosixPath(path_value)
    if any(part == ".." for part in path.parts):
        raise ValueError(f"file evidence path must not traverse outside the repository: {path_value}")
    normalized_path = path.as_posix()
    if normalized_path in {"", "."}:
        raise ValueError("file evidence path must identify a file")
    if normalized_path.startswith("../"):
        raise ValueError(f"file evidence path must not traverse outside the repository: {path_value}")
    return normalized_path, digest or None


def parse_decision_contract_version(value: Any) -> int:
    """Return the internal version while keeping V8's wire discriminator closed."""

    if value is None or value == "":
        return 0
    if value == DECISION_V8_CONTRACT_DISCRIMINATOR:
        return 8
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("decision_contract_version is unsupported")
    version = value
    if version < 0 or version > DECISION_CONTRACT_VERSION:
        raise ValueError(f"unsupported decision_contract_version: {value}")
    return version


def normalize_decision_contract_documents(value: Any) -> list[str]:
    """Validate the closed, canonical V8 contract-document binding array."""

    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("contract_documents must be a string array")
    if len(value) > MAX_DECISION_CONTRACT_DOCUMENTS:
        raise ValueError(
            "contract_documents exceeds the maximum of "
            f"{MAX_DECISION_CONTRACT_DOCUMENTS} bindings"
        )
    normalized: list[str] = []
    for item in value:
        try:
            item.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("contract document bindings must be valid UTF-8") from exc
        path, digest = normalize_decision_file_evidence_reference(item, require_digest=True)
        assert digest is not None
        if len(path.encode("utf-8")) > MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES:
            raise ValueError(
                "contract document path exceeds "
                f"{MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES} UTF-8 bytes"
            )
        normalized.append(f"{path}{DECISION_FILE_EVIDENCE_SEPARATOR}{digest}")
    if len(normalized) != len(set(normalized)):
        raise ValueError("contract_documents must not contain duplicate bindings")
    if normalized != sorted(normalized):
        raise ValueError("contract_documents must be canonically sorted")
    return normalized


def _decision_file_evidence_digest(project_root: Path, relative_path: str) -> str:
    """Read one contained regular file stably and return its SHA-256 digest."""

    try:
        root = project_root.resolve(strict=True)
    except OSError as exc:
        raise ValueError("decision evidence repository is unavailable") from exc
    lexical = root / relative_path
    try:
        candidate = lexical.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"file evidence is unavailable: {relative_path}") from exc
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"file evidence path escapes the repository: {relative_path}") from exc

    try:
        candidate_stat = candidate.stat()
        if not stat.S_ISREG(candidate_stat.st_mode):
            raise ValueError(f"file evidence path is not a regular file: {relative_path}")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        descriptor = os.open(candidate, flags)
        with os.fdopen(descriptor, "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError(f"file evidence path is not a regular file: {relative_path}")
            if before.st_size > MAX_DECISION_FILE_EVIDENCE_BYTES:
                raise ValueError(
                    "file evidence exceeds "
                    f"{MAX_DECISION_FILE_EVIDENCE_BYTES} bytes: {relative_path}"
                )
            digest = hashlib.sha256()
            observed_bytes = 0
            while chunk := handle.read(1024 * 1024):
                observed_bytes += len(chunk)
                if observed_bytes > MAX_DECISION_FILE_EVIDENCE_BYTES:
                    raise ValueError(
                        "file evidence exceeds "
                        f"{MAX_DECISION_FILE_EVIDENCE_BYTES} bytes: {relative_path}"
                    )
                digest.update(chunk)
            after = os.fstat(handle.fileno())
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"file evidence cannot be read safely: {relative_path}") from exc

    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        raise ValueError(f"file evidence changed while being read: {relative_path}")
    return digest.hexdigest()


def bind_decision_file_evidence(
    project_root: Path,
    value: Any,
    *,
    allow_extensions: bool = False,
) -> dict[str, list[str]]:
    """Resolve file evidence to normalized repository paths bound to exact bytes."""

    normalized = normalize_decision_evidence(value, allow_extensions=allow_extensions)
    bound: dict[str, list[str]] = {}
    for kind, references in normalized.items():
        if kind not in DECISION_FILE_EVIDENCE_KINDS:
            bound[kind] = references
            continue
        bound_references: list[str] = []
        for reference in references:
            relative_path, expected_digest = normalize_decision_file_evidence_reference(
                reference,
                require_digest=False,
            )
            observed_digest = _decision_file_evidence_digest(project_root, relative_path)
            if expected_digest is not None and expected_digest != observed_digest:
                raise ValueError(
                    "file evidence digest mismatch for "
                    f"{relative_path}: expected {expected_digest}, found {observed_digest}"
                )
            bound_references.append(
                f"{relative_path}{DECISION_FILE_EVIDENCE_SEPARATOR}{observed_digest}"
            )
        bound[kind] = sorted(normalize_decision_strings(bound_references))
    return {kind: bound[kind] for kind in sorted(bound)}


def decision_file_evidence_references(value: Any) -> tuple[str, ...]:
    """Return the stored file-reference values from normalized decision evidence."""

    normalized = normalize_decision_evidence(value, allow_extensions=True)
    return tuple(
        reference
        for kind in sorted(DECISION_FILE_EVIDENCE_KINDS)
        for reference in normalized.get(kind, [])
    )


def validate_decision_file_evidence_revision_reason(
    current_evidence: Any,
    next_evidence: Any,
    reason: str,
) -> None:
    """Require an explicit prior value and explanation for each changed file binding."""

    current_references = decision_file_evidence_references(current_evidence)
    next_references = set(decision_file_evidence_references(next_evidence))
    changed_references = [
        reference for reference in current_references if reference not in next_references
    ]
    if not changed_references:
        return
    unnamed_references = [reference for reference in changed_references if reference not in reason]
    if unnamed_references:
        raise ValueError(
            "changing or removing file evidence requires the revision reason to name each "
            "prior stored value exactly: " + ", ".join(unnamed_references)
        )
    explanation = reason
    for reference in changed_references:
        explanation = explanation.replace(reference, "")
    if re.search(r"[A-Za-z0-9]", explanation) is None:
        raise ValueError(
            "changing or removing file evidence requires the revision reason to explain "
            "the deliberate change in addition to naming the prior stored value"
        )


def decision_file_evidence_detail(
    project_root: Path,
    reference: Any,
    *,
    contract_version: int,
) -> dict[str, Any]:
    """Return a human-readable, advisory current-state view of one file reference."""

    canonical_reference = str(reference).strip()
    if contract_version < DECISION_CONTRACT_VERSION:
        try:
            path, digest = normalize_decision_file_evidence_reference(
                canonical_reference,
                require_digest=False,
            )
        except ValueError:
            path, digest = canonical_reference, None
        return {
            "path": path,
            "sha256": digest or "",
            "short_sha256": (digest[:12] if digest else ""),
            "canonical_reference": canonical_reference,
            "status": "legacy_unbound",
            "message": "Legacy V5/V6 file evidence has no canonical content binding.",
        }

    try:
        path, digest = normalize_decision_file_evidence_reference(
            canonical_reference,
            require_digest=True,
        )
    except ValueError as exc:
        return {
            "path": canonical_reference,
            "sha256": "",
            "short_sha256": "",
            "canonical_reference": canonical_reference,
            "status": "unavailable",
            "message": "The stored V7 file reference is invalid and cannot be verified.",
            "diagnostic": str(exc),
        }
    assert digest is not None
    try:
        observed_digest = _decision_file_evidence_digest(project_root, path)
    except ValueError as exc:
        return {
            "path": path,
            "sha256": digest,
            "short_sha256": digest[:12],
            "canonical_reference": canonical_reference,
            "status": "unavailable",
            "message": "The current project file could not be read safely.",
            "diagnostic": str(exc),
        }
    if observed_digest != digest:
        return {
            "path": path,
            "sha256": digest,
            "short_sha256": digest[:12],
            "observed_sha256": observed_digest,
            "observed_short_sha256": observed_digest[:12],
            "canonical_reference": canonical_reference,
            "status": "mismatched",
            "message": "The current project file does not match the stored digest.",
        }
    return {
        "path": path,
        "sha256": digest,
        "short_sha256": digest[:12],
        "observed_sha256": observed_digest,
        "observed_short_sha256": observed_digest[:12],
        "canonical_reference": canonical_reference,
        "status": "bound",
        "message": "The current project file matches the stored digest.",
    }


def normalize_decision_evidence(
    value: Any,
    *,
    allow_extensions: bool = False,
    require_bound_file_evidence: bool = False,
) -> dict[str, list[str]]:
    """Return a canonical evidence-kind to reference mapping."""

    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("evidence must be an object")
    normalized: dict[str, list[str]] = {}
    for raw_kind, raw_values in value.items():
        kind = str(raw_kind).strip()
        if kind not in DECISION_EVIDENCE_KINDS and not allow_extensions:
            raise ValueError(
                f"invalid evidence kind {kind!r}; expected one of: "
                + ", ".join(DECISION_EVIDENCE_KINDS)
            )
        if isinstance(raw_values, str):
            values = [raw_values]
        elif isinstance(raw_values, list) and all(isinstance(item, str) for item in raw_values):
            values = raw_values
        elif allow_extensions:
            values = raw_values if isinstance(raw_values, list) else [raw_values]
        else:
            raise ValueError(f"evidence {kind} must be a string or string array")
        references = normalize_decision_strings(values)
        if require_bound_file_evidence and kind in DECISION_FILE_EVIDENCE_KINDS:
            references = [
                (
                    f"{path}{DECISION_FILE_EVIDENCE_SEPARATOR}{digest}"
                    if digest is not None
                    else path
                )
                for path, digest in (
                    normalize_decision_file_evidence_reference(
                        reference,
                        require_digest=True,
                    )
                    for reference in references
                )
            ]
        references = sorted(references)
        if not references:
            raise ValueError(f"evidence {kind} requires at least one reference")
        normalized[kind] = references
    return {kind: normalized[kind] for kind in sorted(normalized)}


def parse_decision_evidence_entries(values: Iterable[Any] | None) -> dict[str, list[str]]:
    """Parse repeatable ``KIND=REFERENCE`` authoring values."""

    grouped: dict[str, list[str]] = {}
    for raw_value in values or ():
        entry = str(raw_value).strip()
        kind, separator, reference = entry.partition("=")
        kind = kind.strip()
        reference = reference.strip()
        if not separator or not kind or not reference:
            raise ValueError("evidence must use KIND=REFERENCE with both values non-empty")
        grouped.setdefault(kind, []).append(reference)
    return normalize_decision_evidence(grouped)


def normalize_decision_review_policy(
    value: Any,
    *,
    participants: Iterable[str] | None = None,
    allow_extensions: bool = False,
) -> dict[str, Any]:
    """Validate and canonicalize reviewer identities and quorum."""

    if value is None or value == {}:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("review_policy must be an object")
    unknown_fields = sorted(set(value) - {"required_reviewers", "approval_quorum"})
    if unknown_fields and not allow_extensions:
        raise ValueError("unsupported review_policy fields: " + ", ".join(unknown_fields))
    raw_reviewers = value.get("required_reviewers", [])
    if not isinstance(raw_reviewers, list) or not all(
        isinstance(item, str) for item in raw_reviewers
    ):
        raise ValueError("review_policy.required_reviewers must be a string array")
    stripped_reviewers = [item.strip() for item in raw_reviewers]
    if any(not item for item in stripped_reviewers):
        raise ValueError("review_policy.required_reviewers must not contain empty identities")
    if len(set(stripped_reviewers)) != len(stripped_reviewers):
        raise ValueError("review_policy.required_reviewers must contain unique identities")
    reviewers = sorted(stripped_reviewers)
    if not reviewers:
        empty_quorum_values = (None, "", 0) if allow_extensions else (None, "")
        if value.get("approval_quorum") not in empty_quorum_values:
            raise ValueError("approval_quorum requires at least one required reviewer")
        return {}
    configured = set(normalize_decision_strings(participants)) if participants is not None else None
    unknown_reviewers = [
        reviewer for reviewer in reviewers if configured is not None and reviewer not in configured
    ]
    if unknown_reviewers:
        raise ValueError(
            "required reviewer(s) are not configured participants: " + ", ".join(unknown_reviewers)
        )
    raw_quorum = value.get("approval_quorum")
    quorum = len(reviewers) if raw_quorum is None else raw_quorum
    if isinstance(quorum, bool) or not isinstance(quorum, int):
        raise ValueError("approval_quorum must be an integer")
    if quorum < 1 or quorum > len(reviewers):
        raise ValueError(
            f"approval_quorum must be between 1 and {len(reviewers)} for this reviewer set"
        )
    return {"required_reviewers": reviewers, "approval_quorum": quorum}


def decision_current_revision_events(meta: Any) -> list[Mapping[str, Any]]:
    """Return lifecycle events after the latest authority-changing amendment."""

    if not isinstance(meta, Mapping):
        return []
    event_log = meta.get("event_log", [])
    if not isinstance(event_log, list):
        return []
    boundary = -1
    for index, item in enumerate(event_log):
        if not isinstance(item, Mapping) or item.get("kind") != "decision_metadata_updated":
            continue
        payload = item.get("payload", {})
        fields = payload.get("fields_changed", {}) if isinstance(payload, Mapping) else {}
        if not isinstance(fields, Mapping):
            continue
        status_change = fields.get("status")
        returns_to_proposed = (
            isinstance(status_change, list)
            and len(status_change) == 2
            and status_change[1] == "proposed"
        )
        if returns_to_proposed or any(field != "status" for field in fields):
            boundary = index
    return [item for item in event_log[boundary + 1 :] if isinstance(item, Mapping)]


def decision_review_progress(meta: Any, revision_sha: str) -> dict[str, Any]:
    """Return deterministic approval progress for the current decision revision."""

    if not isinstance(meta, Mapping):
        meta = {}
    policy = normalize_decision_review_policy(meta.get("review_policy", {}), allow_extensions=True)
    required = list(policy.get("required_reviewers", []))
    quorum = int(policy.get("approval_quorum") or 0)
    approved: set[str] = set()
    revision_events = decision_current_revision_events(meta)
    approval_shas = {
        str(payload.get("approved_revision_sha") or "")
        for item in revision_events
        if item.get("kind") == "decision_accepted"
        for payload in [item.get("payload", {})]
        if isinstance(payload, Mapping) and payload.get("approved_revision_sha")
    }
    approval_revision_sha = revision_sha
    if revision_sha not in approval_shas and len(approval_shas) == 1:
        approval_revision_sha = next(iter(approval_shas))
    for item in revision_events:
        if item.get("kind") != "decision_accepted":
            continue
        payload = item.get("payload", {})
        if not isinstance(payload, Mapping):
            continue
        if str(payload.get("approved_revision_sha") or "") != approval_revision_sha:
            continue
        reviewer = str(payload.get("accepted_by") or "")
        if reviewer in required:
            approved.add(reviewer)
    approved_reviewers = sorted(approved)
    return {
        "required_reviewers": required,
        "approval_quorum": quorum,
        "approved_reviewers": approved_reviewers,
        "remaining_reviewers": [item for item in required if item not in approved],
        "approvals_recorded": len(approved_reviewers),
        "quorum_reached": not required or len(approved_reviewers) >= quorum,
        "current_revision_sha": revision_sha,
        "approval_revision_sha": approval_revision_sha if approval_shas else "",
        "approval_binding": (
            "legacy_pre_authoring_digest"
            if approval_shas and approval_revision_sha != revision_sha
            else "current_revision"
        ),
    }


def _canonical_decision_assumptions_for_digest(
    values: Iterable[Any] | None,
) -> list[dict[str, Any]]:
    """Bind projected legacy assumptions without weakening authoring validation."""

    try:
        return normalize_decision_assumptions(values)
    except ValueError:
        canonical: list[dict[str, Any]] = []
        for index, value in enumerate(values or (), start=1):
            if isinstance(value, Mapping):
                assumption_id = str(value.get("id") or value.get("assumption_id") or f"A{index}")
                text = str(value.get("text") or value.get("statement") or "")
                references = value.get("references", value.get("references_decisions", []))
            else:
                assumption_id = f"A{index}"
                text = str(value)
                references = []
            if isinstance(references, list):
                canonical_references = [str(item) for item in references]
            else:
                canonical_references = [str(references)]
            canonical.append(
                {
                    "id": assumption_id,
                    "text": text,
                    "references": canonical_references,
                }
            )
        return canonical


def _canonical_decision_evidence_for_digest(value: Any) -> Any:
    """Bind extension evidence kinds retained by historical projections."""

    try:
        return normalize_decision_evidence(value, allow_extensions=True)
    except ValueError:
        if not isinstance(value, Mapping):
            return value
        return {
            str(kind): (
                [str(item) for item in references]
                if isinstance(references, list)
                else [str(references)]
            )
            for kind, references in sorted(value.items(), key=lambda item: str(item[0]))
        }


def _canonical_decision_review_policy_for_digest(value: Any) -> Any:
    """Bind known policy fields plus any retained historical extensions."""

    if value is None or value == {}:
        return {}
    if not isinstance(value, Mapping):
        return value
    try:
        normalized = normalize_decision_review_policy(value, allow_extensions=True)
    except ValueError:
        return {str(key): item for key, item in value.items()}
    extensions = {
        str(key): item
        for key, item in value.items()
        if key not in {"required_reviewers", "approval_quorum"}
    }
    return {**extensions, **normalized}


def decision_revision_digest(
    *,
    decision_id: str,
    human_id: str,
    title: str,
    tier: str,
    applicability_scope: str,
    owner: str,
    context: str,
    decision: str,
    body_sha: str,
    affected_code_globs: Iterable[Any] | None,
    exemptions: Iterable[Any] | None,
    generated_artifact_paths: Iterable[Any] | None,
    required_checks: Iterable[Any] | None,
    verification: Iterable[Any] | None,
    tags: Iterable[Any] | None,
    assumptions: Iterable[Any] | None = None,
    evidence: Any = None,
    review_policy: Any = None,
    invariants: Iterable[Any] | None = None,
    decision_contract_version: int = 0,
    contract_documents: Any = None,
) -> str:
    """Bind human approval to every authority-bearing field of one revision."""

    canonical_verification: list[dict[str, Any]] = []
    for item in normalize_decision_verification(verification):
        if item.get("schema") == SAFE_VERIFICATION_SCHEMA:
            canonical_verification.append(safe_verification_definition_material(item))
            continue
        canonical_verification.append(
            {
                key: item.get(key)
                for key in (
                    "command",
                    "execution_mode",
                    "argv",
                    "expected_signal",
                    "runtime_cost",
                    "drift_risk",
                )
                if item.get(key) is not None
            }
        )
    canonical_assumptions = _canonical_decision_assumptions_for_digest(assumptions)
    canonical_evidence = _canonical_decision_evidence_for_digest(evidence)
    canonical_review_policy = _canonical_decision_review_policy_for_digest(review_policy)
    canonical_invariants: list[dict[str, Any]] = []
    if invariants:
        from agent_mesh.core.decision_invariants import decision_invariant_revision_material

        canonical_invariants = decision_invariant_revision_material(invariants)
    payload: dict[str, Any] = {
        "decision_id": str(decision_id),
        "human_id": str(human_id),
        "title": str(title),
        "tier": str(tier),
        "applicability_scope": str(applicability_scope),
        "owner": str(owner),
        "context": str(context),
        "decision": str(decision),
        "body_sha": str(body_sha),
        "affected_code_globs": normalize_decision_strings(affected_code_globs),
        "exemptions": normalize_decision_strings(exemptions),
        "generated_artifact_paths": normalize_decision_strings(generated_artifact_paths),
        "required_checks": normalize_decision_strings(required_checks),
        "verification": canonical_verification,
        "tags": normalize_decision_strings(tags),
    }
    # Preserve the digest of historical revisions whose un-authored metadata was
    # represented by empty required fields. Non-empty values become authority-bearing.
    if canonical_assumptions:
        payload["assumptions"] = canonical_assumptions
    if canonical_evidence:
        payload["evidence"] = canonical_evidence
    if canonical_review_policy:
        payload["review_policy"] = canonical_review_policy
    if canonical_invariants:
        payload["invariants"] = canonical_invariants
    if decision_contract_version == 8:
        payload["decision_contract_version"] = DECISION_V8_CONTRACT_DISCRIMINATOR
        payload["contract_documents"] = normalize_decision_contract_documents(
            [] if contract_documents is None else contract_documents
        )
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def applicability_scope_for(
    value: Any | None,
    affected_code_globs: Iterable[Any] | None,
) -> str:
    """Return an explicit scope or the conservative historical inference."""

    if value is None or not str(value).strip():
        return "paths" if normalize_decision_strings(affected_code_globs) else "manual"
    return str(value).strip()


def decision_applicability_issues(
    *,
    applicability_scope: Any | None,
    tier: str,
    affected_code_globs: Iterable[Any] | None,
    exemptions: Iterable[Any] | None = None,
    generated_artifact_paths: Iterable[Any] | None = None,
) -> tuple[str, ...]:
    """Return typed-scope and meshglob-v1 issues without mutating historical state."""

    affected = normalize_decision_strings(affected_code_globs)
    exempt = normalize_decision_strings(exemptions)
    generated = normalize_decision_strings(generated_artifact_paths)
    scope = applicability_scope_for(applicability_scope, affected)
    issues: list[str] = []
    if scope not in DECISION_APPLICABILITY_SCOPES:
        issues.append(
            "applicability_scope must be one of: " + ", ".join(DECISION_APPLICABILITY_SCOPES)
        )
        return tuple(issues)
    if scope == "paths" and not affected:
        issues.append("paths applicability_scope requires at least one affected code glob")
    if scope == "repository" and affected:
        issues.append("repository applicability_scope cannot contain affected code globs")
    if scope == "manual" and (affected or exempt or generated):
        issues.append("manual applicability_scope cannot contain path filters")
    if scope == "manual" and enforcement_for_tier(tier) == "required":
        issues.append(f"{tier} requires paths or repository applicability_scope")
    for label, patterns in (
        ("affected code globs", affected),
        ("exemptions", exempt),
        ("generated artifact paths", generated),
    ):
        try:
            validate_decision_patterns(tuple(patterns))
        except DecisionGlobError as exc:
            issues.append(f"invalid {label}: {exc}")
    return tuple(issues)


def parse_decision_verification_argv(command: str) -> tuple[str, ...]:
    """Parse one verification command into argv without invoking a shell.

    Unquoted shell control operators are rejected so legacy commands that relied
    on pipes, redirection, command grouping, or command chaining fail closed
    instead of silently changing meaning. Quoted punctuation remains a literal
    argument. Environment expansion and glob expansion are intentionally absent.
    """

    command = str(command).strip()
    if not command:
        raise DecisionVerificationError("verification command must not be empty")
    if "\x00" in command or "\n" in command or "\r" in command:
        raise DecisionVerificationError(
            "verification command must be one NUL-free line of argv text"
        )
    lexer = shlex.shlex(command, posix=True, punctuation_chars="();<>|&")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        argv = tuple(lexer)
    except ValueError as exc:
        raise DecisionVerificationError(f"invalid verification argv: {exc}") from exc
    if not argv:
        raise DecisionVerificationError("verification command must contain an executable")
    control = next(
        (token for token in argv if token and set(token).issubset(_SHELL_CONTROL_CHARS)),
        None,
    )
    if control is not None:
        raise DecisionVerificationError(
            f"verification command uses shell control operator {control!r}; "
            "invoke a reviewed repository script as argv instead"
        )
    executable = argv[0]
    if "=" in executable:
        name, _, _value = executable.partition("=")
        if name and name.replace("_", "a").isalnum() and not name[0].isdigit():
            raise DecisionVerificationError(
                "verification command starts with a shell environment assignment; "
                "use `env NAME=value command ...` or a reviewed repository script"
            )
    return argv


def _normalized_safe_relative_path(value: Any, *, field: str, allow_dot: bool) -> str:
    path = str(value)
    if path == "." and allow_dot:
        return path
    if (
        not path
        or path != path.strip()
        or "\\" in path
        or path.startswith("/")
        or re.match(r"^[A-Za-z]:", path)
    ):
        raise DecisionVerificationError(f"{field} must be a normalized repository-relative path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise DecisionVerificationError(f"{field} contains an unsafe path segment")
    return path


def normalize_safe_verification_definition(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate one closed, authority-bearing safe verification definition."""

    supplied_fields = set(value)
    valid_fields = {
        SAFE_VERIFICATION_FIELDS,
        SAFE_VERIFICATION_FIELDS | SAFE_VERIFICATION_DERIVED_FIELDS,
    }
    if supplied_fields not in valid_fields:
        missing = sorted(SAFE_VERIFICATION_FIELDS - supplied_fields)
        extra = sorted(
            supplied_fields - SAFE_VERIFICATION_FIELDS - SAFE_VERIFICATION_DERIVED_FIELDS
        )
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unknown " + ", ".join(extra))
        raise DecisionVerificationError(
            "safe verification definition fields are invalid: " + "; ".join(detail)
        )
    if value.get("schema") != SAFE_VERIFICATION_SCHEMA:
        raise DecisionVerificationError("safe verification schema is unsupported")

    raw_argv = value.get("argv")
    if not isinstance(raw_argv, list) or not raw_argv or len(raw_argv) > 256:
        raise DecisionVerificationError("safe verification argv must be a non-empty string array")
    argv: list[str] = []
    for part in raw_argv:
        if (
            not isinstance(part, str)
            or not part
            or part != part.strip("\x00\r\n")
            or any(character in part for character in ("\x00", "\r", "\n", "`", "$"))
        ):
            raise DecisionVerificationError(
                "safe verification argv entries must be non-empty literal text without "
                "interpolation or control characters"
            )
        if set(part).issubset(_SHELL_CONTROL_CHARS):
            raise DecisionVerificationError(
                f"safe verification argv uses shell control operator {part!r}"
            )
        argv.append(part)

    raw_executable = value.get("executable")
    if not isinstance(raw_executable, Mapping) or set(raw_executable) != {
        "kind",
        "path",
        "sha256",
    }:
        raise DecisionVerificationError(
            "safe verification executable must contain exactly kind, path, and sha256"
        )
    executable_kind = str(raw_executable.get("kind") or "")
    executable_path = str(raw_executable.get("path") or "")
    if executable_kind == "repository":
        executable_path = _normalized_safe_relative_path(
            executable_path, field="safe verification executable.path", allow_dot=False
        )
    elif executable_kind == "allowlisted":
        candidate = Path(executable_path)
        if not candidate.is_absolute() or executable_path != str(candidate):
            raise DecisionVerificationError(
                "allowlisted safe verification executable.path must be absolute"
            )
    else:
        raise DecisionVerificationError(
            "safe verification executable.kind must be repository or allowlisted"
        )
    executable_sha = str(raw_executable.get("sha256") or "")
    if not re.fullmatch(r"[0-9a-f]{64}", executable_sha):
        raise DecisionVerificationError(
            "safe verification executable.sha256 must be lowercase SHA-256"
        )
    if argv[0] != executable_path:
        raise DecisionVerificationError(
            "safe verification argv[0] must equal the pinned executable path"
        )

    cwd = _normalized_safe_relative_path(
        value.get("cwd"), field="safe verification cwd", allow_dot=True
    )
    raw_environment = value.get("environment_allowlist")
    if not isinstance(raw_environment, list) or len(raw_environment) > 64:
        raise DecisionVerificationError(
            "safe verification environment_allowlist must be a string array"
        )
    environment: list[str] = []
    for raw_name in raw_environment:
        if not isinstance(raw_name, str) or not _ENVIRONMENT_NAME_RE.fullmatch(raw_name):
            raise DecisionVerificationError(
                "safe verification environment_allowlist contains an invalid name"
            )
        upper_name = raw_name.upper()
        if any(marker in upper_name for marker in _CREDENTIAL_NAME_MARKERS):
            raise DecisionVerificationError(
                f"safe verification environment variable looks credential-bearing: {raw_name}"
            )
        if raw_name in environment:
            raise DecisionVerificationError(
                f"safe verification environment variable is duplicated: {raw_name}"
            )
        environment.append(raw_name)
    environment.sort()

    if value.get("credential_policy") != "deny_known_credentials":
        raise DecisionVerificationError(
            "safe verification credential_policy must be deny_known_credentials"
        )
    network_policy = str(value.get("network_policy") or "")
    if network_policy not in {"deny", "unrestricted"}:
        raise DecisionVerificationError(
            "safe verification network_policy must be deny or unrestricted"
        )
    mutation_policy = str(value.get("mutation_policy") or "")
    if mutation_policy != "tracked_change_set_unchanged":
        raise DecisionVerificationError(
            "safe verification mutation_policy must be tracked_change_set_unchanged"
        )

    timeout_seconds = value.get("timeout_seconds")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 1 <= timeout_seconds <= SAFE_VERIFICATION_MAX_TIMEOUT_SECONDS
    ):
        raise DecisionVerificationError(
            f"safe verification timeout_seconds must be from 1 to "
            f"{SAFE_VERIFICATION_MAX_TIMEOUT_SECONDS}"
        )
    output_ceiling = value.get("output_ceiling_bytes")
    if (
        isinstance(output_ceiling, bool)
        or not isinstance(output_ceiling, int)
        or not 1024 <= output_ceiling <= SAFE_VERIFICATION_MAX_OUTPUT_BYTES
    ):
        raise DecisionVerificationError(
            f"safe verification output_ceiling_bytes must be from 1024 to "
            f"{SAFE_VERIFICATION_MAX_OUTPUT_BYTES}"
        )
    raw_exit_codes = value.get("expected_exit_codes")
    if not isinstance(raw_exit_codes, list) or not raw_exit_codes or len(raw_exit_codes) > 16:
        raise DecisionVerificationError(
            "safe verification expected_exit_codes must be a non-empty integer array"
        )
    exit_codes: list[int] = []
    for exit_code in raw_exit_codes:
        if (
            isinstance(exit_code, bool)
            or not isinstance(exit_code, int)
            or not 0 <= exit_code <= 255
            or exit_code in exit_codes
        ):
            raise DecisionVerificationError(
                "safe verification expected_exit_codes must contain unique values from 0 to 255"
            )
        exit_codes.append(exit_code)
    exit_codes.sort()

    expected_signal = (
        f"exit {exit_codes[0]}"
        if len(exit_codes) == 1
        else "exit in [" + ", ".join(str(code) for code in exit_codes) + "]"
    )
    normalized = {
        "schema": SAFE_VERIFICATION_SCHEMA,
        "command": shlex.join(argv),
        "execution_mode": VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1,
        "argv": argv,
        "executable": {
            "kind": executable_kind,
            "path": executable_path,
            "sha256": executable_sha,
        },
        "cwd": cwd,
        "environment_allowlist": environment,
        "credential_policy": "deny_known_credentials",
        "network_policy": network_policy,
        "timeout_seconds": timeout_seconds,
        "output_ceiling_bytes": output_ceiling,
        "mutation_policy": mutation_policy,
        "expected_exit_codes": exit_codes,
        "expected_signal": expected_signal,
    }
    if SAFE_VERIFICATION_DERIVED_FIELDS.issubset(supplied_fields):
        mismatches = [
            field
            for field in SAFE_VERIFICATION_DERIVED_FIELDS
            if value.get(field) != normalized[field]
        ]
        if mismatches:
            raise DecisionVerificationError(
                "safe verification derived fields disagree: " + ", ".join(sorted(mismatches))
            )
    return normalized


def safe_verification_definition_material(value: Mapping[str, Any]) -> dict[str, Any]:
    """Return the closed authored fields from one normalized safe definition."""

    return {key: value[key] for key in sorted(SAFE_VERIFICATION_FIELDS)}


def normalize_decision_verification(
    values: Iterable[Any] | None,
    *,
    reject_unsafe: bool = False,
) -> list[dict[str, Any]]:
    """Normalize string or typed verification definitions.

    New authoring surfaces pass ``reject_unsafe=True`` and persist an explicit
    argv definition. Historical events remain replayable: safe strings project
    as ``legacy_argv`` and shell-dependent strings as ``legacy_shell`` so the
    executor can refuse them with an amendment path.
    """

    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for value in values or ():
        if isinstance(value, Mapping) and value.get("schema") is not None:
            item = normalize_safe_verification_definition(value)
            command = str(item["command"])
            if command not in seen:
                normalized.append(item)
                seen.add(command)
            continue
        refuse_legacy_definition = False
        if isinstance(value, Mapping):
            command = str(value.get("command") or "").strip()
            expected_signal = str(value.get("expected_signal") or "exit 0").strip()
            item = dict(value)
            raw_argv = value.get("argv")
            if raw_argv is not None:
                if not isinstance(raw_argv, (list, tuple)) or not raw_argv:
                    raise DecisionVerificationError(
                        "verification argv must be a non-empty string array"
                    )
                if any(not isinstance(part, str) for part in raw_argv):
                    raise DecisionVerificationError(
                        "verification argv must be a non-empty string array"
                    )
                argv = tuple(raw_argv)
                if any(not part or "\x00" in part for part in argv):
                    raise DecisionVerificationError(
                        "verification argv entries must be non-empty and NUL-free"
                    )
                canonical_command = shlex.join(argv)
                if command and command != canonical_command:
                    if reject_unsafe:
                        raise DecisionVerificationError(
                            "verification command and argv disagree; provide only argv or its "
                            "canonical text"
                        )
                    argv = ()
                    item.pop("argv", None)
                    item["execution_mode"] = VERIFICATION_EXECUTION_MODE_LEGACY_SHELL
                    refuse_legacy_definition = True
                command = command or canonical_command
            else:
                argv = ()
        else:
            command = str(value).strip()
            item = {"command": command, "expected_signal": "exit 0"}
            expected_signal = "exit 0"
            argv = ()
        if not command or command in seen:
            continue
        if refuse_legacy_definition:
            pass
        elif not argv:
            try:
                argv = parse_decision_verification_argv(command)
            except DecisionVerificationError:
                if reject_unsafe:
                    raise
                item.pop("argv", None)
                item["execution_mode"] = VERIFICATION_EXECUTION_MODE_LEGACY_SHELL
            else:
                item["argv"] = list(argv)
                item["execution_mode"] = (
                    VERIFICATION_EXECUTION_MODE_ARGV
                    if reject_unsafe
                    else VERIFICATION_EXECUTION_MODE_LEGACY_ARGV
                )
                if reject_unsafe:
                    command = shlex.join(argv)
        else:
            item["argv"] = list(argv)
            item["execution_mode"] = VERIFICATION_EXECUTION_MODE_ARGV
        item["command"] = command
        item["expected_signal"] = expected_signal
        normalized.append(item)
        seen.add(command)
    return normalized


def decision_verification_from_projection(row: Mapping[str, Any]) -> dict[str, Any]:
    """Rehydrate one verification while preserving replay-compatible legacy rows."""

    definition_json = row.get("definition_json") if hasattr(row, "get") else None
    if definition_json is None:
        try:
            definition_json = row["definition_json"]
        except (IndexError, KeyError):
            definition_json = None
    if definition_json:
        try:
            parsed = json.loads(str(definition_json))
        except (TypeError, ValueError) as exc:
            raise DecisionVerificationError(
                "stored safe verification definition is invalid JSON"
            ) from exc
        if not isinstance(parsed, Mapping):
            raise DecisionVerificationError(
                "stored safe verification definition must be an object"
            )
        return normalize_safe_verification_definition(parsed)
    return {
        "command": str(row["command"]),
        "execution_mode": str(row["execution_mode"]),
        "argv": json.loads(str(row["argv_json"])) if row["argv_json"] else None,
        "expected_signal": str(row["expected_signal"]),
        "runtime_cost": row["runtime_cost"],
        "drift_risk": row["drift_risk"],
    }


def decision_completeness_issues(
    *,
    tier: str,
    owner: str | None,
    affected_code_globs: Iterable[Any] | None,
    verification: Iterable[Any] | None,
    applicability_scope: Any | None = None,
    exemptions: Iterable[Any] | None = None,
    generated_artifact_paths: Iterable[Any] | None = None,
) -> tuple[str, ...]:
    """Return acceptance blockers for the documented decision-tier contract.

    Proposal and replay remain permissive so drafts and historical records stay
    readable. Both approval surfaces call this helper immediately before an
    acceptance event is appended.
    """

    issues: list[str] = []
    globs = normalize_decision_strings(affected_code_globs)
    commands = normalize_decision_verification(verification)
    scope = applicability_scope_for(applicability_scope, globs)

    if not is_valid_decision_tier(tier):
        issues.append(
            f"historical tier {tier!r} is not in the canonical tier set; use one of: "
            + ", ".join(DECISION_TIERS)
        )

    issues.extend(
        decision_applicability_issues(
            applicability_scope=scope,
            tier=tier,
            affected_code_globs=globs,
            exemptions=exemptions,
            generated_artifact_paths=generated_artifact_paths,
        )
    )

    if tier in {"architecture_contract", "production_invariant", "compliance_security"}:
        if not str(owner or "").strip():
            issues.append(f"{tier} requires an owner")
        if not commands:
            issues.append(f"{tier} requires at least one verification command")

    comma_globs = [glob for glob in globs if "," in glob]
    if comma_globs:
        issues.append(
            "affected code globs must be separate entries, not comma-separated: "
            + "; ".join(comma_globs)
        )

    return tuple(issues)


@dataclass(frozen=True)
class DecisionLineageSummary:
    content_revisions: int
    revisit_annotations: int


def decision_lineage_summary(meta: Mapping[str, Any]) -> DecisionLineageSummary:
    """Summarize revision and revisit events from projected decision metadata."""

    content_revisions = 0
    revisit_annotations = 0
    event_log = meta.get("event_log", [])
    if not isinstance(event_log, list):
        return DecisionLineageSummary(0, 0)

    for item in event_log:
        if not isinstance(item, dict):
            continue
        kind = item.get("kind")
        if kind == "decision_revisited":
            revisit_annotations += 1
            continue
        if kind != "decision_metadata_updated":
            continue
        payload = item.get("payload", {})
        if not isinstance(payload, dict):
            continue
        if payload.get("change_kind") == "content_revision":
            content_revisions += 1
            continue
        # Compatibility: older Workbench revisions were a revisit annotation
        # followed by a metadata update that returned the decision to Proposed.
        fields = payload.get("fields_changed", {})
        status_change = fields.get("status") if isinstance(fields, dict) else None
        if (
            isinstance(status_change, list)
            and len(status_change) == 2
            and status_change[0] in {"accepted", "in_force"}
            and status_change[1] == "proposed"
        ):
            content_revisions += 1

    return DecisionLineageSummary(content_revisions, revisit_annotations)
