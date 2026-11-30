"""Bounded UTF-8 repository artifact bytes, selected by trusted exact-read code.

This primitive does not authorize an artifact reference. The caller must first
resolve its registered, content-bound reference in the protected host scope.
Every call uses a fresh native read session, never a cache across tool calls.
"""
from __future__ import annotations

import math
from pathlib import Path, PurePosixPath
import re

from agent_mesh.core.contract_documents import ContractReadSession
from agent_mesh.core.decision_schema import (
    MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES, MAX_DECISION_FILE_EVIDENCE_BYTES,
)

MAX_ARTIFACT_BYTES = MAX_DECISION_FILE_EVIDENCE_BYTES  # Native 64 MiB bound.
_SENSITIVE_COMPONENT = re.compile(
    r"(?:private|secrets?|credentials?|auth|tokens?|passwords?)(?:[._-].*)?",
    re.IGNORECASE,
)
_SENSITIVE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".p8", ".kdbx",
                                ".sqlite", ".sqlite3", ".db"})


class ArtifactReadError(ValueError):
    """Closed error code only; never carries a path, exception or file content."""


def _validate_path(path: str) -> None:
    if (type(path) is not str or not path or path != path.strip()
            or "\x00" in path or "\\" in path or path.startswith("/")
            or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path)):
        raise ArtifactReadError("invalid_input")
    try:
        if len(path.encode("utf-8")) > MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES:
            raise ArtifactReadError("invalid_input")
    except UnicodeError:
        raise ArtifactReadError("invalid_input") from None
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ArtifactReadError("invalid_input")
    for part in parts:
        lower = part.casefold()
        if (part.startswith(".") or _SENSITIVE_COMPONENT.fullmatch(part)
                or lower in {"env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
                or lower.startswith("env.") or PurePosixPath(part).suffix.casefold() in _SENSITIVE_SUFFIXES):
            raise ArtifactReadError("access_denied")


def read_artifact_bytes(project_root: Path, path: str, sha256: str, *, deadline: float) -> bytes:
    """Return full exact UTF-8 bytes only after native stable identity/SHA checks.

    Root must already be the host's canonical absolute repository path. Reject
    every symlink component, including links that happen to point inside the
    repository. Size/deadline exhaustion establishes no absence or partial read.
    Host pagination must slice the returned verified bytes at UTF-8 boundaries.
    """
    _validate_path(path)
    try:
        valid_deadline = type(deadline) in {float, int} and math.isfinite(deadline)
    except OverflowError:
        valid_deadline = False
    if (type(sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            or not valid_deadline):
        raise ArtifactReadError("invalid_input")
    try:
        root = Path(project_root)
        session = ContractReadSession(root, deadline, max_reads=1, max_metadata_bytes=MAX_ARTIFACT_BYTES)
        status, _, data = session.read(path, sha256, max_file_bytes=MAX_ARTIFACT_BYTES)
    except (OSError, ValueError, TypeError):
        raise ArtifactReadError("source_unavailable") from None
    if status == "matching" and isinstance(data, bytes):
        return data
    code = {"unsafe": "access_denied", "changed": "stale_artifact",
            "omitted": "artifact_limit_exceeded"}.get(status, "source_unavailable")
    raise ArtifactReadError(code)


def verify_artifact_digest(project_root: Path, path: str, sha256: str, *, deadline: float) -> None:
    """Verify an authorized binary evidence binding without returning its bytes."""
    _validate_path(path)
    try:
        valid_deadline = type(deadline) in {float, int} and math.isfinite(deadline)
    except OverflowError:
        valid_deadline = False
    if (type(sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            or not valid_deadline):
        raise ArtifactReadError("invalid_input")
    try:
        session = ContractReadSession(Path(project_root), deadline,
            max_reads=1, max_metadata_bytes=MAX_ARTIFACT_BYTES)
        status, _, _ = session.read(path, sha256, max_file_bytes=MAX_ARTIFACT_BYTES,
                                    require_utf8=False)
    except (OSError, ValueError, TypeError):
        raise ArtifactReadError("source_unavailable") from None
    if status == "matching":
        return
    code = {"unsafe": "access_denied", "changed": "stale_artifact",
            "omitted": "artifact_limit_exceeded"}.get(status, "source_unavailable")
    raise ArtifactReadError(code)
