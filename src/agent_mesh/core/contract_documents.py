"""Bounded, read-only discovery and exact-bound contract text retrieval."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import stat
import time
from typing import Any

from agent_mesh.core.decision_projection import (
    decision_contract_documents_from_projection,
    decision_revision_sha_from_projection,
)
from agent_mesh.core.decision_schema import normalize_decision_file_evidence_reference

CONTRACT_DOCUMENT_CONTEXT_SCHEMA = "agent-mesh.contract-document-context.v1"
CONTRACT_DOCUMENT_TEXT_SCHEMA = "agent-mesh.contract-document-text.v1"
MAX_CONTRACT_DOCUMENTS = 64
MAX_CONTRACT_FILE_BYTES = 256 * 1024
MAX_CONTRACT_TOTAL_BYTES = 1024 * 1024
MAX_CONTRACT_SECONDS = 1.0
MAX_CONTRACT_TEXT_BYTES = 64 * 1024
MAX_CONTRACT_TEXT_OUTPUT_BYTES = 512 * 1024


class UnsupportedContractDocuments(ValueError):
    """A consumer cannot represent the selected contract-document context."""


class _ReadFailure(Exception):
    def __init__(self, status: str):
        self.status = status


class ContractReadSession:
    """Operation-scoped verified-file cache with shared read budgets."""

    def __init__(
        self,
        project_root: Path,
        deadline: float,
        *,
        max_reads: int = MAX_CONTRACT_DOCUMENTS,
        max_metadata_bytes: int = MAX_CONTRACT_TOTAL_BYTES,
    ) -> None:
        absolute_root = Path(os.path.abspath(project_root))
        if project_root != absolute_root or project_root.resolve() != absolute_root:
            raise ValueError("project_root must be an absolute, canonical path without symlinks")
        self.project_root = absolute_root
        self.deadline = deadline
        self.max_reads = max_reads
        self.max_metadata_bytes = max_metadata_bytes
        self.used_bytes = 0
        self.read_count = 0
        self.exhausted_reason: str | None = None
        self.last_verified_utc: str | None = None
        self._cache: dict[tuple[str, str, bool], tuple[str, int, bytes | None]] = {}

    def matches_root(self, project_root: Path | None) -> bool:
        """Return whether a caller is using the root that owns this session."""
        return project_root is not None and project_root == self.project_root

    def read(
        self,
        path: str,
        digest: str,
        *,
        max_file_bytes: int = MAX_CONTRACT_FILE_BYTES,
        require_utf8: bool = True,
    ) -> tuple[str, int, bytes | None]:
        """Read or reuse one exact binding without resetting operation budgets."""
        try:
            normalized_path, normalized_digest = normalize_decision_file_evidence_reference(
                path + "@sha256:" + digest, require_digest=True
            )
        except (TypeError, ValueError):
            return "unsafe", 0, None
        if normalized_path != path or normalized_digest != digest:
            return "unsafe", 0, None
        if type(require_utf8) is not bool:
            return "unsafe", 0, None
        key = (path, digest, require_utf8)
        if time.monotonic() >= self.deadline:
            self.exhausted_reason = self.exhausted_reason or "deadline"
            return "omitted", 0, None
        cached = self._cache.get(key)
        if cached is not None:
            status, used, data = cached
            if status == "matching" and data is not None and len(data) > max_file_bytes:
                return "omitted", used, None
            return status, used, data
        if self.read_count >= self.max_reads:
            self.exhausted_reason = self.exhausted_reason or "read_count"
            return "omitted", 0, None
        remaining = self.max_metadata_bytes - self.used_bytes
        if remaining <= 0:
            self.exhausted_reason = self.exhausted_reason or "metadata_bytes"
            return "omitted", 0, None
        self.read_count += 1
        result = _read_verified_file(
            self.project_root,
            path,
            digest,
            remaining=remaining,
            deadline=self.deadline,
            max_file_bytes=max_file_bytes,
            require_utf8=require_utf8,
        )
        self.used_bytes += result[1]
        self._cache[key] = result
        if result[0] == "matching":
            self.last_verified_utc = (
                datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            )
        elif result[0] == "omitted" and time.monotonic() >= self.deadline:
            self.exhausted_reason = self.exhausted_reason or "deadline"
        elif result[0] == "omitted" and self.used_bytes >= self.max_metadata_bytes:
            self.exhausted_reason = self.exhausted_reason or "metadata_bytes"
        elif result[0] == "omitted":
            # The stable reader can refuse from fstat before consuming bytes.
            # That is still a byte-limit failure, not unexplained incompleteness.
            self.exhausted_reason = self.exhausted_reason or "file_or_metadata_bytes"
        return result


def _identity(value: os.stat_result) -> tuple[int, ...]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _open_contained(root: Path, parts: tuple[str, ...]) -> int:
    """Walk all components relative to held directory descriptors, never symlinks."""
    if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        raise _ReadFailure("unsafe")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(root, directory_flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, directory_flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor
        )
    finally:
        os.close(descriptor)


def _verify_file(
    root: Path, path: str, expected: str, *, remaining: int, deadline: float
) -> tuple[str, int]:
    status, used, _ = _read_verified_file(
        root, path, expected, remaining=remaining, deadline=deadline,
        max_file_bytes=MAX_CONTRACT_FILE_BYTES,
    )
    return status, used


def _read_verified_file(
    root: Path, path: str, expected: str, *, remaining: int, deadline: float,
    max_file_bytes: int, require_utf8: bool = True,
) -> tuple[str, int, bytes | None]:
    """Return bytes only after stable identity and digest validation.

    Text callers retain the UTF-8 requirement; binary callers must separately
    authorize the exact selector and must not expose these bytes as text.
    """
    used = 0
    try:
        if time.monotonic() >= deadline or remaining <= 0:
            raise _ReadFailure("omitted")
        descriptor = _open_contained(root, tuple(path.split("/")))
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise _ReadFailure("unsafe")
            limit = min(max_file_bytes, remaining)
            if before.st_size > limit:
                raise _ReadFailure("omitted")
            chunks = []
            while True:
                if time.monotonic() >= deadline:
                    raise _ReadFailure("omitted")
                chunk = os.read(descriptor, min(65536, limit - used + 1))
                if not chunk:
                    break
                used += len(chunk)
                if used > limit:
                    raise _ReadFailure("omitted")
                chunks.append(chunk)
            after = os.fstat(descriptor)
        finally:
            os.close(descriptor)
        # Re-walk from the root: a parent or target replacement cannot pass on
        # the strength of a still-open descriptor to a now-detached file.
        observed = _open_contained(root, tuple(path.split("/")))
        try:
            current = os.fstat(observed)
        finally:
            os.close(observed)
        if _identity(before) != _identity(after) or _identity(after) != _identity(current):
            raise _ReadFailure("changed")
        data = b"".join(chunks)
        if len(data) != before.st_size:
            raise _ReadFailure("changed")
        if require_utf8:
            data.decode("utf-8")
        if hashlib.sha256(data).hexdigest() != expected:
            raise _ReadFailure("changed")
        if time.monotonic() >= deadline:
            raise _ReadFailure("omitted")
        return "matching", used, data
    except _ReadFailure as exc:
        return exc.status, used, None
    except UnicodeDecodeError:
        return "unreadable", used, None
    except FileNotFoundError:
        return "missing", used, None
    except OSError as exc:
        return ("unsafe" if exc.errno in {errno.ELOOP, errno.ENOTDIR} else "unreadable"), used, None


def contract_text_argv(
    *, project_root: Path, store_id: str, decision_id: str,
    revision: str, path: str, digest: str,
) -> list[str]:
    """Derived installed operation; never canonical revision material."""
    return [
        "agent-q", "decisions", "contract-text", "--repo", str(project_root),
        "--store-id", store_id, "--decision", decision_id,
        "--decision-revision-sha256", revision, "--path=" + path,
        "--sha256", digest, "--json",
    ]


def contract_text_request(
    *, decision_id: str, decision_revision_sha256: str, path: str, sha256: str,
    max_bytes: int = MAX_CONTRACT_TEXT_BYTES,
) -> dict[str, Any]:
    """Validate a bounded exact selector without accessing any file."""
    from agent_mesh.core.decision_schema import MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES
    from agent_mesh.store.rebuild import DECISION_ID_RE

    if len(decision_id.encode("utf-8")) > 128 or not DECISION_ID_RE.fullmatch(decision_id):
        raise ValueError("decision must be one exact public ID of at most 128 UTF-8 bytes")
    for label, value in (("decision revision", decision_revision_sha256), ("file digest", sha256)):
        if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
            raise ValueError(f"{label} must be exactly 64 lowercase hexadecimal characters")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or not 1 <= max_bytes <= MAX_CONTRACT_TEXT_BYTES:
        raise ValueError(f"max-bytes must be between 1 and {MAX_CONTRACT_TEXT_BYTES}")
    if len(path.encode("utf-8")) > MAX_DECISION_CONTRACT_DOCUMENT_PATH_BYTES:
        raise ValueError("contract path exceeds the UTF-8 byte limit")
    normalized, _ = normalize_decision_file_evidence_reference(
        path + "@sha256:" + sha256, require_digest=True
    )
    if normalized != path:
        raise ValueError("contract path must be the exact normalized path from discovery")
    return {
        "decision_id": decision_id, "decision_revision_sha256": decision_revision_sha256,
        "path": path, "sha256": sha256, "max_bytes": max_bytes,
    }


def unavailable_contract_text(
    request: dict[str, Any], *, status: str, reason: str,
    repository: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": CONTRACT_DOCUMENT_TEXT_SCHEMA,
        "privacy_class": "project_private", "complete": False, "context_status": "incomplete",
        "request": request, "repository": repository, "decision": None,
        "applicability_evaluated": False, "normative": False, "decision_status": None,
        "document": {"status": status, "omitted": 1, "reason": reason},
        "limits": {"documents": 1, "file_bytes": request["max_bytes"],
                   "aggregate_bytes": request["max_bytes"],
                   "output_bytes": MAX_CONTRACT_TEXT_OUTPUT_BYTES, "document_read_seconds": MAX_CONTRACT_SECONDS},
    }


def retrieve_contract_text(
    conn: sqlite3.Connection, *, project_root: Path, request: dict[str, Any],
    repository: dict[str, Any], read_session: ContractReadSession | None = None,
) -> dict[str, Any]:
    """Read one binding from the caller's verified snapshot, never arbitrary text."""
    request = contract_text_request(**request)
    deadline = time.monotonic() + MAX_CONTRACT_SECONDS
    result = unavailable_contract_text(
        request, status="missing", reason="decision_not_found", repository=repository
    )
    rows = conn.execute(
        "SELECT * FROM decisions WHERE human_id=? LIMIT 2", (request["decision_id"],)
    ).fetchall()
    if not rows:
        return result
    if len(rows) != 1:
        result["document"].update(status="unsafe", reason="ambiguous_decision")
        return result
    row = rows[0]
    revision = decision_revision_sha_from_projection(conn, row)
    result["decision"] = {
        "id": str(row["human_id"]), "revision_sha256": revision,
        "status": str(row["status"]), "tier": str(row["tier"]),
        "owner": str(row["owner"] or ""), "applicability_scope": str(row["applicability_scope"]),
    }
    result["decision_status"] = str(row["status"])
    result["normative"] = row["status"] in {"accepted", "in_force"}
    if revision != request["decision_revision_sha256"]:
        result["document"].update(status="changed", reason="decision_revision_changed")
        return result
    binding = request["path"] + "@sha256:" + request["sha256"]
    if binding not in projected_contract_bindings(conn, row):
        result["document"].update(status="unsafe", reason="not_bound_to_decision_revision")
        return result
    if read_session is not None and not read_session.matches_root(project_root):
        result["document"].update(status="unsafe", reason="project_root_mismatch")
        return result
    if read_session is None:
        status, _, data = _read_verified_file(
            project_root, request["path"], request["sha256"],
            remaining=request["max_bytes"], max_file_bytes=request["max_bytes"], deadline=deadline,
        )
    else:
        status, _, data = read_session.read(
            request["path"], request["sha256"], max_file_bytes=request["max_bytes"]
        )
    reason = (
        "shared_read_budget"
        if status == "omitted" and read_session is not None and read_session.exhausted_reason
        else "file_" + status
    )
    result["document"].update(status=status, reason=reason)
    if status != "matching":
        return result
    assert data is not None
    result["document"] = {
        "status": "matching", "omitted": 0, "path": request["path"],
        "sha256": request["sha256"], "bytes": len(data), "text": data.decode("utf-8"),
    }
    result["complete"] = True
    result["context_status"] = "complete"
    return result


def render_contract_text_json(result: dict[str, Any]) -> tuple[str, bool]:
    """Never truncate a contract or let JSON escaping bypass the output bound."""
    rendered = json.dumps(result, ensure_ascii=False, sort_keys=True)
    if len(rendered.encode("utf-8")) > MAX_CONTRACT_TEXT_OUTPUT_BYTES:
        failed = unavailable_contract_text(
            result["request"], status="omitted", reason="output_byte_limit",
            repository=result["repository"],
        )
        for key in ("decision", "decision_status", "normative", "applicability_evaluated"):
            failed[key] = result[key]
        if "snapshot" in result["limits"]:
            failed["limits"]["snapshot"] = result["limits"]["snapshot"]
        result = failed
        rendered = json.dumps(result, ensure_ascii=False, sort_keys=True)
    return rendered, result["complete"] is True


def projected_contract_bindings(conn: sqlite3.Connection, row: sqlite3.Row) -> list[str]:
    if int(row["contract_version"] or 0) < 8:
        return []
    return decision_contract_documents_from_projection(conn, str(row["dec_ulid"]))


def contract_document_context(
    conn: sqlite3.Connection,
    rows: list[sqlite3.Row],
    *,
    project_root: Path | None,
    supported: bool,
    store_id: str = "",
    read_session: ContractReadSession | None = None,
) -> dict[str, Any]:
    """Verify bounded metadata for caller-selected rows, without widening scope."""
    entries: list[dict[str, Any]] = []
    omitted = 0
    used = 0
    complete = True
    deadline = time.monotonic() + MAX_CONTRACT_SECONDS
    cache: dict[tuple[str, str], tuple[str, int]] = {}
    for row in rows:
        bindings = projected_contract_bindings(conn, row)
        if bindings and not supported:
            raise UnsupportedContractDocuments(
                "selected decisions require contract-document context v1; "
                "use a compatible consumer and --contract-documents-v1"
            )
        if not bindings:
            continue
        available = MAX_CONTRACT_DOCUMENTS - len(entries)
        omitted += max(0, len(bindings) - available)
        if available <= 0:
            continue
        revision = decision_revision_sha_from_projection(conn, row)
        for binding in bindings[:available]:
            path, digest = normalize_decision_file_evidence_reference(binding, require_digest=True)
            assert digest is not None
            key = (path, digest)
            if key not in cache:
                if project_root is None:
                    status, read_bytes = "unreadable", 0
                elif read_session is not None and not read_session.matches_root(project_root):
                    status, read_bytes = "unsafe", 0
                elif read_session is not None:
                    status, read_bytes, _ = read_session.read(
                        path, digest, max_file_bytes=MAX_CONTRACT_FILE_BYTES
                    )
                else:
                    status, read_bytes = _verify_file(
                        project_root, path, digest,
                        remaining=MAX_CONTRACT_TOTAL_BYTES - used, deadline=deadline,
                    )
                used += read_bytes
                cache[key] = (status, read_bytes)
            status, verified_bytes = cache[key]
            complete = complete and status == "matching"
            entries.append({
                "decision_id": str(row["human_id"]),
                "decision_revision_sha256": revision,
                "decision_status": str(row["status"]),
                "path": path,
                "sha256": digest,
                "status": status,
                "retrieval_status": "unsupported",
            })
            if project_root is not None and project_root.is_absolute() and store_id:
                capability = ("unavailable" if status != "matching" else
                              "over_limit" if verified_bytes > MAX_CONTRACT_TEXT_BYTES else "available")
                entries[-1]["retrieval_status"] = capability
            if entries[-1]["retrieval_status"] == "available":
                entries[-1]["retrieval_argv"] = contract_text_argv(
                    project_root=project_root, store_id=store_id,
                    decision_id=str(row["human_id"]), revision=revision, path=path, digest=digest,
                )
    return {
        "schema": CONTRACT_DOCUMENT_CONTEXT_SCHEMA,
        "delivery": "metadata_only",
        "complete": complete and omitted == 0,
        "documents": entries,
        "omitted": omitted,
        "limits": {
            "documents": MAX_CONTRACT_DOCUMENTS,
            "file_bytes": MAX_CONTRACT_FILE_BYTES,
            "aggregate_bytes": MAX_CONTRACT_TOTAL_BYTES,
            "seconds": MAX_CONTRACT_SECONDS,
        },
    }


def resolve_packet_decisions(
    conn: sqlite3.Connection, refs: list[dict[str, str]]
) -> tuple[list[sqlite3.Row], list[str], int]:
    """Resolve typed references on only the selected message, without fuzzy lookup."""
    selected = [ref["value"] for ref in refs if ref["type"] == "decision"]
    rows = []
    unresolved = []
    seen = set()
    for reference in selected[:MAX_CONTRACT_DOCUMENTS]:
        matches = conn.execute(
            "SELECT DISTINCT d.* FROM decisions d LEFT JOIN decision_aliases a "
            "ON a.dec_ulid=d.dec_ulid WHERE d.dec_ulid=? OR a.human_id=? LIMIT 2",
            (reference, reference),
        ).fetchall()
        if len(matches) != 1:
            unresolved.append(reference)
        elif matches[0]["dec_ulid"] not in seen:
            rows.append(matches[0])
            seen.add(matches[0]["dec_ulid"])
    return rows, unresolved, max(0, len(selected) - MAX_CONTRACT_DOCUMENTS)
