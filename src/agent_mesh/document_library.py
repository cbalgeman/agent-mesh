"""Private, bounded filesystem index for the Workbench Document Library.

This module owns machine-local derived state only.  It never appends project
events, launches a subprocess, fetches a remote resource, or calls a model.
"""

from __future__ import annotations

import hashlib
import base64
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, TypedDict

from agent_mesh.core.lock import acquire
from agent_mesh.document_viewer import _selected_child
from agent_mesh.project_registry import LibraryProjectMember, ProjectRegistryError, RegisteredProject


LIBRARY_SCHEMA = "agent-mesh.document-library.v1"
ROOT_SCOPES = ("project", "chosen_folder", "entire_home")
SUPPORTED_SUFFIXES = {".md": "text/markdown", ".markdown": "text/markdown", ".txt": "text/plain"}
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_REFRESH_ENTRIES = 100_000
MAX_REFRESH_DOCUMENTS = 10_000
MAX_ROOT_TEXT_BYTES = 64 * 1024 * 1024
MAX_ROOTS = 128
MAX_DOCUMENT_ROWS = 20_000
MAX_SCAN_QUEUE_ROWS = 100_000
MAX_RELATIVE_PATH_BYTES = 32 * 1024
MAX_ORGANIZATION_VALUES = 64
MAX_ORGANIZATION_VALUE_BYTES = 128
MAX_PENDING_SUGGESTIONS = 2_000
MAX_DOCUMENT_SEARCH_QUERY_BYTES = 256
MAX_DOCUMENT_SEARCH_RESULTS = 100
MAX_DOCUMENT_SEARCH_SNIPPET_CHARS = 240
MAX_LOCAL_IMAGE_BYTES = 5 * 1024 * 1024
MAX_REVIEW_BOUNDARY_BYTES = 32 * 1024
MAX_REVIEW_BOUNDARY_KEY_BYTES = 128
MAX_REPLACEMENT_ALIASES = 2_000
DOCUMENT_EVIDENCE_SCHEMA = "agent-mesh.library-document-evidence.v1"
_SHELF_DELETE_INTENT_TTL_SECONDS = 120
_SHELF_DELETE_INTENTS: dict[str, tuple[float, str, str, str, str]] = {}
_SHELF_DELETE_INTENTS_LOCK = threading.Lock()
REVIEW_BOUNDARY_KINDS = frozenset({"attention"})
LOCAL_IMAGE_MEDIA_TYPES = {
    ".gif": "image/gif",
    ".jpeg": "image/jpeg",
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}
_EXECUTABLE_OR_CONTAINER_SUFFIXES = {
    ".app",
    ".bin",
    ".dmg",
    ".exe",
    ".gz",
    ".iso",
    ".jar",
    ".pkg",
    ".tar",
    ".tgz",
    ".zip",
}
_SENSITIVE_COMPONENTS = {
    ".agent-mesh",
    ".aws",
    ".azure",
    ".config",
    ".git",
    ".gnupg",
    ".kube",
    ".ssh",
    ".Trash",
    "Caches",
    "Keychains",
    "node_modules",
    "__pycache__",
}
_SENSITIVE_PREFIXES = (
    ("Library", "Application Support"),
    ("Library", "Containers"),
    ("Library", "Group Containers"),
    ("Library", "Cookies"),
    ("Library", "Mail"),
    ("Library", "Messages"),
    ("Library", "Preferences"),
    ("Library", "Saved Application State"),
    ("Library", "Application Support", "Google", "Chrome"),
    ("Library", "Application Support", "Agent Mesh", "workbench"),
    ("Library", "Safari"),
    ("Library", "WebKit"),
)


class DocumentLibraryError(RuntimeError):
    """Fail-closed error for private Library authority or filesystem access."""


class LibraryRootAuthorizationRequired(DocumentLibraryError):
    """An eligible existing file is outside all current browse grants."""

    code = "library_root_authorization_required"


class DocumentRowLimit(DocumentLibraryError):
    """The private metadata table reached its configured hard ceiling."""


class RootIdentityChanged(DocumentLibraryError):
    """The authorized root pathname stopped naming the pinned directory."""


_EXCLUSION_DISCLOSURE = (
    "hidden path components",
    "credential, keychain, cloud-configuration, and Agent Mesh authority namespaces",
    "browser and application-support profiles under the account Library",
    "version-control, dependency, build-cache, trash, and operating-system metadata",
    "symbolic links, ambiguous hard links, device crossings, sockets, and special files",
    "executables, archives, oversized files, and unsupported or non-UTF-8 content",
)


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def account_home() -> Path:
    """Resolve the OS account home without trusting HOME/XDG overrides."""

    if os.name != "posix":
        raise DocumentLibraryError("Document Library account-home scope is not supported here")
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
    except (ImportError, KeyError, OSError) as exc:
        raise DocumentLibraryError(f"could not resolve the operating-system account home: {exc}") from exc


def _library_selection_path(path: str | Path, *, invalid: str) -> Path:
    """Resolve home shorthand without applying filesystem expansion to a request path."""
    selected = Path(path)
    parts = selected.parts
    if parts and parts[0].startswith("~"):
        shorthand, *relative = parts
        try:
            if shorthand == "~":
                base = Path.home()
            else:
                import pwd

                base = Path(pwd.getpwnam(shorthand[1:]).pw_dir)
        except (ImportError, KeyError, RuntimeError):
            raise DocumentLibraryError(invalid) from None
        # The account lookup supplies the anchor. Its suffix consists of the
        # lexical components of the selection and is checked below.
        selected = base.joinpath(*relative)
    if not selected.is_absolute() or any(part in {"", ".", ".."} for part in selected.parts[1:]):
        raise DocumentLibraryError(invalid)
    return selected if selected.anchor != "//" else Path("/", *selected.parts[1:])


def document_library_root(authority_root: Path | None = None) -> Path:
    if authority_root is None:
        from agent_mesh.workbench_service import workbench_authority_root

        authority_root = workbench_authority_root()
    return authority_root.expanduser().absolute() / "document-library"


def load_review_boundary(
    boundary_kind: str,
    boundary_key: str,
    *,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Read one private machine-local review boundary without changing canonical state."""

    kind, key = _normalize_review_boundary_identity(boundary_kind, boundary_key)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    try:
        row = conn.execute(
            "SELECT value_json,value_sha256,revision,updated_utc "
            "FROM review_boundaries WHERE boundary_kind=? AND boundary_key=?",
            (kind, key),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return {
            "ok": True,
            "found": False,
            "boundary_kind": kind,
            "boundary_key": key,
            "privacy_class": "machine_local_private",
            "storage_scope": "this_machine",
            "canonical_events_written": False,
        }
    value_json = str(row["value_json"])
    expected_digest = hashlib.sha256(value_json.encode("utf-8")).hexdigest()
    if str(row["value_sha256"]) != expected_digest:
        raise DocumentLibraryError("private review boundary digest is invalid")
    try:
        value = json.loads(value_json)
    except json.JSONDecodeError as exc:
        raise DocumentLibraryError("private review boundary is not valid JSON") from exc
    if not isinstance(value, dict):
        raise DocumentLibraryError("private review boundary must contain an object")
    return {
        "ok": True,
        "found": True,
        "boundary_kind": kind,
        "boundary_key": key,
        "value": value,
        "value_sha256": expected_digest,
        "revision": int(row["revision"]),
        "updated_utc": str(row["updated_utc"]),
        "privacy_class": "machine_local_private",
        "storage_scope": "this_machine",
        "canonical_events_written": False,
    }


def save_review_boundary(
    boundary_kind: str,
    boundary_key: str,
    value: Mapping[str, Any],
    *,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Upsert one bounded private review boundary under the Workbench lock."""

    kind, key = _normalize_review_boundary_identity(boundary_kind, boundary_key)
    if not isinstance(value, Mapping):
        raise DocumentLibraryError("private review boundary must be an object")
    normalized_value = dict(value)
    try:
        value_json = json.dumps(
            normalized_value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    except (TypeError, ValueError) as exc:
        raise DocumentLibraryError("private review boundary must be JSON serializable") from exc
    if len(value_json.encode("utf-8")) > MAX_REVIEW_BOUNDARY_BYTES:
        raise DocumentLibraryError(
            f"private review boundary exceeds {MAX_REVIEW_BOUNDARY_BYTES // 1024} KiB"
        )
    value_sha256 = hashlib.sha256(value_json.encode("utf-8")).hexdigest()
    now = utc_now()
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            row = conn.execute(
                "SELECT revision FROM review_boundaries "
                "WHERE boundary_kind=? AND boundary_key=?",
                (kind, key),
            ).fetchone()
            revision = int(row["revision"]) + 1 if row is not None else 1
            conn.execute(
                "INSERT INTO review_boundaries("
                "boundary_kind,boundary_key,value_json,value_sha256,revision,updated_utc"
                ") VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(boundary_kind,boundary_key) DO UPDATE SET "
                "value_json=excluded.value_json,value_sha256=excluded.value_sha256,"
                "revision=excluded.revision,updated_utc=excluded.updated_utc",
                (kind, key, value_json, value_sha256, revision, now),
            )
            conn.commit()
        finally:
            conn.close()
    finally:
        lock.release()
    return {
        "ok": True,
        "found": True,
        "boundary_kind": kind,
        "boundary_key": key,
        "value": normalized_value,
        "value_sha256": value_sha256,
        "revision": revision,
        "updated_utc": now,
        "privacy_class": "machine_local_private",
        "storage_scope": "this_machine",
        "canonical_events_written": False,
    }


def preview_root_authorization(
    path: str | Path,
    *,
    scope_kind: str,
    index_enabled: bool = True,
    agent_query_enabled: bool = False,
    home: Path | None = None,
) -> dict[str, Any]:
    """Resolve one proposed external root without changing Library authority."""

    if scope_kind not in {"chosen_folder", "entire_home"}:
        raise DocumentLibraryError("external root scope must be chosen_folder or entire_home")
    if agent_query_enabled:
        raise DocumentLibraryError(
            "agent query requires a separate per-root authorization after the root is added"
        )
    resolved = _library_selection_path(
        path, invalid="Library root must be one explicit absolute directory path",
    )
    root_stat = _reject_symlink_components(resolved)
    if not stat.S_ISDIR(root_stat.st_mode):
        raise DocumentLibraryError("Library root must be a directory")
    expected_home = (home or account_home()).resolve(strict=True)
    if scope_kind == "entire_home" and resolved != expected_home:
        raise DocumentLibraryError(
            f"entire_home scope must resolve to the operating-system account home {expected_home}"
        )
    if scope_kind == "chosen_folder" and _sensitive_root_path(resolved, home=expected_home):
        raise DocumentLibraryError(
            "hidden or sensitive namespaces cannot be authorized as reusable Library roots"
        )
    confirmation = "AUTHORIZE " + (
        "ENTIRE HOME" if scope_kind == "entire_home" else "CHOSEN FOLDER"
    )
    confirmation += " WITH INDEX" if index_enabled else " FOR BROWSE ONLY"
    bounds = {
        "max_document_bytes": MAX_DOCUMENT_BYTES,
        "max_refresh_entries": MAX_REFRESH_ENTRIES,
        "max_refresh_documents": MAX_REFRESH_DOCUMENTS,
        "max_root_text_bytes": MAX_ROOT_TEXT_BYTES,
        "max_document_rows": MAX_DOCUMENT_ROWS,
        "max_scan_queue_rows": MAX_SCAN_QUEUE_ROWS,
        "max_relative_path_bytes": MAX_RELATIVE_PATH_BYTES,
    }
    facts = {
        "scope_kind": scope_kind,
        "resolved_path": str(resolved),
        "index_enabled": bool(index_enabled),
        "agent_query_enabled": bool(agent_query_enabled),
        "root_device": int(root_stat.st_dev),
        "root_inode": int(root_stat.st_ino),
        "confirmation": confirmation,
        "bounds": bounds,
        "exclusions": list(_EXCLUSION_DISCLOSURE),
    }
    return {
        "schema": "agent-mesh.document-root-preview.v1",
        **facts,
        "preview_sha256": _digest(facts),
        "consequences": [
            "Read-only human browsing is authorized for this exact resolved root.",
            (
                "This is the entire operating-system account home; every eligible, "
                "non-excluded descendant may be discovered."
                if scope_kind == "entire_home"
                else "Only this chosen root and its eligible, non-excluded descendants are covered."
            ),
            (
                "Eligible UTF-8 Markdown and text enter a private bounded local index."
                if index_enabled
                else "Background content indexing remains disabled."
            ),
            "Agent query remains disabled until it is separately authorized for this root.",
            "Hidden and sensitive namespaces remain excluded from background traversal.",
        ],
    }


def authorize_root(
    path: str | Path,
    *,
    scope_kind: str,
    actor: str,
    preview_sha256: str,
    confirmation: str,
    index_enabled: bool = True,
    agent_query_enabled: bool = False,
    authority_root: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Create one directly confirmed external root grant."""

    actor = actor.strip()
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    preview = preview_root_authorization(
        path,
        scope_kind=scope_kind,
        index_enabled=index_enabled,
        agent_query_enabled=agent_query_enabled,
        home=home,
    )
    if preview_sha256 != preview["preview_sha256"]:
        raise DocumentLibraryError("root preview changed; review the current resolved path again")
    if confirmation.strip() != preview["confirmation"]:
        raise DocumentLibraryError(f"confirmation must be exactly: {preview['confirmation']}")
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            # The preview was computed before taking the local authority lock.
            # Confirm that the pathname still names its exact reviewed directory.
            preview_path = Path(preview["resolved_path"])
            try:
                preview_fd = _open_root_directory(preview_path)
                try:
                    _verify_root_binding(preview_path, preview_fd, preview)
                finally:
                    os.close(preview_fd)
            except OSError as exc:
                raise RootIdentityChanged(
                    "Library root identity changed after preview; review and confirm again"
                ) from exc
            active_count = int(
                conn.execute("SELECT COUNT(*) FROM root_grants WHERE status!='revoked'").fetchone()[0]
            )
            existing = conn.execute(
                "SELECT * FROM root_grants WHERE resolved_path=? "
                "AND status!='revoked' ORDER BY created_utc LIMIT 1",
                (preview["resolved_path"],),
            ).fetchone()
            if existing is not None:
                if str(existing["scope_kind"]) != scope_kind:
                    raise DocumentLibraryError(
                        "this exact root is already authorized under a different scope; "
                        "remove that authority before adding another"
                    )
                if bool(existing["index_enabled"]) != bool(index_enabled):
                    raise DocumentLibraryError(
                        "this root already has different indexing authority; revoke it before "
                        "authorizing a replacement"
                    )
                current_identity = (int(existing["root_device"]), int(existing["root_inode"]))
                preview_identity = (preview["root_device"], preview["root_inode"])
                if str(existing["status"]) == "active" and current_identity == preview_identity:
                    return {"ok": True, "reused": True, "root": _root_row(existing)}
                # A reused pathname is not a reused identity. The fresh human
                # preview permits only this exact replacement browse/index grant;
                # separate agent-query authority cannot follow the old inode.
                _invalidate_root_locations(conn, existing, fallback="authorization_changed")
                conn.execute(
                    "UPDATE root_grants SET root_device=?,root_inode=?,status='active',"
                    "browse_enabled=1,index_enabled=?,agent_query_enabled=0,"
                    "authority_revision=authority_revision+1,updated_by=?,updated_utc=?,"
                    "scan_state='not_started',scan_generation=0,last_refresh_utc='',"
                    "last_error='',last_counts_json='{}' WHERE root_id=?",
                    (preview["root_device"], preview["root_inode"], int(index_enabled),
                     actor, utc_now(), existing["root_id"]),
                )
                conn.execute("DELETE FROM scan_queue WHERE root_id=?", (existing["root_id"],))
                conn.commit()
                current = _require_root(conn, str(existing["root_id"]))
                return {"ok": True, "reused": False, "root": _root_row(current)}
            if active_count >= MAX_ROOTS:
                raise DocumentLibraryError(f"Library is limited to {MAX_ROOTS} active roots")
            root_id = _new_id("lroot")
            now = utc_now()
            conn.execute(
                "INSERT INTO root_grants("
                "root_id,scope_kind,resolved_path,project_id,project_name,browse_enabled,"
                "index_enabled,agent_query_enabled,status,authority_revision,root_device,"
                "root_inode,created_by,updated_by,created_utc,updated_utc,scan_state,scan_generation,"
                "last_refresh_utc,last_error,last_counts_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    root_id,
                    scope_kind,
                    preview["resolved_path"],
                    "",
                    "",
                    1,
                    int(index_enabled),
                    int(agent_query_enabled),
                    "active",
                    1,
                    preview["root_device"],
                    preview["root_inode"],
                    actor,
                    actor,
                    now,
                    now,
                    "not_started",
                    0,
                    "",
                    "",
                    "{}",
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM root_grants WHERE root_id=?", (root_id,)).fetchone()
            assert row is not None
            return {"ok": True, "reused": False, "root": _root_row(row)}
        finally:
            conn.close()
    finally:
        lock.release()


def sync_registered_project_roots(
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    *,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Reconcile automatic project grants with the machine-local registry."""

    normalized: dict[str, tuple[str, Path]] = {}
    verified_members: dict[str, LibraryProjectMember] = {}
    retained: dict[str, Path] = {}
    invalid: dict[str, Path] = {}
    for project in projects:
        if isinstance(project, RegisteredProject):
            project_id = project.id
            name = project.name
            root = project.root
        else:
            project_id = str(project.get("id") or "").strip()
            name = str(project.get("name") or project.get("key") or "").strip()
            root = Path(str(project.get("root") or ""))
        if isinstance(project, LibraryProjectMember):
            if project.membership_state not in {"available", "unavailable", "invalid"}:
                raise ProjectRegistryError("Library registry member has unknown state")
            if not project_id or not root.is_absolute():
                raise ProjectRegistryError("Library registry member has ambiguous identity")
            if project.membership_state != "available":
                target = retained if project.membership_state == "unavailable" else invalid
                if project_id in normalized or project_id in retained or project_id in invalid:
                    raise ProjectRegistryError("Library registry member ID conflicts")
                target[project_id] = root
                continue
            if (
                type(project.root_device) is not int or project.root_device <= 0
                or type(project.root_inode) is not int or project.root_inode <= 0
            ):
                raise ProjectRegistryError("Verified Library member lacks root identity")
            verified_members[project_id] = project
        if not project_id or not root.is_absolute():
            continue
        if project_id in retained or project_id in invalid:
            raise ProjectRegistryError("Library registry member ID conflicts")
        if project_id not in normalized and len(normalized) >= MAX_ROOTS:
            raise DocumentLibraryError(
                f"registered-project Library roots are limited to {MAX_ROOTS}"
            )
        normalized[project_id] = (name, root)

    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        verified_root_fds: dict[str, int] = {}
        try:
            current_rows = {
                str(row["project_id"]): row
                for row in conn.execute("SELECT * FROM root_grants WHERE scope_kind='project'")
            }
            # Account for every nonusable registry row before any local write.
            # A malformed claim touching an old grant is not verified removal;
            # a retained claim may only preserve the exact old ID and path.
            for project_id, root in {**retained, **invalid}.items():
                by_id = current_rows.get(project_id)
                by_root = next(
                    (row for row in current_rows.values()
                     if str(row["resolved_path"]) == str(root)), None,
                )
                if (by_id is not None and str(by_id["resolved_path"]) != str(root)
                    or by_root is not None and str(by_root["project_id"]) != project_id):
                    raise ProjectRegistryError("Library registry member identity conflicts with prior grant")
                if project_id in invalid and by_id is not None:
                    raise ProjectRegistryError("Invalid Library registry row claims a prior grant")
            for project_id, (name, root) in normalized.items():
                by_root = next(
                    (row for row in current_rows.values()
                     if str(row["resolved_path"]) == str(root)), None,
                )
                if by_root is not None and str(by_root["project_id"]) != project_id:
                    raise ProjectRegistryError("Verified Library registry root conflicts with prior grant")
            for project_id, verified_member in verified_members.items():
                root_fd = None
                try:
                    root_fd = _open_root_directory(verified_member.root)
                    _verify_root_binding(verified_member.root, root_fd, {
                        "root_device": verified_member.root_device, "root_inode": verified_member.root_inode,
                    })
                    verified_root_fds[project_id] = root_fd
                    root_fd = None
                except OSError as exc:
                    raise RootIdentityChanged("Verified Library root identity changed") from exc
                finally:
                    if root_fd is not None:
                        os.close(root_fd)
            created = 0
            updated = 0
            revoked = 0
            for project_id, root in retained.items():
                row = current_rows.get(project_id)
                if row is None or str(row["status"]) == "revoked":
                    continue
                if str(row["status"]) != "unavailable":
                    _invalidate_root_locations(conn, row, fallback="unavailable")
                    conn.execute(
                        "UPDATE root_grants SET status='unavailable',"
                        "authority_revision=authority_revision+1,scan_state='unavailable',"
                        "last_error='registered project storage is unavailable',updated_utc=? "
                        "WHERE root_id=?",
                        (utc_now(), row["root_id"]),
                    )
                    conn.execute("DELETE FROM scan_queue WHERE root_id=?", (row["root_id"],))
                    updated += 1
            for project_id, (name, requested) in normalized.items():
                member = verified_members.get(project_id)
                if member is not None:
                    # Never replace a verified registry identity with a later
                    # pathname stat. The descriptor and final binding check
                    # cover the entire reconciliation transaction.
                    resolved = member.root
                    root_stat = os.fstat(verified_root_fds[project_id])
                    available = True
                else:
                    try:
                        _reject_symlink_components(requested)
                        resolved = requested.resolve(strict=True)
                        root_stat = resolved.stat(follow_symlinks=False)
                        available = stat.S_ISDIR(root_stat.st_mode)
                    except (DocumentLibraryError, OSError):
                        resolved = requested.absolute()
                        root_stat = None
                        available = False
                row = current_rows.get(project_id)
                if row is None:
                    root_id = _new_id("lroot")
                    now = utc_now()
                    conn.execute(
                        "INSERT INTO root_grants("
                        "root_id,scope_kind,resolved_path,project_id,project_name,browse_enabled,"
                        "index_enabled,agent_query_enabled,status,authority_revision,root_device,"
                        "root_inode,created_by,updated_by,created_utc,updated_utc,scan_state,scan_generation,"
                        "last_refresh_utc,last_error,last_counts_json) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            root_id,
                            "project",
                            str(resolved),
                            project_id,
                            name,
                            1,
                            1,
                            1,
                            "active" if available else "unavailable",
                            1,
                            int(root_stat.st_dev) if root_stat else 0,
                            int(root_stat.st_ino) if root_stat else 0,
                            "registered_project_sync",
                            "registered_project_sync",
                            now,
                            now,
                            "not_started" if available else "unavailable",
                            0,
                            "",
                            "" if available else "registered project root is unavailable",
                            "{}",
                        ),
                    )
                    created += 1
                    continue
                next_device = int(root_stat.st_dev) if root_stat else 0
                next_inode = int(root_stat.st_ino) if root_stat else 0
                authority_changed = (
                    str(row["resolved_path"]) != str(resolved)
                    or int(row["root_device"]) != next_device
                    or int(row["root_inode"]) != next_inode
                    or str(row["status"]) == "revoked"
                    or (available and str(row["status"]) == "unavailable")
                    or (not available and str(row["status"]) != "unavailable")
                )
                if authority_changed:
                    _invalidate_root_locations(
                        conn,
                        row,
                        fallback="authorization_changed" if available else "unavailable",
                    )
                    conn.execute(
                        "UPDATE root_grants SET resolved_path=?,project_name=?,status=?,"
                        "authority_revision=authority_revision+1,root_device=?,root_inode=?,"
                        "browse_enabled=?,index_enabled=?,agent_query_enabled=?,"
                        "updated_by=?,updated_utc=?,scan_state=?,last_error=? "
                        "WHERE root_id=?",
                        (
                            str(resolved),
                            name,
                            "active" if available else "unavailable",
                            next_device,
                            next_inode,
                            int(str(row["status"]) == "revoked" or bool(row["browse_enabled"])),
                            int(str(row["status"]) == "revoked" or bool(row["index_enabled"])),
                            int(str(row["status"]) == "revoked" or bool(row["agent_query_enabled"])),
                            (
                                "registered_project_sync"
                                if str(row["status"]) == "revoked"
                                else str(row["updated_by"])
                            ),
                            utc_now(),
                            "not_started" if available else "unavailable",
                            "" if available else "registered project root is unavailable",
                            row["root_id"],
                        ),
                    )
                    conn.execute("DELETE FROM scan_queue WHERE root_id=?", (row["root_id"],))
                    updated += 1
                elif (
                    available
                    and str(row["status"]) == "active"
                    and str(row["updated_by"]) == "registered_project_sync"
                    and int(row["authority_revision"]) >= 3
                    and not any(bool(row[key]) for key in
                                ("browse_enabled", "index_enabled", "agent_query_enabled"))
                ):
                    # Repair the old unregister/re-register projection only for
                    # an exact identity-valid, lifecycle-owned project row. Do
                    # not reinterpret unrelated/manual capability changes.
                    _invalidate_root_locations(conn, row, fallback="authorization_changed")
                    conn.execute(
                        "UPDATE root_grants SET browse_enabled=1,index_enabled=1,"
                        "agent_query_enabled=1,authority_revision=authority_revision+1,"
                        "project_name=?,updated_by='registered_project_sync',updated_utc=?,"
                        "scan_state='not_started',scan_generation=0,last_error='' WHERE root_id=?",
                        (name, utc_now(), row["root_id"]),
                    )
                    conn.execute("DELETE FROM scan_queue WHERE root_id=?", (row["root_id"],))
                    updated += 1
                elif str(row["project_name"]) != name:
                    # A display-name update does not change capability ownership.
                    # Preserve its provenance so it cannot make a manual OFF row
                    # look like the legacy project re-entry defect on next sync.
                    conn.execute(
                        "UPDATE root_grants SET project_name=?,updated_utc=? WHERE root_id=?",
                        (name, utc_now(), row["root_id"]),
                    )
                    updated += 1
            for project_id, row in current_rows.items():
                if project_id in normalized or project_id in retained or str(row["status"]) == "revoked":
                    continue
                _revoke_root_row(
                    conn,
                    row,
                    reason="project removed from registry",
                    actor="registered_project_sync",
                )
                revoked += 1
            _repair_replaced_document_aliases(conn)
            for project_id, member in verified_members.items():
                _verify_root_binding(member.root, verified_root_fds[project_id], {
                    "root_device": member.root_device, "root_inode": member.root_inode,
                })
            conn.commit()
            return {"ok": True, "created": created, "updated": updated, "revoked": revoked}
        finally:
            for root_fd in verified_root_fds.values():
                os.close(root_fd)
            conn.close()
    finally:
        lock.release()


def set_agent_query_capability(
    root_id: str,
    *,
    enabled: bool,
    actor: str,
    expected_revision: int,
    confirmation: str,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Change only the separate agent-query grant for one external root."""

    if not actor.strip():
        raise DocumentLibraryError("direct human identity is required")
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            row = _require_root(conn, root_id)
            if row["scope_kind"] == "project":
                raise DocumentLibraryError("project-root agent access follows existing repository access")
            if row["status"] != "active":
                raise DocumentLibraryError("agent query requires a currently active root")
            if enabled and not row["index_enabled"]:
                raise DocumentLibraryError("agent query requires indexing authority for this root")
            if int(row["authority_revision"]) != expected_revision:
                raise DocumentLibraryError("root authority changed; review the current grant")
            action = "ENABLE" if enabled else "DISABLE"
            expected = f"{action} AGENT QUERY {root_id}"
            if confirmation.strip() != expected:
                raise DocumentLibraryError(f"confirmation must be exactly: {expected}")
            conn.execute(
                "UPDATE root_grants SET agent_query_enabled=?,authority_revision=authority_revision+1,"
                "updated_by=?,updated_utc=? WHERE root_id=?",
                (int(enabled), actor.strip(), utc_now(), root_id),
            )
            conn.commit()
            current = _require_root(conn, root_id)
            return {"ok": True, "root": _root_row(current)}
        finally:
            conn.close()
    finally:
        lock.release()


def revoke_root(
    root_id: str,
    *,
    actor: str,
    expected_revision: int,
    confirmation: str,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Revoke one external grant and purge content no longer covered elsewhere."""

    if not actor.strip():
        raise DocumentLibraryError("direct human identity is required")
    if confirmation.strip() != f"REVOKE ROOT {root_id}":
        raise DocumentLibraryError(f"confirmation must be exactly: REVOKE ROOT {root_id}")
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            row = _require_root(conn, root_id)
            if row["scope_kind"] == "project":
                raise DocumentLibraryError(
                    "project roots follow the registered-project lifecycle and cannot be revoked here"
                )
            if int(row["authority_revision"]) != expected_revision:
                raise DocumentLibraryError("root authority changed; review the current grant")
            if row["status"] == "revoked":
                return {"ok": True, "reused": True, "root": _root_row(row)}
            _revoke_root_row(
                conn,
                row,
                reason="revoked by direct human action",
                actor=actor.strip(),
            )
            conn.commit()
            current = _require_root(conn, root_id)
            return {
                "ok": True,
                "reused": False,
                "root": _root_row(current),
                "limits": (
                    "Source files, canonical project history, external copies, browser history, "
                    "and content already delivered elsewhere were not deleted."
                ),
            }
        finally:
            conn.close()
    finally:
        lock.release()


def refresh_library(
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    *,
    authority_root: Path | None = None,
    max_entries: int = MAX_REFRESH_ENTRIES,
    max_documents: int = MAX_REFRESH_DOCUMENTS,
) -> dict[str, Any]:
    """Sync project grants and advance every active indexed root once."""

    sync_registered_project_roots(projects, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    try:
        roots = [
            (str(row["root_id"]), int(row["authority_revision"]))
            for row in conn.execute(
                "SELECT root_id,authority_revision FROM root_grants "
                "WHERE status='active' AND browse_enabled=1 ORDER BY scope_kind,created_utc"
            )
        ]
    finally:
        conn.close()
    results = [
        refresh_root(
            root_id,
            expected_revision=revision,
            authority_root=authority_root,
            max_entries=max_entries,
            max_documents=max_documents,
        )
        for root_id, revision in roots
    ]
    return {"ok": True, "roots": results, "snapshot": library_snapshot(projects, authority_root=authority_root)}


def refresh_root(
    root_id: str,
    *,
    expected_revision: int | None = None,
    authority_root: Path | None = None,
    max_entries: int = MAX_REFRESH_ENTRIES,
    max_documents: int = MAX_REFRESH_DOCUMENTS,
) -> dict[str, Any]:
    """Advance one cursor-backed root scan under strict per-call bounds."""

    if not 1 <= max_entries <= MAX_REFRESH_ENTRIES:
        raise DocumentLibraryError(f"max_entries must be between 1 and {MAX_REFRESH_ENTRIES}")
    if not 1 <= max_documents <= MAX_REFRESH_DOCUMENTS:
        raise DocumentLibraryError(
            f"max_documents must be between 1 and {MAX_REFRESH_DOCUMENTS}"
        )
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        root_fd: int | None = None
        try:
            root = _require_root(conn, root_id)
            if expected_revision is not None and int(root["authority_revision"]) != expected_revision:
                raise DocumentLibraryError("root authority changed; refresh the Library before reading")
            if root["status"] not in {"active", "unavailable"} or not root["browse_enabled"]:
                raise DocumentLibraryError("root is not currently authorized for discovery")
            root_path = Path(str(root["resolved_path"]))
            try:
                _reject_symlink_components(root_path)
                root_fd = _open_root_directory(root_path)
                root_stat = os.fstat(root_fd)
            except (DocumentLibraryError, OSError) as exc:
                return _mark_root_unavailable(conn, root, str(exc))
            if (
                not stat.S_ISDIR(root_stat.st_mode)
                or int(root_stat.st_dev) != int(root["root_device"])
                or int(root_stat.st_ino) != int(root["root_inode"])
            ):
                return _mark_root_unavailable(
                    conn, root, "authorized root identity changed; explicit reauthorization is required"
                )
            if root["status"] == "unavailable":
                conn.execute(
                    "UPDATE root_grants SET status='active',scan_state='not_started',last_error='',"
                    "updated_utc=? WHERE root_id=?",
                    (utc_now(), root_id),
                )
                conn.commit()

            queue_count = int(
                conn.execute("SELECT COUNT(*) FROM scan_queue WHERE root_id=?", (root_id,)).fetchone()[0]
            )
            generation = int(root["scan_generation"]) + (0 if queue_count else 1)
            coverage_key = (
                root_id,
                root["root_device"],
                root["root_inode"],
                root["authority_revision"],
                generation,
            )
            if not queue_count:
                conn.execute(
                    "UPDATE root_grants SET scan_state='scanning',scan_generation=?,last_error='' "
                    "WHERE root_id=?",
                    (generation, root_id),
                )
                conn.execute(
                    "INSERT INTO scan_queue(root_id,relative_dir,entry_offset,dir_device,dir_inode,"
                    "dir_mtime_ns) VALUES (?,?,?,?,?,?)",
                    (
                        root_id,
                        "",
                        0,
                        int(root_stat.st_dev),
                        int(root_stat.st_ino),
                        int(root_stat.st_mtime_ns),
                    ),
                )
                # Only creation of a fresh root cursor can establish clean starting evidence.
                conn.execute(
                    "INSERT OR REPLACE INTO library_generation_coverage("
                    "root_id,root_device,root_inode,authority_revision,scan_generation,unknown,sealed) "
                    "SELECT root_id,root_device,root_inode,authority_revision,scan_generation,0,0 "
                    "FROM root_grants WHERE root_id=? AND root_device=? AND root_inode=? "
                    "AND authority_revision=? AND scan_generation=?",
                    coverage_key,
                )
                conn.commit()

            counts = {
                "entries_inspected": 0,
                "documents_admitted": 0,
                "indexed": 0,
                "browse_only": 0,
                "unsupported": 0,
                "oversized": 0,
                "excluded": 0,
                "errors": 0,
                "changed": 0,
                "renamed": 0,
                "omitted": 0,
                "document_row_limit": 0,
                "scan_queue_limit": 0,
                "directories_scheduled": 0,
            }
            retained_state = {
                "bytes": int(
                    conn.execute(
                        "SELECT COALESCE(SUM(length(CAST(d.content_text AS BLOB))),0) "
                        "FROM documents d WHERE EXISTS ("
                        "SELECT 1 FROM document_locations l WHERE l.doc_id=d.doc_id "
                        "AND l.root_id=? AND l.availability='current' "
                        "AND l.admission_state='current')",
                        (root_id,),
                    ).fetchone()[0]
                )
            }
            queue_state = {"rows": queue_count or 1}
            home_path = account_home()
            truncated_by: list[str] = []
            try:
                while counts["entries_inspected"] < max_entries:
                    queued = conn.execute(
                        "SELECT * FROM scan_queue WHERE root_id=? "
                        "ORDER BY length(relative_dir) DESC,relative_dir LIMIT 1",
                        (root_id,),
                    ).fetchone()
                    if queued is None:
                        break
                    if counts["documents_admitted"] >= max_documents:
                        truncated_by.append("document_limit")
                        break
                    error_count = counts["errors"]
                    scheduled_count = counts["directories_scheduled"]
                    complete_dir = _scan_queued_directory(
                        conn,
                        root,
                        queued,
                        root_fd=root_fd,
                        root_path=root_path,
                        home_path=home_path,
                        generation=generation,
                        counts=counts,
                        retained_state=retained_state,
                        queue_state=queue_state,
                        max_entries=max_entries,
                        max_documents=max_documents,
                    )
                    if not complete_dir:
                        if counts["directories_scheduled"] > scheduled_count:
                            continue
                        if counts["entries_inspected"] >= max_entries:
                            truncated_by.append("entry_limit")
                        elif counts["documents_admitted"] >= max_documents:
                            truncated_by.append("document_limit")
                        elif counts["errors"] > error_count:
                            truncated_by.append("concurrent_mutation")
                        else:
                            truncated_by.append("scan_cursor")
                        break
                _verify_root_binding(root_path, root_fd, root)
            except RootIdentityChanged as exc:
                conn.rollback()
                current = _require_root(conn, root_id)
                return _mark_root_unavailable(conn, current, str(exc))

            if counts["document_row_limit"]:
                truncated_by.append("document_row_limit")
            if counts["scan_queue_limit"]:
                truncated_by.append("scan_queue_limit")
            truncated_by = list(dict.fromkeys(truncated_by))

            remaining = int(
                conn.execute("SELECT COUNT(*) FROM scan_queue WHERE root_id=?", (root_id,)).fetchone()[0]
            )
            now = utc_now()
            scan_complete = not remaining and not (
                counts["document_row_limit"] or counts["scan_queue_limit"]
            )
            if not scan_complete:
                scan_state = "incomplete"
                if not truncated_by:
                    truncated_by.append("scan_cursor")
            else:
                scan_state = "complete"
                _finish_generation(conn, root_id, generation)
            # Snapshot the sticky bit before the grant update's legacy-writer
            # trigger fires. Cursor, grant, and renewal commit or roll back together.
            coverage_match = (
                "root_id=? AND root_device=? AND root_inode=? AND authority_revision=? "
                "AND scan_generation=? AND sealed=0"
            )
            prior = conn.execute(
                "SELECT unknown FROM library_generation_coverage WHERE " + coverage_match,
                coverage_key,
            ).fetchone()
            conn.execute(
                "UPDATE root_grants SET scan_state=?,last_refresh_utc=?,updated_utc=?,"
                "last_error=?,last_counts_json=? WHERE root_id=?",
                (
                    scan_state,
                    now,
                    now,
                    ", ".join(truncated_by),
                    json.dumps(counts, sort_keys=True, separators=(",", ":")),
                    root_id,
                ),
            )
            if prior is not None:
                # Ordinary cursor pagination does not lose coverage. A missing
                # receipt, including a legacy start, is never created on resume.
                page_unknown = any(
                    counts[key]
                    for key in ("errors", "omitted", "document_row_limit", "scan_queue_limit")
                )
                conn.execute(
                    "UPDATE library_generation_coverage SET unknown=?,sealed=? WHERE " + coverage_match,
                    (int(prior["unknown"] or page_unknown), int(scan_complete), *coverage_key),
                )
            try:
                _verify_root_binding(root_path, root_fd, root)
            except RootIdentityChanged as exc:
                conn.rollback()
                current = _require_root(conn, root_id)
                return _mark_root_unavailable(conn, current, str(exc))
            conn.commit()
            current = _require_root(conn, root_id)
            return {
                "ok": True,
                "complete": scan_complete,
                "root": _root_row(current),
                "counts": counts,
                "remaining_directories": remaining,
                "truncated_by": truncated_by,
            }
        finally:
            if root_fd is not None:
                os.close(root_fd)
            conn.close()
    finally:
        lock.release()


def library_snapshot(
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    *,
    authority_root: Path | None = None,
    document_limit: int = 500,
    project_id: str = "",
    reviewed_after: str = "",
    saved_only: bool = False,
) -> dict[str, Any]:
    """Return bounded human-facing metadata without exposing extracted document bodies."""

    if not 1 <= document_limit <= 2_000:
        raise DocumentLibraryError("document_limit must be between 1 and 2000")
    project_rows = list(projects)
    known_projects = _normalized_projects(project_rows)
    selected_project_id = project_id.strip()
    if selected_project_id and selected_project_id not in known_projects:
        raise DocumentLibraryError(f"registered project not found: {selected_project_id}")
    reviewed_after = _normalized_reviewed_after(reviewed_after)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    try:
        roots = [_root_row(row) for row in conn.execute("SELECT * FROM root_grants ORDER BY scope_kind,created_utc")]
        supported_suffixes = tuple(SUPPORTED_SUFFIXES)
        clauses = [
            "d.suffix IN (" + ",".join("?" for _ in supported_suffixes) + ")"
        ]
        params: list[Any] = list(supported_suffixes)
        if selected_project_id:
            clauses.append(
                "(EXISTS (SELECT 1 FROM document_project_pins p "
                "WHERE p.doc_id=d.doc_id AND p.project_id=?) OR ("
                "NOT EXISTS (SELECT 1 FROM document_project_pins p WHERE p.doc_id=d.doc_id) "
                "AND EXISTS (SELECT 1 FROM document_locations l "
                "WHERE l.doc_id=d.doc_id AND EXISTS (SELECT 1 FROM root_grants r "
                "WHERE r.root_id=l.root_id AND r.scope_kind='project' "
                "AND r.project_id=?))))"
            )
            params.extend((selected_project_id, selected_project_id))
        scope_clauses = list(clauses)
        scope_params = list(params)
        indexed_where = " WHERE " + " AND ".join(scope_clauses)
        indexed_count = int(
            conn.execute(
                f"SELECT COUNT(*) FROM documents d{indexed_where}",
                scope_params,
            ).fetchone()[0]
        )
        if saved_only:
            clauses.append(
                "EXISTS (SELECT 1 FROM library_entries e "
                "WHERE e.doc_id=d.doc_id AND e.saved=1)"
            )
        where = " WHERE " + " AND ".join(clauses)
        matched = int(
            conn.execute(f"SELECT COUNT(*) FROM documents d{where}", params).fetchone()[0]
        )
        latest_row = conn.execute(
            f"SELECT MAX(d.updated_utc) FROM documents d{where}",
            params,
        ).fetchone()
        latest_updated_utc = str(latest_row[0] or "")
        since_reviewed = matched
        if reviewed_after:
            reviewed_where = where + (" AND " if where else " WHERE ") + "d.updated_utc>?"
            since_reviewed = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM documents d{reviewed_where}",
                    [*params, reviewed_after],
                ).fetchone()[0]
            )
        document_order = (
            "(SELECT e.sort_order FROM library_entries e WHERE e.doc_id=d.doc_id),"
            "d.updated_utc DESC,d.doc_id"
            if saved_only
            else "d.updated_utc DESC,d.doc_id"
        )
        documents = [
            _document_row(row, conn=conn, selected_project_id=selected_project_id)
            for row in conn.execute(
                f"SELECT d.* FROM documents d{where} "
                f"ORDER BY {document_order} LIMIT ?",
                [*params, document_limit],
            )
        ]
        recent_where = indexed_where + (
            " AND EXISTS (SELECT 1 FROM library_entries e "
            "WHERE e.doc_id=d.doc_id AND e.last_opened_utc!='')"
        )
        recent_documents = [
            _document_row(row, conn=conn, selected_project_id=selected_project_id)
            for row in conn.execute(
                f"SELECT d.* FROM documents d{recent_where} "
                "ORDER BY (SELECT e.last_opened_utc FROM library_entries e "
                "WHERE e.doc_id=d.doc_id) DESC,d.doc_id LIMIT 12",
                scope_params,
            )
        ]
        visible_document_ids = {
            str(item["document_id"])
            for item in [*documents, *recent_documents]
        }
        relevant_aliases: list[tuple[str, str]] = []
        for row in conn.execute(
            "SELECT old_doc_id FROM document_replacements "
            "ORDER BY rebound_utc DESC,old_doc_id LIMIT ?",
            (MAX_DOCUMENT_ROWS,),
        ):
            old_doc_id = str(row["old_doc_id"])
            current_doc_id = _resolve_document_replacement(conn, old_doc_id)
            if current_doc_id in visible_document_ids:
                relevant_aliases.append((old_doc_id, current_doc_id))
        document_aliases = dict(relevant_aliases[:MAX_REPLACEMENT_ALIASES])
        state_counts = {
            str(row["availability"]): int(row["n"])
            for row in conn.execute(
                "SELECT availability,COUNT(*) AS n FROM documents WHERE suffix IN ("
                + ",".join("?" for _ in supported_suffixes)
                + ") GROUP BY availability",
                supported_suffixes,
            )
        }
        return {
            "schema": LIBRARY_SCHEMA,
            "privacy_class": "sensitive_private",
            "complete": all(
                root["status"] == "revoked" or root["scan_state"] == "complete"
                for root in roots
            ),
            "roots": roots,
            "documents": documents,
            "recent_documents": recent_documents,
            "document_aliases": document_aliases,
            "omitted_document_aliases": max(
                0,
                len(relevant_aliases) - len(document_aliases),
            ),
            "document_count": matched,
            "indexed_document_count": indexed_count,
            "omitted_documents": max(0, matched - len(documents)),
            "view": {
                "kind": "project" if selected_project_id else "all",
                "project_id": selected_project_id,
                "project_name": known_projects.get(selected_project_id, ""),
                "saved_only": saved_only,
            },
            "since_reviewed": {
                "reviewed_after": reviewed_after,
                "count": since_reviewed,
                "latest_updated_utc": latest_updated_utc,
                "reviewed": bool(reviewed_after),
            },
            "projects": [
                {"project_id": identifier, "project_name": name}
                for identifier, name in known_projects.items()
            ],
            "collections": _collection_catalog(conn),
            "tags": _tag_catalog(conn),
            "state_counts": state_counts,
            "storage": {
                "kind": "private_workbench_authority",
                "canonical_events_written": False,
                "content_copied_to_projects": False,
                "agent_ops_required": False,
            },
            "bounds": {
                "max_document_bytes": MAX_DOCUMENT_BYTES,
                "max_refresh_entries": MAX_REFRESH_ENTRIES,
                "max_refresh_documents": MAX_REFRESH_DOCUMENTS,
                "max_root_text_bytes": MAX_ROOT_TEXT_BYTES,
                "max_document_rows": MAX_DOCUMENT_ROWS,
                "max_scan_queue_rows": MAX_SCAN_QUEUE_ROWS,
                "max_relative_path_bytes": MAX_RELATIVE_PATH_BYTES,
            },
        }
    finally:
        conn.close()


def open_document_path(
    path: str | Path,
    *,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Admit one explicit human-selected file beneath current browse authority."""

    resolved = _library_selection_path(
        path, invalid="Open document requires one explicit absolute file path",
    )
    _reject_symlink_components(resolved, document_path=True)
    if resolved.suffix.casefold() not in SUPPORTED_SUFFIXES:
        raise DocumentLibraryError(
            "The v0.5 reader supports UTF-8 Markdown and plain-text files only"
        )

    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    document_id = ""
    outcome = ""
    try:
        conn = _connect(storage)
        root_fd: int | None = None
        try:
            candidates: list[tuple[int, sqlite3.Row, Path]] = []
            for row in conn.execute(
                "SELECT * FROM root_grants WHERE status='active' AND browse_enabled=1"
            ).fetchall():
                root_path = Path(str(row["resolved_path"]))
                try:
                    relative = resolved.relative_to(root_path)
                except ValueError:
                    continue
                if relative.parts:
                    candidates.append((len(root_path.parts), row, relative))
            if not candidates:
                raise LibraryRootAuthorizationRequired(
                    "This file is not inside an authorized Library root. Add access to its containing folder first."
                )
            selected = None
            for candidate in sorted(candidates, key=lambda item: item[0], reverse=True):
                _depth, candidate_root, candidate_relative = candidate
                candidate_path = Path(str(candidate_root["resolved_path"]))
                candidate_fd = None
                try:
                    candidate_fd = _open_root_directory(candidate_path)
                    _verify_root_binding(candidate_path, candidate_fd, candidate_root)
                except (DocumentLibraryError, OSError):
                    if candidate_fd is not None:
                        os.close(candidate_fd)
                    continue
                selected = (candidate_root, candidate_relative)
                root_fd = selected_root_fd = candidate_fd
                break
            if selected is None:
                raise RootIdentityChanged(
                    "Authorized Library roots are unavailable or changed; refresh their access."
                )
            root, relative = selected
            root_path = Path(str(root["resolved_path"]))
            if _excluded_path(
                resolved,
                home=account_home(),
                traversal_relative=relative,
            ):
                raise DocumentLibraryError(
                    "Hidden or sensitive files require a separate one-file review flow and are not remembered by Library."
                )
            if len(relative.as_posix().encode("utf-8")) > MAX_RELATIVE_PATH_BYTES:
                raise DocumentLibraryError("The selected document path is too long")

            _verify_root_binding(root_path, selected_root_fd, root)
            try:
                observed_fd = _open_beneath_fd(selected_root_fd, relative.as_posix(), directory=False)
            except OSError as exc:
                _raise_document_path_error(exc)
            try:
                observed = os.fstat(observed_fd)
            finally:
                os.close(observed_fd)
            if (
                not stat.S_ISREG(observed.st_mode)
                or observed.st_nlink != 1
                or int(observed.st_dev) != int(root["root_device"])
                or observed.st_mode & 0o111
                or relative.suffix.casefold() in _EXECUTABLE_OR_CONTAINER_SUFFIXES
            ):
                raise DocumentLibraryError(
                    "The selected path is not an eligible regular text document"
                )
            retained_state = {
                "bytes": int(
                    conn.execute(
                        "SELECT COALESCE(SUM(length(CAST(d.content_text AS BLOB))),0) "
                        "FROM documents d WHERE EXISTS ("
                        "SELECT 1 FROM document_locations l WHERE l.doc_id=d.doc_id "
                        "AND l.root_id=? AND l.availability='current' "
                        "AND l.admission_state='current')",
                        (str(root["root_id"]),),
                    ).fetchone()[0]
                )
            }
            outcome = _index_file(
                conn,
                root,
                relative,
                root_fd=selected_root_fd,
                root_path=root_path,
                expected_stat=observed,
                generation=int(root["scan_generation"]),
                retained_state=retained_state,
            )
            _verify_root_binding(root_path, selected_root_fd, root)
            indexed = conn.execute(
                "SELECT doc_id FROM document_locations WHERE root_id=? AND relative_path=?",
                (str(root["root_id"]), relative.as_posix()),
            ).fetchone()
            if indexed is None:  # pragma: no cover - index insert invariant
                raise DocumentLibraryError("The selected document could not be admitted")
            document_id = str(indexed["doc_id"])
            conn.commit()
        finally:
            if root_fd is not None:
                os.close(root_fd)
            conn.close()
    finally:
        lock.release()

    metadata = document_metadata(
        document_id,
        projects=project_rows,
        authority_root=authority_root,
    )
    return {
        "schema": "agent-mesh.document-open-path.v1",
        "privacy_class": "sensitive_private",
        "document_id": document_id,
        "admission_state": outcome,
        "document": metadata["document"],
        "source_modified": False,
        "canonical_events_written": False,
    }


def read_document(
    document_id: str,
    *,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Read one exact indexed document after current authority and identity checks."""

    document_id = document_id.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    root_fd: int | None = None
    try:
        document_id = _resolve_document_replacement(conn, document_id)
        document = _require_document(conn, document_id)
        public = _document_row(document, conn=conn)
        location = conn.execute(
            "SELECT l.root_id,l.relative_path,l.availability AS location_availability,"
            "l.admission_state,r.* FROM document_locations l JOIN root_grants r "
            "ON r.root_id=l.root_id WHERE l.doc_id=? AND l.availability='current' "
            "AND r.status='active' AND r.browse_enabled=1 "
            "ORDER BY r.scope_kind,l.relative_path LIMIT 1",
            (document_id,),
        ).fetchone()
        if location is None:
            return _document_read_result(
                public,
                read_state=str(document["availability"] or "unavailable"),
                detail="No current authorized source location is available.",
            )
        if str(document["suffix"]).casefold() not in SUPPORTED_SUFFIXES:
            return _document_read_result(
                public,
                read_state="unsupported",
                detail="This document type is not supported by the v0.5 reader.",
            )
        if int(document["size_bytes"]) > MAX_DOCUMENT_BYTES:
            return _document_read_result(
                public,
                read_state="oversized",
                detail="This document exceeds the reader size limit.",
            )
        root_path = Path(str(location["resolved_path"]))
        try:
            root_fd = _open_root_directory(root_path)
            _verify_root_binding(root_path, root_fd, location)
            observed_fd = _open_beneath_fd(
                root_fd,
                str(location["relative_path"]),
                directory=False,
            )
            try:
                expected_stat = os.fstat(observed_fd)
            finally:
                os.close(observed_fd)
        except (DocumentLibraryError, OSError):
            return _document_read_result(
                public,
                read_state="unavailable",
                detail="The selected source is no longer available under its authorized root.",
            )
        indexed_facts = (
            int(document["device"]),
            int(document["inode"]),
            int(document["size_bytes"]),
            int(document["mtime_ns"]),
        )
        observed_facts = (
            int(expected_stat.st_dev),
            int(expected_stat.st_ino),
            int(expected_stat.st_size),
            int(expected_stat.st_mtime_ns),
        )
        if observed_facts != indexed_facts:
            return _document_read_result(
                public,
                read_state="changed",
                detail="The source changed since indexing. Refresh this root before reading it.",
            )
        try:
            data, _ = _read_regular_file(
                root_fd,
                root_path,
                location,
                Path(str(location["relative_path"])),
                expected_stat=expected_stat,
            )
        except (DocumentLibraryError, OSError):
            return _document_read_result(
                public,
                read_state="changed",
                detail="The source changed since indexing. Refresh this root before reading it.",
            )
        observed_digest = hashlib.sha256(data).hexdigest()
        if str(document["digest_sha256"] or "") not in {"", observed_digest}:
            return _document_read_result(
                public,
                read_state="changed",
                detail="The source digest changed since indexing. Refresh before reading it.",
            )
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            return _document_read_result(
                public,
                read_state="unsupported_encoding",
                detail="The current source is not valid UTF-8 text.",
            )
        authority_revision = int(location["authority_revision"])
        root_id = str(location["root_id"])
    finally:
        if root_fd is not None:
            os.close(root_fd)
        conn.close()

    verify = _connect(storage)
    try:
        current = verify.execute(
            "SELECT 1 FROM root_grants r JOIN document_locations l ON l.root_id=r.root_id "
            "WHERE r.root_id=? AND r.authority_revision=? AND r.status='active' "
            "AND r.browse_enabled=1 AND l.doc_id=? AND l.availability='current'",
            (root_id, authority_revision, document_id),
        ).fetchone()
        if current is None:
            return _document_read_result(
                public,
                read_state="revoked",
                detail="Document authority changed during the read. No content was returned.",
            )
    finally:
        verify.close()
    return {
        **_document_read_result(public, read_state="current", detail=""),
        "content": content,
        "content_bytes": len(data),
        "observed_digest_sha256": observed_digest,
        "root_id": root_id,
        "authority_revision": authority_revision,
    }


def _evidence_catalog(authority_root):
    """Open only existing private metadata; GET never creates or migrates it."""
    path = document_library_root(authority_root) / "library.sqlite3"
    _reject_symlink_components(path)
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _document_evidence_catalog_scope(document_id, project_id, projects, authority_root,
                                     *, for_agent=False):
    matches = [p for p in projects if isinstance(p, RegisteredProject) and p.id == project_id
               and (not isinstance(p, LibraryProjectMember) or p.membership_state == "available")]
    if len(matches) != 1:
        raise DocumentLibraryError("Library evidence owning project is unavailable or ambiguous")
    root = Path(matches[0].root)
    if not root.is_absolute():
        raise DocumentLibraryError("Library evidence project root is not canonical")
    conn = _evidence_catalog(authority_root)
    try:
        member = conn.execute(
            "SELECT 1 FROM document_project_pins WHERE doc_id=? AND project_id=? "
            "UNION SELECT 1 FROM document_locations l JOIN root_grants r ON r.root_id=l.root_id "
            "WHERE l.doc_id=? AND l.availability='current' AND r.status='active' "
            "AND r.browse_enabled=1 AND r.scope_kind='project' AND r.project_id=? "
            "AND NOT EXISTS(SELECT 1 FROM document_project_pins WHERE doc_id=?)",
            (document_id, project_id, document_id, project_id, document_id),
        ).fetchone()
        owner = conn.execute(
            "SELECT * FROM root_grants WHERE scope_kind='project' AND project_id=? "
            "AND status='active' AND browse_enabled=1 AND (?=0 OR agent_query_enabled=1) "
            "AND resolved_path=?", (project_id, int(for_agent), str(root)),
        ).fetchone()
        if member is None or owner is None:
            raise DocumentLibraryError("Library document is not a member of its owning project")
        document = _require_document(conn, document_id)
        location = conn.execute(
            "SELECT l.relative_path,r.* FROM document_locations l JOIN root_grants r "
            "ON r.root_id=l.root_id WHERE l.doc_id=? AND l.availability='current' "
            "AND r.status='active' AND r.browse_enabled=1 "
            "AND (?=0 OR r.agent_query_enabled=1) AND (r.scope_kind!='project' OR r.project_id=?) "
            "ORDER BY (r.scope_kind='project') DESC,r.agent_query_enabled DESC,r.root_id,l.relative_path LIMIT 1",
            (document_id, int(for_agent), project_id),
        ).fetchone()
        if location is None:
            raise DocumentLibraryError("Library source is not currently authorized")
        if (document["availability"] != "current" or document["suffix"] not in SUPPORTED_SUFFIXES
                or not 0 <= document["size_bytes"] <= MAX_DOCUMENT_BYTES
                or not re.fullmatch(r"[0-9a-f]{64}", document["digest_sha256"])):
            raise DocumentLibraryError("Library source is not a current supported document")
        scope = {"document_id": document_id, "project_id": project_id,
                 "document_sha256": document["digest_sha256"],
                 "source_root_id": location["root_id"],
                 "source_relative_path": location["relative_path"],
                 "source_authority_revision": location["authority_revision"],
                 "source_root_device": location["root_device"],
                 "source_root_inode": location["root_inode"],
                 "source_device": document["device"], "source_inode": document["inode"],
                 "source_size_bytes": document["size_bytes"], "source_mtime_ns": document["mtime_ns"],
                 "project_root": str(root), "project_root_device": owner["root_device"],
                 "project_root_inode": owner["root_inode"],
                 "project_authority_revision": owner["authority_revision"]}
        return scope, dict(document), dict(location), dict(owner)
    finally:
        conn.close()


def _document_evidence_scope(document_id, project_id, projects, authority_root, *, for_agent=False,
                             expected_document_sha256=None):
    """Authorize exact existing rows before opening source bytes; no sync or repair."""
    scope, document, location, owner = _document_evidence_catalog_scope(
        document_id, project_id, projects, authority_root, for_agent=for_agent)
    if expected_document_sha256 is not None and scope["document_sha256"] != expected_document_sha256:
        raise DocumentLibraryError("Library evidence document version changed")
    root = Path(scope["project_root"])
    fd = _open_root_directory(root)
    try:
        _verify_root_binding(root, fd, owner)
    finally:
        os.close(fd)
    source_root = Path(location["resolved_path"])
    fd = _open_root_directory(source_root)
    try:
        _verify_root_binding(source_root, fd, location)
        source_fd = _open_beneath_fd(fd, location["relative_path"], directory=False)
        try:
            observed = os.fstat(source_fd)
        finally:
            os.close(source_fd)
        if (observed.st_dev, observed.st_ino, observed.st_size, observed.st_mtime_ns) != (
                document["device"], document["inode"], document["size_bytes"], document["mtime_ns"]):
            raise DocumentLibraryError("Library evidence document source changed")
        data, _ = _read_regular_file(fd, source_root, location, Path(location["relative_path"]),
                                     expected_stat=observed)
        if hashlib.sha256(data).hexdigest() != scope["document_sha256"]:
            raise DocumentLibraryError("Library evidence document digest changed")
    finally:
        os.close(fd)
    current, _, _, _ = _document_evidence_catalog_scope(
        document_id, project_id, projects, authority_root, for_agent=for_agent)
    if current != scope:
        raise DocumentLibraryError("Library evidence source authority changed during read")
    return scope


def _load_document_evidence(document_id, project_id, authority_root):
    conn = _evidence_catalog(authority_root)
    try:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='document_evidence'").fetchone() is None:
            return None, ""
        row = conn.execute(
            "SELECT value_json,value_sha256 FROM document_evidence WHERE doc_id=? AND project_id=?",
            (document_id, project_id),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None, ""
    raw = str(row["value_json"])
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if digest != row["value_sha256"] or len(raw.encode("utf-8")) > MAX_REVIEW_BOUNDARY_BYTES:
        raise DocumentLibraryError("Library evidence binding is invalid")
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {"schema", "scope", "payload", "updated_by"}:
        raise DocumentLibraryError("Library evidence binding is invalid")
    if value["schema"] != DOCUMENT_EVIDENCE_SCHEMA:
        raise DocumentLibraryError("Library evidence schema is unsupported")
    return value, digest


def attach_document_evidence(
    document_id: str, *, project_id: str, expected_document_sha256: str,
    projects: Iterable[RegisteredProject], updated_by: str,
    media_paths: Iterable[str | Path] = (), text_diff_path: str | None = None,
    artifact_revision: str | None = None, text_diff_asset_paths: Iterable[str] = (),
    authority_root: Path | None = None, for_agent: bool = True,
    expected_evidence_revision_sha256: str = "",
    current_projects: Callable[[], Iterable[RegisteredProject]] | None = None,
) -> dict[str, Any]:
    """Explicit agent author intake; producer paths never become Library grants.

    Replaces this document version's complete attachment selection. Media is
    copied into the owning project's existing private evidence store; diff
    manifests and their independently selected assets remain digest pinned.
    """
    from agent_mesh.core.human_action_evidence import (
        MAX_MEDIA_REFS, import_media, import_text_diff, normalize_media_refs,
        resolve_action_evidence,
    )
    projects = list(projects)
    def project_rows():
        return list(current_projects()) if current_projects is not None else projects
    paths, assets = list(media_paths), list(text_diff_asset_paths)
    if len(paths) > MAX_MEDIA_REFS or not paths and not text_diff_path:
        raise DocumentLibraryError("Library evidence requires bounded explicit media or a diff")
    if (assets or artifact_revision) and not text_diff_path or text_diff_path and not artifact_revision:
        raise DocumentLibraryError("Library diff requires a manifest and artifact revision")
    if not isinstance(updated_by, str) or not updated_by.strip() or len(updated_by.encode()) > 512:
        raise DocumentLibraryError("Library evidence author is required")
    scope = _document_evidence_scope(document_id, project_id, project_rows(), authority_root,
                                     for_agent=for_agent,
                                     expected_document_sha256=expected_document_sha256)
    _, prior_digest = _load_document_evidence(document_id, project_id, authority_root)
    if prior_digest != expected_evidence_revision_sha256:
        raise DocumentLibraryError("Library evidence revision conflict")
    if expected_document_sha256 != scope["document_sha256"]:
        raise DocumentLibraryError("Library evidence document version changed")
    root = Path(scope["project_root"])
    try:
        payload = {"media_refs": normalize_media_refs([
            import_media(root, path, label=Path(path).name) for path in paths])}
        if text_diff_path:
            reference, inventory = import_text_diff(root, text_diff_path,
                artifact_revision=artifact_revision, asset_paths=assets)
            payload.update(text_diff_ref=reference, text_diff_assets=inventory)
        verified = resolve_action_evidence(root, payload)
        if verified.status != "verified":
            raise ValueError(verified.status + ":" + verified.detail)
    except (OSError, ValueError) as exc:
        raise DocumentLibraryError(f"Library evidence intake failed: {exc}") from exc
    if _document_evidence_scope(document_id, project_id, project_rows(), authority_root,
                                for_agent=for_agent) != scope:
        raise DocumentLibraryError("Library evidence authority changed during intake")
    value = {"schema": DOCUMENT_EVIDENCE_SCHEMA, "scope": scope, "payload": payload,
             "updated_by": updated_by}
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(raw.encode()) > MAX_REVIEW_BOUNDARY_BYTES:
        raise DocumentLibraryError("Library evidence binding exceeds the metadata limit")
    digest = hashlib.sha256(raw.encode()).hexdigest()
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        if _document_evidence_scope(document_id, project_id, project_rows(), authority_root,
                                    for_agent=for_agent) != scope:
            raise DocumentLibraryError("Library evidence authority changed before commit")
        _, current_digest = _load_document_evidence(document_id, project_id, authority_root)
        if current_digest != prior_digest:
            raise DocumentLibraryError("Library evidence revision conflict")
        conn = _connect(storage)
        try:
            conn.execute(
                "INSERT INTO document_evidence(doc_id,project_id,value_json,value_sha256) "
                "VALUES(?,?,?,?) ON CONFLICT(doc_id,project_id) DO UPDATE SET "
                "value_json=excluded.value_json,value_sha256=excluded.value_sha256",
                (document_id, project_id, raw, digest),
            )
            conn.commit()
        finally:
            conn.close()
    finally:
        lock.release()
    return {"ok": True, "schema": DOCUMENT_EVIDENCE_SCHEMA,
            "document_id": document_id, "project_id": project_id,
            "document_sha256": expected_document_sha256, "evidence_revision_sha256": digest,
            **payload, "privacy_class": "machine_local_private", "canonical_events_written": False}


def revalidate_document_evidence(
    document_id: str, *, project_id: str, document_sha256: str,
    evidence_revision_sha256: str, projects: Iterable[RegisteredProject],
    authority_root: Path | None = None,
) -> bool:
    """Final host serialization guard, including valid-empty attachment selection."""
    try:
        scope = _document_evidence_scope(document_id, project_id, list(projects), authority_root)
        value, digest = _load_document_evidence(document_id, project_id, authority_root)
        return (scope["document_sha256"] == document_sha256
                and digest == evidence_revision_sha256
                and (value is None or value["scope"] == scope))
    except (DocumentLibraryError, OSError, sqlite3.Error, ValueError, TypeError, KeyError):
        return False


def read_document_evidence(
    document_id: str, *, project_id: str, projects: Iterable[RegisteredProject],
    expected_document_sha256: str, authority_root: Path | None = None,
) -> dict[str, Any]:
    """Read one version-bound private bundle, withholding all bytes on failure."""
    from agent_mesh.core.human_action_evidence import resolve_action_evidence
    projects = list(projects)
    result = {"ok": True, "schema": DOCUMENT_EVIDENCE_SCHEMA,
              "document_id": document_id, "project_id": project_id,
              "document_sha256": "", "evidence_revision_sha256": "",
              "privacy_class": "machine_local_private", "canonical_events_written": False}
    try:
        scope = _document_evidence_scope(document_id, project_id, projects, authority_root,
                                         expected_document_sha256=expected_document_sha256)
        result["document_sha256"] = scope["document_sha256"]
        value, digest = _load_document_evidence(document_id, project_id, authority_root)
        if value is None:
            return {**result, "status": "no_reference"}
        if value["scope"] != scope:
            return {**result, "status": "stale", "detail": "Document version or authority changed"}
        evidence = resolve_action_evidence(Path(scope["project_root"]), value["payload"])
        if evidence.status != "verified":
            return {**result, "status": evidence.status, "detail": evidence.detail}
        bundle = {"document": evidence.document,
                  "media": [{"ref": item["ref"],
                             "data_base64": base64.b64encode(item["data"]).decode("ascii")}
                            for item in evidence.media],
                  "images": [{"path": path, "content_sha256": pin,
                              "media_type": "image/png" if data.startswith(b"\x89PNG") else "image/jpeg",
                              "data_base64": base64.b64encode(data).decode("ascii")}
                             for (path, pin), data in evidence.images.items()]}
        if not revalidate_document_evidence(document_id, project_id=project_id,
                document_sha256=scope["document_sha256"], evidence_revision_sha256=digest,
                projects=projects, authority_root=authority_root):
            return {**result, "status": "unavailable", "detail": "Evidence authority changed during read"}
        return {**result, "evidence_revision_sha256": digest, "status": "verified", **bundle}
    except (DocumentLibraryError, OSError, sqlite3.Error, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, DocumentLibraryError) and str(exc) == "Library evidence document version changed":
            return {**result, "status": "stale", "detail": "Document version changed"}
        return {**result, "status": "unavailable", "detail": "Evidence is not currently authorized or readable"}


def search_documents(
    query: str,
    *,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
    project_id: str = "",
    limit: int = 50,
    mode: str = "text",
    for_agent: bool = False,
    agent_project_id: str = "",
    saved_only: bool = False,
) -> dict[str, Any]:
    """Search bounded local metadata and indexed text under current authority."""

    query = query.strip()
    if not query:
        raise DocumentLibraryError("document search query must not be empty")
    if len(query.encode("utf-8")) > MAX_DOCUMENT_SEARCH_QUERY_BYTES:
        raise DocumentLibraryError("document search query exceeds 256 bytes")
    if not 1 <= limit <= MAX_DOCUMENT_SEARCH_RESULTS:
        raise DocumentLibraryError(
            f"document search limit must be between 1 and {MAX_DOCUMENT_SEARCH_RESULTS}"
        )
    if mode not in {"exact", "text"}:
        raise DocumentLibraryError(f"unsupported document search mode: {mode}")
    project_rows = list(projects)
    known_projects = _normalized_projects(project_rows)
    project_id = project_id.strip()
    if project_id and project_id not in known_projects:
        raise DocumentLibraryError(f"registered project not found: {project_id}")
    if for_agent and not agent_project_id.strip():
        raise DocumentLibraryError("agent document search requires the current project identity")
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    try:
        index_scope = _document_search_index_scope(
            conn,
            project_id=project_id,
            for_agent=for_agent,
            agent_project_id=agent_project_id.strip(),
        )
        exact_path_matches, exact_path_probe = _exact_document_path_matches(
            conn,
            query,
            project_id=project_id,
            for_agent=for_agent,
            agent_project_id=agent_project_id.strip(),
            saved_only=saved_only,
        )
        def matches(field: str) -> str:
            if mode == "exact":
                return f"lower(COALESCE({field},''))=lower(?)"
            return f"instr(lower(COALESCE({field},'')),lower(?))>0"

        clauses = [
            f"({matches('d.doc_id')} OR {matches('d.title')} "
            f"OR {matches('d.physical_path')} OR {matches('d.content_text')} "
            "OR EXISTS (SELECT 1 FROM document_tags t WHERE t.doc_id=d.doc_id "
            f"AND {matches('t.tag_name')}) "
            "OR EXISTS (SELECT 1 FROM collection_documents cd JOIN collections c "
            "ON c.collection_id=cd.collection_id WHERE cd.doc_id=d.doc_id "
            f"AND {matches('c.name')}) "
            "OR EXISTS (SELECT 1 FROM document_project_pins p WHERE p.doc_id=d.doc_id "
            f"AND ({matches('p.project_name')} OR {matches('p.project_id')})))"
        ]
        params: list[Any] = [query] * 8
        supported_suffixes = tuple(SUPPORTED_SUFFIXES)
        clauses.append(
            "d.suffix IN (" + ",".join("?" for _ in supported_suffixes) + ")"
        )
        params.extend(supported_suffixes)
        if project_id:
            physical_root_ids = _physical_project_search_root_ids(conn, project_id)
            physical_source = "0"
            if physical_root_ids:
                physical_source = (
                    "EXISTS (SELECT 1 FROM document_locations l WHERE l.doc_id=d.doc_id "
                    "AND l.availability='current' AND l.root_id IN ("
                    + ",".join("?" for _ in physical_root_ids)
                    + "))"
                )
            clauses.append(
                "(EXISTS (SELECT 1 FROM document_project_pins p WHERE p.doc_id=d.doc_id "
                "AND p.project_id=?) OR (NOT EXISTS (SELECT 1 FROM document_project_pins p "
                f"WHERE p.doc_id=d.doc_id) AND {physical_source}))"
            )
            params.extend((project_id, *physical_root_ids))
        if saved_only:
            clauses.append(
                "EXISTS (SELECT 1 FROM library_entries e "
                "WHERE e.doc_id=d.doc_id AND e.saved=1)"
            )
        if for_agent:
            clauses.append(
                "EXISTS (SELECT 1 FROM document_locations l JOIN root_grants r "
                "ON r.root_id=l.root_id WHERE l.doc_id=d.doc_id AND l.availability='current' "
                "AND r.status='active' AND r.agent_query_enabled=1 "
                "AND (r.scope_kind!='project' OR r.project_id=?))"
            )
            params.append(agent_project_id.strip())
        where = " AND ".join(clauses)
        matched = int(
            conn.execute(f"SELECT COUNT(*) FROM documents d WHERE {where}", params).fetchone()[0]
        )
        rows = conn.execute(
            f"SELECT d.* FROM documents d WHERE {where} "
            "ORDER BY d.updated_utc DESC,d.doc_id LIMIT ?",
            (*params, limit),
        ).fetchall()
        results = [
            _document_search_row(
                conn,
                row,
                query=query,
                selected_project_id=project_id,
                include_path=for_agent,
            )
            for row in rows
        ]
        returned_document_ids = {str(item["document_id"]) for item in results}
        exact_path_matches = [
            item
            for item in exact_path_matches
            if not (
                item.get("admission_state") == "indexed"
                and str(item.get("document_id") or "") in returned_document_ids
            )
        ]
        return {
            "schema": "agent-mesh.document-search.v1",
            "privacy_class": "sensitive_private",
            "complete": matched <= limit and bool(exact_path_probe["complete"]),
            "complete_basis": (
                "indexed_snapshot_and_exact_path_probe"
                if exact_path_probe["attempted"]
                else "indexed_snapshot"
            ),
            "filesystem_current": False,
            "query": query,
            "mode": mode,
            "project_id": project_id,
            "agent_query": for_agent,
            "saved_only": saved_only,
            "matched": matched,
            "returned": len(results),
            "omitted": max(0, matched - len(results)),
            "results": results,
            "exact_path_matches": exact_path_matches,
            "exact_path_probe": exact_path_probe,
            "index_scope": index_scope,
        }
    finally:
        conn.close()


def read_local_image(
    document_id: str,
    reference: str,
    *,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> tuple[bytes, str]:
    """Resolve one human-activated local image relative to an authorized document."""

    document_id = document_id.strip()
    reference = reference.strip()
    if not document_id or not reference:
        raise DocumentLibraryError("document ID and local image reference are required")
    if (
        "\\" in reference
        or reference.startswith(("/", "//"))
        or ":" in reference.split("/", 1)[0]
        or "?" in reference
        or "#" in reference
    ):
        raise DocumentLibraryError("only a relative local image path may be activated")
    relative_reference = Path(reference)
    if any(part in {"", ".", ".."} for part in relative_reference.parts):
        raise DocumentLibraryError("local image path traversal is not allowed")
    media_type = LOCAL_IMAGE_MEDIA_TYPES.get(relative_reference.suffix.casefold(), "")
    if not media_type:
        raise DocumentLibraryError("local image type is not supported")
    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    root_fd: int | None = None
    file_fd: int | None = None
    try:
        _require_document(conn, document_id)
        location = conn.execute(
            "SELECT l.root_id,l.relative_path,r.* FROM document_locations l "
            "JOIN root_grants r ON r.root_id=l.root_id WHERE l.doc_id=? "
            "AND l.availability='current' AND r.status='active' AND r.browse_enabled=1 "
            "ORDER BY r.scope_kind,l.relative_path LIMIT 1",
            (document_id,),
        ).fetchone()
        if location is None:
            raise DocumentLibraryError("document has no current authorized source")
        source_relative = Path(str(location["relative_path"]))
        asset_relative = source_relative.parent / relative_reference
        if _excluded_path(
            Path(str(location["resolved_path"]), asset_relative),
            home=account_home(),
            traversal_relative=asset_relative,
        ):
            raise DocumentLibraryError("local image is inside an excluded path")
        root_path = Path(str(location["resolved_path"]))
        root_fd = _open_root_directory(root_path)
        _verify_root_binding(root_path, root_fd, location)
        file_fd = _open_beneath_fd(root_fd, asset_relative.as_posix(), directory=False)
        before = os.fstat(file_fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or int(before.st_dev) != int(location["root_device"])
            or before.st_size > MAX_LOCAL_IMAGE_BYTES
        ):
            raise DocumentLibraryError("local image is not an eligible bounded regular file")
        chunks: list[bytes] = []
        remaining = MAX_LOCAL_IMAGE_BYTES + 1
        while remaining:
            chunk = os.read(file_fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(file_fd)
        _verify_file_stat(after, before)
        _verify_root_binding(root_path, root_fd, location)
        if len(data) != after.st_size or len(data) > MAX_LOCAL_IMAGE_BYTES:
            raise DocumentLibraryError("local image changed or exceeded its bound during read")
        authority_revision = int(location["authority_revision"])
        root_id = str(location["root_id"])
    except OSError as exc:
        raise DocumentLibraryError("local image is unavailable or changed") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if root_fd is not None:
            os.close(root_fd)
        conn.close()
    verify = _connect(storage)
    try:
        current = verify.execute(
            "SELECT 1 FROM root_grants WHERE root_id=? AND authority_revision=? "
            "AND status='active' AND browse_enabled=1",
            (root_id, authority_revision),
        ).fetchone()
        if current is None:
            raise DocumentLibraryError("local image authority changed during the read")
    finally:
        verify.close()
    return data, media_type


def organize_document(
    document_id: str,
    *,
    actor: str,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    project_ids: Iterable[str] = (),
    primary_project_id: str = "",
    tags: Iterable[str] = (),
    collections: Iterable[str] | None = None,
    collection_ids: Iterable[str] | None = None,
    accepted_suggestion_ids: Iterable[str] = (),
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Replace one document's private logical filing after explicit human action."""

    document_id = document_id.strip()
    actor = actor.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    project_rows = list(projects)
    known_projects = _normalized_projects(project_rows)
    normalized_project_ids = _normalized_ids(project_ids, field="project pins")
    unknown_projects = [item for item in normalized_project_ids if item not in known_projects]
    if unknown_projects:
        raise DocumentLibraryError(f"registered project not found: {unknown_projects[0]}")
    primary_project_id = primary_project_id.strip()
    if primary_project_id and primary_project_id not in normalized_project_ids:
        raise DocumentLibraryError("primary project must also be selected as a project pin")
    normalized_tags = _normalized_labels(tags, field="tags")
    if collection_ids is not None and collections is not None:
        raise DocumentLibraryError("collection IDs and collection names cannot be combined")
    legacy_collections = list(collections or ())
    normalized_collection_ids = (
        _strict_collection_ids(collection_ids) if collection_ids is not None else None
    )
    normalized_collections = (
        _normalized_labels(legacy_collections, field="collections")
        if normalized_collection_ids is None else []
    )
    suggestion_ids = _normalized_ids(
        accepted_suggestion_ids,
        field="accepted suggestions",
    )

    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            if normalized_collection_ids is not None:
                conn.execute("BEGIN IMMEDIATE")
                for collection_id in normalized_collection_ids:
                    if conn.execute(
                        "SELECT 1 FROM collections WHERE collection_id=?", (collection_id,)
                    ).fetchone() is None:
                        raise DocumentLibraryError(
                            "Shelf selection changed. Refresh Library and review the organizer before saving."
                        )
            _repair_replaced_document_aliases(conn)
            document_id = _resolve_document_replacement(conn, document_id)
            document = _require_document(conn, document_id)
            for suggestion_id in suggestion_ids:
                suggestion = conn.execute(
                    "SELECT doc_id,status FROM organization_suggestions WHERE suggestion_id=?",
                    (suggestion_id,),
                ).fetchone()
                if suggestion is None or str(suggestion["doc_id"]) != document_id:
                    raise DocumentLibraryError(
                        f"organization suggestion not found for this document: {suggestion_id}"
                    )
                if str(suggestion["status"]) != "pending":
                    raise DocumentLibraryError(
                        f"organization suggestion is no longer pending: {suggestion_id}"
                    )
            conn.execute("DELETE FROM document_project_pins WHERE doc_id=?", (document_id,))
            for item in normalized_project_ids:
                conn.execute(
                    "INSERT INTO document_project_pins(doc_id,project_id,project_name,is_primary) "
                    "VALUES (?,?,?,?)",
                    (document_id, item, known_projects[item], int(item == primary_project_id)),
                )
            conn.execute("DELETE FROM document_tags WHERE doc_id=?", (document_id,))
            for tag in normalized_tags:
                conn.execute(
                    "INSERT INTO document_tags(doc_id,tag_key,tag_name) VALUES (?,?,?)",
                    (document_id, tag.casefold(), tag),
                )
            previous_collection_order = {
                str(item["collection_id"]): int(item["sort_order"])
                for item in conn.execute(
                    "SELECT collection_id,sort_order FROM collection_documents WHERE doc_id=?",
                    (document_id,),
                )
            }
            conn.execute("DELETE FROM collection_documents WHERE doc_id=?", (document_id,))
            now = utc_now()
            target_collection_ids = list(normalized_collection_ids or [])
            for name in normalized_collections:
                key = name.casefold()
                row = conn.execute(
                    "SELECT collection_id FROM collections WHERE name_key=?",
                    (key,),
                ).fetchone()
                if row is None:
                    collection_id = _new_id("lcol")
                    conn.execute(
                        "INSERT INTO collections(collection_id,name_key,name,created_by,updated_by,"
                        "created_utc,updated_utc,sort_order) VALUES (?,?,?,?,?,?,?,?)",
                        (
                            collection_id,
                            key,
                            name,
                            actor,
                            actor,
                            now,
                            now,
                            _next_sort_order(conn, "collections"),
                        ),
                    )
                else:
                    collection_id = str(row["collection_id"])
                    conn.execute(
                        "UPDATE collections SET name=?,updated_by=?,updated_utc=? "
                        "WHERE collection_id=?",
                        (name, actor, now, collection_id),
                    )
                target_collection_ids.append(collection_id)
            for collection_id in target_collection_ids:
                membership_order = previous_collection_order.get(collection_id)
                if membership_order is None:
                    membership_order = _next_sort_order(
                        conn,
                        "collection_documents",
                        where="collection_id=?",
                        params=(collection_id,),
                    )
                conn.execute(
                    "INSERT INTO collection_documents(collection_id,doc_id,sort_order) "
                    "VALUES (?,?,?)",
                    (collection_id, document_id, membership_order),
                )
            conn.execute(
                "INSERT INTO document_organization(doc_id,updated_by,updated_utc) VALUES (?,?,?) "
                "ON CONFLICT(doc_id) DO UPDATE SET updated_by=excluded.updated_by,"
                "updated_utc=excluded.updated_utc",
                (document_id, actor, now),
            )
            existing_entry = _library_entry_row(conn, document_id)
            saved_sort_order = (
                existing_entry["sort_order"]
                if existing_entry["saved"]
                else _next_sort_order(
                    conn,
                    "library_entries",
                    where="saved=1",
                )
            )
            conn.execute(
                "INSERT INTO library_entries("
                "doc_id,saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
                "last_opened_utc,updated_by,updated_utc,sort_order) "
                "VALUES (?,1,0,'',?,?,'','',?,?,?) "
                "ON CONFLICT(doc_id) DO UPDATE SET saved=1,"
                "saved_by=CASE WHEN library_entries.saved=1 THEN library_entries.saved_by "
                "ELSE excluded.saved_by END,"
                "saved_utc=CASE WHEN library_entries.saved=1 THEN library_entries.saved_utc "
                "ELSE excluded.saved_utc END,updated_by=excluded.updated_by,"
                "updated_utc=excluded.updated_utc,"
                "sort_order=CASE WHEN library_entries.saved=1 THEN library_entries.sort_order "
                "ELSE excluded.sort_order END",
                (document_id, actor, now, actor, now, saved_sort_order),
            )
            for suggestion_id in suggestion_ids:
                conn.execute(
                    "UPDATE organization_suggestions SET status='accepted',resolved_by=?,"
                    "resolved_utc=? WHERE suggestion_id=?",
                    (actor, now, suggestion_id),
                )
            conn.commit()
            return {
                "ok": True,
                "document": _document_row(document, conn=conn),
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def update_document_library_state(
    document_id: str,
    *,
    actor: str,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    saved: bool | None = None,
    starred: bool | None = None,
    display_title: str | None = None,
    opened: bool = False,
    clear_recent: bool = False,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Update private Library membership without changing the source document."""

    document_id = document_id.strip()
    actor = actor.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    if opened and clear_recent:
        raise DocumentLibraryError("opened and clear_recent cannot both be true")
    # The document must already exist in the private index. Membership, star,
    # and recent-state changes do not require a project-root synchronization.
    _ = list(projects)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            _repair_replaced_document_aliases(conn)
            document_id = _resolve_document_replacement(conn, document_id)
            document = _require_document(conn, document_id)
            existing = _library_entry_row(conn, document_id)
            now = utc_now()
            next_saved = existing["saved"] if saved is None else bool(saved)
            next_starred = existing["starred"] if starred is None else bool(starred)
            next_display_title = existing["display_title"]
            if display_title is not None:
                normalized_titles = _normalized_labels(
                    [display_title],
                    field="Library document labels",
                )
                next_display_title = normalized_titles[0] if normalized_titles else ""
            if saved is False:
                next_saved = False
                next_starred = False
            elif next_starred:
                next_saved = True
            if not next_saved:
                next_starred = False
            saved_by = existing["saved_by"]
            saved_utc = existing["saved_utc"]
            sort_order = existing["sort_order"]
            star_sort_order = existing["star_sort_order"]
            if next_saved and not existing["saved"]:
                saved_by = actor
                saved_utc = now
                sort_order = _next_sort_order(
                    conn,
                    "library_entries",
                    where="saved=1",
                )
            if next_starred and not existing["starred"]:
                star_sort_order = _next_sort_order(
                    conn,
                    "library_entries",
                    column="star_sort_order",
                    where="starred=1",
                )
            last_opened_by = existing["last_opened_by"]
            last_opened_utc = existing["last_opened_utc"]
            if opened:
                last_opened_by = actor
                last_opened_utc = now
            elif clear_recent:
                last_opened_by = ""
                last_opened_utc = ""
            conn.execute(
                "INSERT INTO library_entries("
                "doc_id,saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
                "last_opened_utc,updated_by,updated_utc,sort_order,star_sort_order) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(doc_id) DO UPDATE SET saved=excluded.saved,"
                "starred=excluded.starred,display_title=excluded.display_title,"
                "saved_by=excluded.saved_by,saved_utc=excluded.saved_utc,"
                "last_opened_by=excluded.last_opened_by,"
                "last_opened_utc=excluded.last_opened_utc,updated_by=excluded.updated_by,"
                "updated_utc=excluded.updated_utc,sort_order=excluded.sort_order,"
                "star_sort_order=excluded.star_sort_order",
                (
                    document_id,
                    int(next_saved),
                    int(next_starred),
                    next_display_title,
                    saved_by,
                    saved_utc,
                    last_opened_by,
                    last_opened_utc,
                    actor,
                    now,
                    sort_order,
                    star_sort_order,
                ),
            )
            if saved is False:
                conn.execute("DELETE FROM document_project_pins WHERE doc_id=?", (document_id,))
                conn.execute("DELETE FROM document_tags WHERE doc_id=?", (document_id,))
                conn.execute("DELETE FROM collection_documents WHERE doc_id=?", (document_id,))
                conn.execute("DELETE FROM document_organization WHERE doc_id=?", (document_id,))
            conn.commit()
            return {
                "ok": True,
                "document": _document_row(document, conn=conn),
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def create_shelf(
    name: str,
    *,
    actor: str,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Create one empty private Library shelf without touching source files."""

    actor = actor.strip()
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    normalized = _normalized_labels([name], field="shelf names")
    if not normalized:
        raise DocumentLibraryError("shelf name is required")
    shelf_name = normalized[0]
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            existing = conn.execute(
                "SELECT collection_id FROM collections WHERE name_key=?",
                (shelf_name.casefold(),),
            ).fetchone()
            if existing is not None:
                collection_id = str(existing["collection_id"])
                created = False
            else:
                if int(conn.execute("SELECT COUNT(*) FROM collections").fetchone()[0]) >= MAX_ORGANIZATION_VALUES:
                    raise DocumentLibraryError(
                        f"Library shelves are limited to {MAX_ORGANIZATION_VALUES}"
                    )
                collection_id = _new_id("lcol")
                now = utc_now()
                conn.execute(
                    "INSERT INTO collections(collection_id,name_key,name,created_by,updated_by,"
                    "created_utc,updated_utc,sort_order) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        collection_id,
                        shelf_name.casefold(),
                        shelf_name,
                        actor,
                        actor,
                        now,
                        now,
                        _next_sort_order(conn, "collections"),
                    ),
                )
                conn.commit()
                created = True
            shelf = next(
                item
                for item in _collection_catalog(conn)
                if item["collection_id"] == collection_id
            )
            return {
                "ok": True,
                "created": created,
                "shelf": shelf,
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def _shelf_delete_snapshot(conn: sqlite3.Connection, shelf_id: str) -> dict[str, Any]:
    shelf = conn.execute(
        "SELECT * FROM collections WHERE collection_id=?", (shelf_id,)
    ).fetchone()
    if shelf is None:
        raise DocumentLibraryError(f"Library shelf not found: {shelf_id}")
    members = conn.execute(
        "SELECT doc_id,sort_order FROM collection_documents WHERE collection_id=? "
        "ORDER BY doc_id", (shelf_id,)
    ).fetchall()
    identity = {
        "shelf": dict(shelf),
        "memberships": [[str(row["doc_id"]), int(row["sort_order"])] for row in members],
    }
    revision = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "shelf": {"collection_id": str(shelf["collection_id"]), "name": str(shelf["name"])},
        "removed_memberships": len(members),
        "revision_sha256": revision,
    }


def preview_shelf_delete(
    shelf_id: str,
    *,
    actor: str,
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Issue a short-lived, single-use intent for one exact Library-wide shelf state."""

    shelf_id, actor = shelf_id.strip(), actor.strip()
    if not shelf_id or not actor:
        raise DocumentLibraryError("shelf ID and direct human identity are required")
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            snapshot = _shelf_delete_snapshot(conn, shelf_id)
        finally:
            conn.close()
        intent_id = secrets.token_urlsafe(32)
        now = time.monotonic()
        with _SHELF_DELETE_INTENTS_LOCK:
            for key, value in list(_SHELF_DELETE_INTENTS.items()):
                if value[0] <= now:
                    del _SHELF_DELETE_INTENTS[key]
            if len(_SHELF_DELETE_INTENTS) >= 128:
                raise DocumentLibraryError("Too many pending shelf delete previews")
            _SHELF_DELETE_INTENTS[intent_id] = (
                now + _SHELF_DELETE_INTENT_TTL_SECONDS,
                str(storage), actor, shelf_id, snapshot["revision_sha256"],
            )
        return {
            "ok": True,
            **snapshot,
            "intent_id": intent_id,
            "scope": "entire_private_library",
            "documents_and_files_preserved": True,
            "canonical_events_written": False,
        }
    finally:
        lock.release()


def delete_shelf(
    shelf_id: str,
    *,
    actor: str,
    intent_id: str = "",
    expected_revision_sha256: str = "",
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Remove a private shelf and its filing links, never its documents."""

    shelf_id = shelf_id.strip()
    actor = actor.strip()
    if not shelf_id:
        raise DocumentLibraryError("Library shelf ID is required")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    if not intent_id or not re.fullmatch(r"[0-9a-f]{64}", expected_revision_sha256):
        raise DocumentLibraryError("exact shelf delete intent and revision are required")
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            conn.execute("BEGIN IMMEDIATE")
            with _SHELF_DELETE_INTENTS_LOCK:
                intent = _SHELF_DELETE_INTENTS.pop(intent_id, None)
            if (
                intent is None
                or intent[0] <= time.monotonic()
                or intent[1:] != (str(storage), actor, shelf_id, expected_revision_sha256)
            ):
                raise DocumentLibraryError("Shelf delete preview expired or does not match")
            snapshot = _shelf_delete_snapshot(conn, shelf_id)
            if snapshot["revision_sha256"] != expected_revision_sha256:
                raise DocumentLibraryError("Shelf changed after delete preview; refresh and review again")
            removed_memberships = conn.execute(
                "DELETE FROM collection_documents WHERE collection_id=?", (shelf_id,)
            ).rowcount
            conn.execute("DELETE FROM collections WHERE collection_id=?", (shelf_id,))
            conn.commit()
            return {
                "ok": True,
                "deleted": True,
                "shelf": snapshot["shelf"],
                "removed_memberships": removed_memberships,
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def remove_document_from_shelf(
    document_id: str,
    shelf_id: str,
    *,
    actor: str,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Remove one private shelf membership without changing other filing or source state."""

    document_id = document_id.strip()
    shelf_id = shelf_id.strip()
    actor = actor.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    if not shelf_id:
        raise DocumentLibraryError("Library shelf ID is required")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            _repair_replaced_document_aliases(conn)
            document_id = _resolve_document_replacement(conn, document_id)
            document = _require_document(conn, document_id)
            shelf = conn.execute(
                "SELECT collection_id,name FROM collections WHERE collection_id=?",
                (shelf_id,),
            ).fetchone()
            if shelf is None:
                raise DocumentLibraryError(f"Library shelf not found: {shelf_id}")
            removed = bool(
                conn.execute(
                    "DELETE FROM collection_documents WHERE collection_id=? AND doc_id=?",
                    (shelf_id, document_id),
                ).rowcount
            )
            if removed:
                now = utc_now()
                conn.execute(
                    "INSERT INTO document_organization(doc_id,updated_by,updated_utc) "
                    "VALUES (?,?,?) ON CONFLICT(doc_id) DO UPDATE SET "
                    "updated_by=excluded.updated_by,updated_utc=excluded.updated_utc",
                    (document_id, actor, now),
                )
                conn.execute(
                    "UPDATE collections SET updated_by=?,updated_utc=? WHERE collection_id=?",
                    (actor, now, shelf_id),
                )
            conn.commit()
            return {
                "ok": True,
                "removed": removed,
                "shelf": {
                    "collection_id": str(shelf["collection_id"]),
                    "name": str(shelf["name"]),
                },
                "document": _document_row(document, conn=conn),
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def add_document_to_shelf(
    document_id: str,
    shelf_id: str,
    *,
    actor: str,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Save one indexed document and add one shelf membership without replacing other filing."""

    document_id = document_id.strip()
    shelf_id = shelf_id.strip()
    actor = actor.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    if not shelf_id:
        raise DocumentLibraryError("Library shelf ID is required")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            _repair_replaced_document_aliases(conn)
            document_id = _resolve_document_replacement(conn, document_id)
            document = _require_document(conn, document_id)
            shelf = conn.execute(
                "SELECT collection_id,name FROM collections WHERE collection_id=?",
                (shelf_id,),
            ).fetchone()
            if shelf is None:
                raise DocumentLibraryError(f"Library shelf not found: {shelf_id}")
            existing = _library_entry_row(conn, document_id)
            now = utc_now()
            saved_sort_order = (
                existing["sort_order"]
                if existing["saved"]
                else _next_sort_order(conn, "library_entries", where="saved=1")
            )
            conn.execute(
                "INSERT INTO library_entries("
                "doc_id,saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
                "last_opened_utc,updated_by,updated_utc,sort_order,star_sort_order) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(doc_id) DO UPDATE SET saved=1,"
                "saved_by=CASE WHEN library_entries.saved=1 THEN library_entries.saved_by "
                "ELSE excluded.saved_by END,"
                "saved_utc=CASE WHEN library_entries.saved=1 THEN library_entries.saved_utc "
                "ELSE excluded.saved_utc END,updated_by=excluded.updated_by,"
                "updated_utc=excluded.updated_utc,"
                "sort_order=CASE WHEN library_entries.saved=1 THEN library_entries.sort_order "
                "ELSE excluded.sort_order END",
                (
                    document_id,
                    1,
                    int(existing["starred"]),
                    existing["display_title"],
                    existing["saved_by"] or actor,
                    existing["saved_utc"] or now,
                    existing["last_opened_by"],
                    existing["last_opened_utc"],
                    actor,
                    now,
                    saved_sort_order,
                    existing["star_sort_order"],
                ),
            )
            added = bool(
                conn.execute(
                    "INSERT OR IGNORE INTO collection_documents(collection_id,doc_id,sort_order) "
                    "VALUES (?,?,?)",
                    (
                        shelf_id,
                        document_id,
                        _next_sort_order(
                            conn,
                            "collection_documents",
                            where="collection_id=?",
                            params=(shelf_id,),
                        ),
                    ),
                ).rowcount
            )
            conn.execute(
                "INSERT INTO document_organization(doc_id,updated_by,updated_utc) "
                "VALUES (?,?,?) ON CONFLICT(doc_id) DO UPDATE SET "
                "updated_by=excluded.updated_by,updated_utc=excluded.updated_utc",
                (document_id, actor, now),
            )
            conn.execute(
                "UPDATE collections SET updated_by=?,updated_utc=? WHERE collection_id=?",
                (actor, now, shelf_id),
            )
            conn.commit()
            return {
                "ok": True,
                "added": added,
                "shelf": {
                    "collection_id": str(shelf["collection_id"]),
                    "name": str(shelf["name"]),
                },
                "document": _document_row(document, conn=conn),
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def move_library_item(
    item_kind: str,
    item_id: str,
    *,
    direction: str,
    actor: str,
    shelf_id: str = "",
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Move one private Library shelf or saved document by one position."""

    item_kind = item_kind.strip()
    item_id = item_id.strip()
    direction = direction.strip()
    actor = actor.strip()
    shelf_id = shelf_id.strip()
    if item_kind not in {
        "shelf",
        "saved_document",
        "starred_document",
        "shelf_document",
    }:
        raise DocumentLibraryError("unsupported Library ordering target")
    if not item_id:
        raise DocumentLibraryError("Library ordering item ID is required")
    if direction not in {"up", "down"}:
        raise DocumentLibraryError("Library ordering direction must be up or down")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    if item_kind == "shelf_document" and not shelf_id:
        raise DocumentLibraryError("shelf document ordering requires a shelf ID")

    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            if item_kind == "shelf":
                rows = list(
                    conn.execute(
                        "SELECT collection_id AS item_id FROM collections "
                        "ORDER BY sort_order,name COLLATE NOCASE,collection_id"
                    )
                )
                table = "collections"
                id_column = "collection_id"
                order_column = "sort_order"
                extra_where = ""
                extra_params: tuple[Any, ...] = ()
            elif item_kind == "saved_document":
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM library_entries WHERE saved=1 "
                        "ORDER BY sort_order,updated_utc,doc_id"
                    )
                )
                table = "library_entries"
                id_column = "doc_id"
                extra_where = " AND saved=1"
                extra_params = ()
                order_column = "sort_order"
            elif item_kind == "starred_document":
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM library_entries WHERE starred=1 "
                        "ORDER BY star_sort_order,updated_utc,doc_id"
                    )
                )
                table = "library_entries"
                id_column = "doc_id"
                extra_where = " AND starred=1"
                extra_params = ()
                order_column = "star_sort_order"
            else:
                if conn.execute(
                    "SELECT 1 FROM collections WHERE collection_id=?",
                    (shelf_id,),
                ).fetchone() is None:
                    raise DocumentLibraryError(f"Library shelf not found: {shelf_id}")
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM collection_documents "
                        "WHERE collection_id=? ORDER BY sort_order,doc_id",
                        (shelf_id,),
                    )
                )
                table = "collection_documents"
                id_column = "doc_id"
                extra_where = " AND collection_id=?"
                extra_params = (shelf_id,)
                order_column = "sort_order"
            ordered_ids = [str(row["item_id"]) for row in rows]
            if item_id not in ordered_ids:
                raise DocumentLibraryError(f"Library ordering item not found: {item_id}")
            source_index = ordered_ids.index(item_id)
            target_index = source_index + (-1 if direction == "up" else 1)
            moved = 0 <= target_index < len(ordered_ids)
            if moved:
                ordered_ids[source_index], ordered_ids[target_index] = (
                    ordered_ids[target_index],
                    ordered_ids[source_index],
                )
            for position, ordered_id in enumerate(ordered_ids):
                conn.execute(
                    f"UPDATE {table} SET {order_column}=? "
                    f"WHERE {id_column}=?{extra_where}",
                    (position, ordered_id, *extra_params),
                )
            now = utc_now()
            if item_kind == "shelf":
                conn.execute(
                    "UPDATE collections SET updated_by=?,updated_utc=? WHERE collection_id=?",
                    (actor, now, item_id),
                )
            elif item_kind in {"saved_document", "starred_document"}:
                conn.execute(
                    "UPDATE library_entries SET updated_by=?,updated_utc=? WHERE doc_id=?",
                    (actor, now, item_id),
                )
            conn.commit()
            return {
                "ok": True,
                "moved": moved,
                "item_kind": item_kind,
                "item_id": item_id,
                "direction": direction,
                "shelf_id": shelf_id,
                "ordered_ids": ordered_ids,
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def reorder_library_items(
    item_kind: str,
    ordered_ids: Iterable[str],
    *,
    actor: str,
    shelf_id: str = "",
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Persist one drag ordering while retaining unlisted scoped items in place."""

    item_kind = item_kind.strip()
    actor = actor.strip()
    shelf_id = shelf_id.strip()
    requested_ids = [str(item).strip() for item in ordered_ids]
    if item_kind not in {
        "shelf",
        "saved_document",
        "starred_document",
        "shelf_document",
    }:
        raise DocumentLibraryError("unsupported Library ordering target")
    if not actor:
        raise DocumentLibraryError("direct human identity is required")
    if not requested_ids or any(not item for item in requested_ids):
        raise DocumentLibraryError("Library ordering requires document or shelf IDs")
    if len(requested_ids) > 500:
        raise DocumentLibraryError("Library drag ordering is limited to 500 visible items")
    if len(set(requested_ids)) != len(requested_ids):
        raise DocumentLibraryError("Library ordering IDs must be unique")
    if item_kind == "shelf_document" and not shelf_id:
        raise DocumentLibraryError("shelf document ordering requires a shelf ID")

    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            if item_kind == "shelf":
                rows = list(
                    conn.execute(
                        "SELECT collection_id AS item_id FROM collections "
                        "ORDER BY sort_order,name COLLATE NOCASE,collection_id"
                    )
                )
                table = "collections"
                id_column = "collection_id"
                order_column = "sort_order"
                extra_where = ""
                extra_params: tuple[Any, ...] = ()
            elif item_kind == "saved_document":
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM library_entries WHERE saved=1 "
                        "ORDER BY sort_order,updated_utc,doc_id"
                    )
                )
                table = "library_entries"
                id_column = "doc_id"
                order_column = "sort_order"
                extra_where = " AND saved=1"
                extra_params = ()
            elif item_kind == "starred_document":
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM library_entries WHERE starred=1 "
                        "ORDER BY star_sort_order,updated_utc,doc_id"
                    )
                )
                table = "library_entries"
                id_column = "doc_id"
                order_column = "star_sort_order"
                extra_where = " AND starred=1"
                extra_params = ()
            else:
                if conn.execute(
                    "SELECT 1 FROM collections WHERE collection_id=?",
                    (shelf_id,),
                ).fetchone() is None:
                    raise DocumentLibraryError(f"Library shelf not found: {shelf_id}")
                rows = list(
                    conn.execute(
                        "SELECT doc_id AS item_id FROM collection_documents "
                        "WHERE collection_id=? ORDER BY sort_order,doc_id",
                        (shelf_id,),
                    )
                )
                table = "collection_documents"
                id_column = "doc_id"
                order_column = "sort_order"
                extra_where = " AND collection_id=?"
                extra_params = (shelf_id,)

            current_ids = [str(row["item_id"]) for row in rows]
            current_positions = {item_id: index for index, item_id in enumerate(current_ids)}
            missing = [item_id for item_id in requested_ids if item_id not in current_positions]
            if missing:
                raise DocumentLibraryError(f"Library ordering item not found: {missing[0]}")
            occupied_positions = sorted(current_positions[item_id] for item_id in requested_ids)
            next_ids = list(current_ids)
            for position, item_id in zip(occupied_positions, requested_ids, strict=True):
                next_ids[position] = item_id
            for position, item_id in enumerate(next_ids):
                conn.execute(
                    f"UPDATE {table} SET {order_column}=? "
                    f"WHERE {id_column}=?{extra_where}",
                    (position, item_id, *extra_params),
                )
            now = utc_now()
            if item_kind == "shelf":
                for item_id in requested_ids:
                    conn.execute(
                        "UPDATE collections SET updated_by=?,updated_utc=? "
                        "WHERE collection_id=?",
                        (actor, now, item_id),
                    )
            elif item_kind in {"saved_document", "starred_document"}:
                for item_id in requested_ids:
                    conn.execute(
                        "UPDATE library_entries SET updated_by=?,updated_utc=? WHERE doc_id=?",
                        (actor, now, item_id),
                    )
            conn.commit()
            return {
                "ok": True,
                "item_kind": item_kind,
                "shelf_id": shelf_id,
                "ordered_ids": requested_ids,
                "source_modified": False,
                "canonical_events_written": False,
            }
        finally:
            conn.close()
    finally:
        lock.release()


def document_metadata(
    document_id: str,
    *,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Return exact human-facing metadata for one already indexed document ID."""

    document_id = document_id.strip()
    if not document_id:
        raise DocumentLibraryError("document ID is required")
    project_rows = list(projects)
    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    conn = _connect(storage)
    try:
        document_id = _resolve_document_replacement(conn, document_id)
        row = _require_document(conn, document_id)
        result = _document_row(row, conn=conn)
        result.update(
            {
                "physical_path": str(row["physical_path"]),
                "digest_sha256": str(row["digest_sha256"]),
                "previous_digest_sha256": str(row["previous_digest_sha256"]),
                "source_locations": [
                    {
                        "root_id": str(item["root_id"]),
                        "scope_kind": str(item["scope_kind"]),
                        "project_id": str(item["project_id"]),
                        "project_name": str(item["project_name"]),
                        "path": str(Path(str(item["resolved_path"]), str(item["relative_path"]))),
                        "location_availability": str(item["location_availability"]),
                        "admission_state": str(item["admission_state"]),
                        "root_status": str(item["root_status"]),
                    }
                    for item in conn.execute(
                        "SELECT l.root_id,l.relative_path,l.availability AS location_availability,"
                        "l.admission_state,r.scope_kind,r.project_id,r.project_name,"
                        "r.resolved_path,r.status AS root_status FROM document_locations l "
                        "JOIN root_grants r ON r.root_id=l.root_id WHERE l.doc_id=? "
                        "ORDER BY r.scope_kind,r.project_name COLLATE NOCASE,l.relative_path",
                        (document_id,),
                    )
                ],
            }
        )
        return {
            "schema": "agent-mesh.document-metadata.v1",
            "privacy_class": "sensitive_private",
            "document": result,
            "projects": [
                {"project_id": identifier, "project_name": name}
                for identifier, name in _normalized_projects(project_rows).items()
            ],
            "collections": _collection_catalog(conn),
        }
    finally:
        conn.close()


def suggest_document_organization(
    document_id: str,
    *,
    suggested_by: str,
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
    project_ids: Iterable[str] = (),
    tags: Iterable[str] = (),
    reason: str = "",
    authority_root: Path | None = None,
) -> dict[str, Any]:
    """Record an agent suggestion without applying pins or tags."""

    document_id = document_id.strip()
    suggested_by = suggested_by.strip()
    if not document_id or not suggested_by:
        raise DocumentLibraryError("document ID and suggesting agent identity are required")
    project_rows = list(projects)
    known_projects = _normalized_projects(project_rows)
    normalized_project_ids = _normalized_ids(project_ids, field="suggested project pins")
    unknown_projects = [item for item in normalized_project_ids if item not in known_projects]
    if unknown_projects:
        raise DocumentLibraryError(f"registered project not found: {unknown_projects[0]}")
    normalized_tags = _normalized_labels(tags, field="suggested tags")
    reason = reason.strip()
    if len(reason.encode("utf-8")) > 1_000:
        raise DocumentLibraryError("organization suggestion reason is too long")
    if not normalized_project_ids and not normalized_tags:
        raise DocumentLibraryError("an organization suggestion must include a project pin or tag")

    sync_registered_project_roots(project_rows, authority_root=authority_root)
    storage = _ensure_storage(authority_root)
    lock = acquire(storage / ".library-lock")
    try:
        conn = _connect(storage)
        try:
            _require_document(conn, document_id)
            authorized = conn.execute(
                "SELECT 1 FROM document_locations l JOIN root_grants r ON r.root_id=l.root_id "
                "WHERE l.doc_id=? AND l.availability='current' AND r.status='active' "
                "AND r.agent_query_enabled=1 LIMIT 1",
                (document_id,),
            ).fetchone()
            if authorized is None:
                raise DocumentLibraryError(
                    "agent organization suggestions require current agent-query authority"
                )
            pending = int(
                conn.execute(
                    "SELECT COUNT(*) FROM organization_suggestions WHERE status='pending'"
                ).fetchone()[0]
            )
            if pending >= MAX_PENDING_SUGGESTIONS:
                raise DocumentLibraryError("pending organization suggestion limit reached")
            suggestion_id = _new_id("lsug")
            now = utc_now()
            conn.execute(
                "INSERT INTO organization_suggestions(suggestion_id,doc_id,project_ids_json,"
                "tags_json,reason,suggested_by,status,created_utc,resolved_by,resolved_utc) "
                "VALUES (?,?,?,?,?,?,?,?,'','')",
                (
                    suggestion_id,
                    document_id,
                    json.dumps(normalized_project_ids, separators=(",", ":")),
                    json.dumps(normalized_tags, separators=(",", ":")),
                    reason,
                    suggested_by,
                    "pending",
                    now,
                ),
            )
            conn.commit()
            return {
                "ok": True,
                "applied": False,
                "suggestion": _organization_suggestion_row(
                    conn.execute(
                        "SELECT * FROM organization_suggestions WHERE suggestion_id=?",
                        (suggestion_id,),
                    ).fetchone()
                ),
            }
        finally:
            conn.close()
    finally:
        lock.release()


def _scan_queued_directory(
    conn: sqlite3.Connection,
    root: sqlite3.Row,
    queued: sqlite3.Row,
    *,
    root_fd: int,
    root_path: Path,
    home_path: Path,
    generation: int,
    counts: dict[str, int],
    retained_state: dict[str, int],
    queue_state: dict[str, int],
    max_entries: int,
    max_documents: int,
) -> bool:
    relative_dir = str(queued["relative_dir"])
    try:
        directory_fd = _open_beneath_fd(root_fd, relative_dir, directory=True)
    except (DocumentLibraryError, OSError):
        counts["errors"] += 1
        conn.execute(
            "DELETE FROM scan_queue WHERE root_id=? AND relative_dir=?",
            (root["root_id"], relative_dir),
        )
        queue_state["rows"] -= 1
        return True
    try:
        current = os.fstat(directory_fd)
        if (
            int(current.st_dev) != int(queued["dir_device"])
            or int(current.st_ino) != int(queued["dir_inode"])
            or int(current.st_mtime_ns) != int(queued["dir_mtime_ns"])
        ):
            counts["errors"] += 1
            conn.execute(
                "UPDATE scan_queue SET entry_offset=0,dir_device=?,dir_inode=?,dir_mtime_ns=? "
                "WHERE root_id=? AND relative_dir=?",
                (
                    int(current.st_dev),
                    int(current.st_ino),
                    int(current.st_mtime_ns),
                    root["root_id"],
                    relative_dir,
                ),
            )
            return False
        offset = int(queued["entry_offset"])
        next_offset = offset
        has_more = False
        with os.scandir(directory_fd) as entries:
            for index, entry in enumerate(entries):
                if index < offset:
                    continue
                if counts["entries_inspected"] >= max_entries:
                    has_more = True
                    break
                if counts["documents_admitted"] >= max_documents:
                    has_more = True
                    break
                counts["entries_inspected"] += 1
                next_offset = index + 1
                relative = Path(relative_dir, entry.name) if relative_dir else Path(entry.name)
                if len(relative.as_posix().encode("utf-8")) > MAX_RELATIVE_PATH_BYTES:
                    counts["excluded"] += 1
                    continue
                if _excluded_path(
                    root_path / relative,
                    home=home_path,
                    traversal_relative=relative,
                ):
                    counts["excluded"] += 1
                    continue
                try:
                    item_stat = entry.stat(follow_symlinks=False)
                except OSError:
                    counts["errors"] += 1
                    continue
                if stat.S_ISLNK(item_stat.st_mode) or item_stat.st_dev != root["root_device"]:
                    counts["excluded"] += 1
                    continue
                if stat.S_ISDIR(item_stat.st_mode):
                    if queue_state["rows"] >= MAX_SCAN_QUEUE_ROWS:
                        counts["scan_queue_limit"] += 1
                        next_offset = index
                        has_more = True
                        break
                    inserted = conn.execute(
                        "INSERT OR IGNORE INTO scan_queue("
                        "root_id,relative_dir,entry_offset,dir_device,dir_inode,dir_mtime_ns) "
                        "VALUES (?,?,?,?,?,?)",
                        (
                            root["root_id"],
                            relative.as_posix(),
                            0,
                            int(item_stat.st_dev),
                            int(item_stat.st_ino),
                            int(item_stat.st_mtime_ns),
                        ),
                    )
                    if inserted.rowcount:
                        queue_state["rows"] += 1
                    counts["directories_scheduled"] += 1
                    has_more = True
                    break
                if not stat.S_ISREG(item_stat.st_mode) or item_stat.st_nlink != 1:
                    counts["excluded"] += 1
                    continue
                suffix = relative.suffix.casefold()
                if suffix in _EXECUTABLE_OR_CONTAINER_SUFFIXES or item_stat.st_mode & 0o111:
                    counts["excluded"] += 1
                    continue
                if suffix not in SUPPORTED_SUFFIXES:
                    counts["unsupported"] += 1
                    continue
                counts["documents_admitted"] += 1
                try:
                    outcome = _index_file(
                        conn,
                        root,
                        relative,
                        root_fd=root_fd,
                        root_path=root_path,
                        expected_stat=item_stat,
                        generation=generation,
                        retained_state=retained_state,
                    )
                except RootIdentityChanged:
                    raise
                except DocumentRowLimit:
                    counts["document_row_limit"] += 1
                    counts["omitted"] += 1
                    continue
                except (DocumentLibraryError, OSError):
                    counts["errors"] += 1
                    continue
                counts[outcome] = counts.get(outcome, 0) + 1
        if has_more:
            conn.execute(
                "UPDATE scan_queue SET entry_offset=? WHERE root_id=? AND relative_dir=?",
                (next_offset, root["root_id"], relative_dir),
            )
            return False
        conn.execute(
            "DELETE FROM scan_queue WHERE root_id=? AND relative_dir=?",
            (root["root_id"], relative_dir),
        )
        queue_state["rows"] -= 1
        return True
    finally:
        os.close(directory_fd)


def _index_file(
    conn: sqlite3.Connection,
    root: sqlite3.Row,
    relative: Path,
    *,
    root_fd: int,
    root_path: Path,
    expected_stat: os.stat_result,
    generation: int,
    retained_state: dict[str, int],
) -> str:
    suffix = relative.suffix.casefold()
    media_type = SUPPORTED_SUFFIXES.get(suffix, "")
    identity = (int(expected_stat.st_dev), int(expected_stat.st_ino))
    existing_location = conn.execute(
        "SELECT l.*,d.device,d.inode FROM document_locations l "
        "JOIN documents d ON d.doc_id=l.doc_id WHERE l.root_id=? AND l.relative_path=?",
        (root["root_id"], relative.as_posix()),
    ).fetchone()
    existing_identity = conn.execute(
        "SELECT * FROM documents WHERE device=? AND inode=?",
        identity,
    ).fetchone()
    affected_doc_ids = {
        str(row["doc_id"])
        for row in (existing_location, existing_identity)
        if row is not None
    }
    contribution_before = sum(
        _root_document_text_contribution(conn, str(root["root_id"]), doc_id)
        for doc_id in affected_doc_ids
    )
    current_doc_contribution = (
        _root_document_text_contribution(
            conn,
            str(root["root_id"]),
            str(existing_identity["doc_id"]),
        )
        if existing_identity is not None
        else 0
    )
    availability = "unsupported"
    content = ""
    digest = ""
    if not root["index_enabled"]:
        availability = "browse_only"
    elif expected_stat.st_size > MAX_DOCUMENT_BYTES:
        availability = "oversized"
    elif media_type:
        if (
            retained_state["bytes"]
            - current_doc_contribution
            + int(expected_stat.st_size)
            > MAX_ROOT_TEXT_BYTES
        ):
            availability = "text_capacity_omitted"
        else:
            data, final_stat = _read_regular_file(
                root_fd,
                root_path,
                root,
                relative,
                expected_stat=expected_stat,
            )
            digest = hashlib.sha256(data).hexdigest()
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                availability = "unsupported_encoding"
            else:
                availability = "current"
            expected_stat = final_stat

    now = utc_now()
    preserve_indexed_content = False
    if existing_identity is not None and availability != "current":
        preserve_indexed_content = (
            conn.execute(
                "SELECT 1 FROM document_locations l "
                "JOIN root_grants r ON r.root_id=l.root_id "
                "WHERE l.doc_id=? AND l.availability='current' "
                "AND l.admission_state='current' AND r.status='active' LIMIT 1",
                (existing_identity["doc_id"],),
            ).fetchone()
            is not None
        )
    renamed = bool(existing_identity) and str(existing_identity["physical_path"]) != str(
        Path(str(root["resolved_path"]), relative)
    )
    replaced_doc_id = ""
    if existing_location is not None and (
        int(existing_location["device"]), int(existing_location["inode"])
    ) != identity:
        replaced_doc_id = str(existing_location["doc_id"])
        conn.execute(
            "UPDATE document_locations SET availability='replaced' WHERE root_id=? AND relative_path=?",
            (root["root_id"], relative.as_posix()),
        )
        _refresh_document_availability(conn, replaced_doc_id, fallback="replaced")
        existing_location = None
    doc_id = str(existing_identity["doc_id"]) if existing_identity is not None else _new_id("ldoc")
    previous_digest = str(existing_identity["digest_sha256"] or "") if existing_identity else ""
    freshness = "changed" if previous_digest and digest and previous_digest != digest else "current"
    stored_digest = str(existing_identity["digest_sha256"] or "") if preserve_indexed_content else digest
    stored_previous_digest = (
        str(existing_identity["previous_digest_sha256"] or "")
        if preserve_indexed_content
        else previous_digest
        if freshness == "changed"
        else str(existing_identity["previous_digest_sha256"] or "")
        if existing_identity
        else ""
    )
    stored_content = str(existing_identity["content_text"] or "") if preserve_indexed_content else content
    stored_availability = (
        str(existing_identity["availability"] or "current")
        if preserve_indexed_content
        else availability
    )
    stored_freshness = (
        str(existing_identity["freshness_state"] or "current")
        if preserve_indexed_content
        else freshness
    )
    title = relative.stem
    physical_path = str(Path(str(root["resolved_path"]), relative))
    if existing_identity is None:
        if int(conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]) >= MAX_DOCUMENT_ROWS:
            raise DocumentRowLimit("private document metadata row limit reached")
        conn.execute(
            "INSERT INTO documents("
            "doc_id,device,inode,physical_path,title,suffix,media_type,size_bytes,mtime_ns,"
            "digest_sha256,previous_digest_sha256,content_text,availability,freshness_state,"
            "discovered_utc,updated_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                doc_id,
                identity[0],
                identity[1],
                physical_path,
                title,
                suffix,
                media_type,
                int(expected_stat.st_size),
                int(expected_stat.st_mtime_ns),
                stored_digest,
                "",
                stored_content,
                stored_availability,
                stored_freshness,
                now,
                now,
            ),
        )
    else:
        conn.execute(
            "UPDATE documents SET physical_path=?,title=?,suffix=?,media_type=?,size_bytes=?,"
            "mtime_ns=?,previous_digest_sha256=?,digest_sha256=?,content_text=?,availability=?,"
            "freshness_state=?,updated_utc=? WHERE doc_id=?",
            (
                physical_path,
                title,
                suffix,
                media_type,
                int(expected_stat.st_size),
                int(expected_stat.st_mtime_ns),
                stored_previous_digest,
                stored_digest,
                stored_content,
                stored_availability,
                stored_freshness,
                now,
                doc_id,
            ),
        )
    conn.execute(
        "INSERT INTO document_locations("
        "doc_id,root_id,relative_path,seen_generation,availability,admission_state) "
        "VALUES (?,?,?,?,?,?) ON CONFLICT(root_id,relative_path) DO UPDATE SET "
        "doc_id=excluded.doc_id,seen_generation=excluded.seen_generation,"
        "availability=excluded.availability,admission_state=excluded.admission_state",
        (
            doc_id,
            root["root_id"],
            relative.as_posix(),
            generation,
            "current",
            availability,
        ),
    )
    if replaced_doc_id and replaced_doc_id != doc_id:
        old_document = conn.execute(
            "SELECT availability FROM documents WHERE doc_id=?",
            (replaced_doc_id,),
        ).fetchone()
        if old_document is not None and str(old_document["availability"]) == "replaced":
            _rebind_document_private_state(
                conn,
                replaced_doc_id,
                doc_id,
                root_id=str(root["root_id"]),
                relative_path=relative.as_posix(),
                rebound_utc=now,
            )
    affected_doc_ids.add(doc_id)
    contribution_after = sum(
        _root_document_text_contribution(conn, str(root["root_id"]), affected_doc_id)
        for affected_doc_id in affected_doc_ids
    )
    retained_state["bytes"] += contribution_after - contribution_before
    if renamed:
        return "renamed"
    if availability == "oversized":
        return "oversized"
    if availability == "browse_only":
        return "browse_only"
    if availability != "current":
        return "unsupported"
    return "changed" if freshness == "changed" else "indexed"


def _root_document_text_contribution(
    conn: sqlite3.Connection,
    root_id: str,
    doc_id: str,
) -> int:
    row = conn.execute(
        "SELECT length(CAST(d.content_text AS BLOB)) AS content_bytes "
        "FROM documents d WHERE d.doc_id=? AND EXISTS ("
        "SELECT 1 FROM document_locations l WHERE l.doc_id=d.doc_id "
        "AND l.root_id=? AND l.availability='current' "
        "AND l.admission_state='current')",
        (doc_id, root_id),
    ).fetchone()
    return int(row["content_bytes"] or 0) if row is not None else 0


def _finish_generation(conn: sqlite3.Connection, root_id: str, generation: int) -> None:
    stale = [
        str(row["doc_id"])
        for row in conn.execute(
            "SELECT doc_id FROM document_locations WHERE root_id=? AND seen_generation!=? "
            "AND availability='current'",
            (root_id, generation),
        )
    ]
    conn.execute(
        "UPDATE document_locations SET availability='missing' WHERE root_id=? "
        "AND seen_generation!=? AND availability='current'",
        (root_id, generation),
    )
    for doc_id in stale:
        _refresh_document_availability(conn, doc_id, fallback="missing")


def _refresh_document_availability(
    conn: sqlite3.Connection, doc_id: str, *, fallback: str
) -> None:
    current = conn.execute(
        "SELECT l.root_id,l.relative_path,l.admission_state,r.resolved_path "
        "FROM document_locations l "
        "JOIN root_grants r ON r.root_id=l.root_id "
        "WHERE l.doc_id=? AND l.availability='current' AND r.status='active' "
        "ORDER BY r.scope_kind,l.relative_path LIMIT 1",
        (doc_id,),
    ).fetchone()
    if current is None:
        conn.execute(
            "UPDATE documents SET physical_path='',digest_sha256='',previous_digest_sha256='',"
            "content_text='',availability=?,freshness_state=?,updated_utc=? WHERE doc_id=?",
            (fallback, fallback, utc_now(), doc_id),
        )
        return
    physical_path = str(Path(str(current["resolved_path"]), str(current["relative_path"])))
    indexed = conn.execute(
        "SELECT 1 FROM document_locations l "
        "JOIN root_grants r ON r.root_id=l.root_id "
        "WHERE l.doc_id=? AND l.availability='current' "
        "AND l.admission_state='current' AND r.status='active' LIMIT 1",
        (doc_id,),
    ).fetchone()
    if indexed is not None:
        conn.execute(
            "UPDATE documents SET physical_path=?,updated_utc=? WHERE doc_id=?",
            (physical_path, utc_now(), doc_id),
        )
        return
    conn.execute(
        "UPDATE documents SET physical_path=?,digest_sha256='',previous_digest_sha256='',"
        "content_text='',availability=?,freshness_state=?,updated_utc=? WHERE doc_id=?",
        (
            physical_path,
            str(current["admission_state"] or fallback),
            str(current["admission_state"] or fallback),
            utc_now(),
            doc_id,
        ),
    )


def _rebind_document_private_state(
    conn: sqlite3.Connection,
    old_doc_id: str,
    new_doc_id: str,
    *,
    root_id: str,
    relative_path: str,
    rebound_utc: str,
) -> None:
    """Follow a verified same-path replacement without changing either source file."""

    if old_doc_id == new_doc_id:
        return
    old_entry = conn.execute(
        "SELECT * FROM library_entries WHERE doc_id=?",
        (old_doc_id,),
    ).fetchone()
    new_entry = conn.execute(
        "SELECT * FROM library_entries WHERE doc_id=?",
        (new_doc_id,),
    ).fetchone()
    if old_entry is not None:
        if new_entry is None:
            conn.execute(
                "INSERT INTO library_entries("
                "doc_id,saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
                "last_opened_utc,updated_by,updated_utc,sort_order,star_sort_order) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    new_doc_id,
                    int(old_entry["saved"]),
                    int(old_entry["starred"]),
                    str(old_entry["display_title"]),
                    str(old_entry["saved_by"]),
                    str(old_entry["saved_utc"]),
                    str(old_entry["last_opened_by"]),
                    str(old_entry["last_opened_utc"]),
                    str(old_entry["updated_by"]),
                    str(old_entry["updated_utc"]),
                    int(old_entry["sort_order"]),
                    int(old_entry["star_sort_order"]),
                ),
            )
        else:
            old_recent = str(old_entry["last_opened_utc"])
            new_recent = str(new_entry["last_opened_utc"])
            recent_from_old = old_recent > new_recent
            conn.execute(
                "UPDATE library_entries SET saved=?,starred=?,display_title=?,"
                "saved_by=?,saved_utc=?,last_opened_by=?,last_opened_utc=?,"
                "updated_by=?,updated_utc=?,sort_order=?,star_sort_order=? WHERE doc_id=?",
                (
                    int(bool(old_entry["saved"]) or bool(new_entry["saved"])),
                    int(bool(old_entry["starred"]) or bool(new_entry["starred"])),
                    str(new_entry["display_title"] or old_entry["display_title"]),
                    str(new_entry["saved_by"] or old_entry["saved_by"]),
                    str(new_entry["saved_utc"] or old_entry["saved_utc"]),
                    str(
                        old_entry["last_opened_by"]
                        if recent_from_old
                        else new_entry["last_opened_by"]
                    ),
                    max(old_recent, new_recent),
                    str(new_entry["updated_by"] or old_entry["updated_by"]),
                    max(
                        str(old_entry["updated_utc"]),
                        str(new_entry["updated_utc"]),
                    ),
                    min(int(old_entry["sort_order"]), int(new_entry["sort_order"])),
                    min(
                        int(old_entry["star_sort_order"]),
                        int(new_entry["star_sort_order"]),
                    ),
                    new_doc_id,
                ),
            )
        conn.execute("DELETE FROM library_entries WHERE doc_id=?", (old_doc_id,))

    conn.execute(
        "INSERT OR IGNORE INTO document_project_pins(doc_id,project_id,project_name,is_primary) "
        "SELECT ?,project_id,project_name,is_primary FROM document_project_pins WHERE doc_id=?",
        (new_doc_id, old_doc_id),
    )
    conn.execute("DELETE FROM document_project_pins WHERE doc_id=?", (old_doc_id,))
    conn.execute(
        "INSERT OR IGNORE INTO document_tags(doc_id,tag_key,tag_name) "
        "SELECT ?,tag_key,tag_name FROM document_tags WHERE doc_id=?",
        (new_doc_id, old_doc_id),
    )
    conn.execute("DELETE FROM document_tags WHERE doc_id=?", (old_doc_id,))
    old_memberships = list(
        conn.execute(
            "SELECT collection_id,sort_order FROM collection_documents WHERE doc_id=?",
            (old_doc_id,),
        )
    )
    for membership in old_memberships:
        collection_id = str(membership["collection_id"])
        old_order = int(membership["sort_order"])
        conn.execute(
            "INSERT OR IGNORE INTO collection_documents(collection_id,doc_id,sort_order) "
            "VALUES (?,?,?)",
            (collection_id, new_doc_id, old_order),
        )
        conn.execute(
            "UPDATE collection_documents SET sort_order=MIN(sort_order,?) "
            "WHERE collection_id=? AND doc_id=?",
            (old_order, collection_id, new_doc_id),
        )
    conn.execute("DELETE FROM collection_documents WHERE doc_id=?", (old_doc_id,))
    old_organization = conn.execute(
        "SELECT updated_by,updated_utc FROM document_organization WHERE doc_id=?",
        (old_doc_id,),
    ).fetchone()
    if old_organization is not None:
        conn.execute(
            "INSERT INTO document_organization(doc_id,updated_by,updated_utc) VALUES (?,?,?) "
            "ON CONFLICT(doc_id) DO UPDATE SET "
            "updated_by=CASE WHEN excluded.updated_utc>document_organization.updated_utc "
            "THEN excluded.updated_by ELSE document_organization.updated_by END,"
            "updated_utc=MAX(document_organization.updated_utc,excluded.updated_utc)",
            (
                new_doc_id,
                str(old_organization["updated_by"]),
                str(old_organization["updated_utc"]),
            ),
        )
        conn.execute("DELETE FROM document_organization WHERE doc_id=?", (old_doc_id,))
    conn.execute(
        "UPDATE organization_suggestions SET doc_id=? WHERE doc_id=?",
        (new_doc_id, old_doc_id),
    )
    conn.execute(
        "INSERT INTO document_replacements("
        "old_doc_id,new_doc_id,root_id,relative_path,rebound_utc) VALUES (?,?,?,?,?) "
        "ON CONFLICT(old_doc_id) DO UPDATE SET new_doc_id=excluded.new_doc_id,"
        "root_id=excluded.root_id,relative_path=excluded.relative_path,"
        "rebound_utc=excluded.rebound_utc",
        (old_doc_id, new_doc_id, root_id, relative_path, rebound_utc),
    )


def _repair_replaced_document_aliases(conn: sqlite3.Connection) -> int:
    """Repair bounded legacy replacements only when one authorized candidate exists."""

    repaired = 0
    old_documents = list(
        conn.execute(
            "SELECT d.doc_id,d.title,d.suffix FROM documents d "
            "WHERE d.availability='replaced' AND NOT EXISTS ("
            "SELECT 1 FROM document_replacements x WHERE x.old_doc_id=d.doc_id) "
            "ORDER BY d.updated_utc DESC,d.doc_id LIMIT 500"
        )
    )
    for old_document in old_documents:
        candidate_rows = list(
            conn.execute(
                "SELECT d.doc_id,l.root_id,l.relative_path FROM documents d "
                "JOIN document_locations l ON l.doc_id=d.doc_id "
                "JOIN root_grants r ON r.root_id=l.root_id "
                "WHERE d.doc_id!=? AND d.title=? AND d.suffix=? "
                "AND l.availability='current' AND r.status='active' "
                "AND r.browse_enabled=1 ORDER BY d.updated_utc DESC,d.doc_id LIMIT 16",
                (
                    str(old_document["doc_id"]),
                    str(old_document["title"]),
                    str(old_document["suffix"]),
                ),
            )
        )
        candidates_by_document: dict[str, sqlite3.Row] = {}
        for candidate in candidate_rows:
            candidates_by_document.setdefault(str(candidate["doc_id"]), candidate)
        candidates = list(candidates_by_document.values())
        if len(candidates) != 1:
            continue
        candidate = candidates[0]
        _rebind_document_private_state(
            conn,
            str(old_document["doc_id"]),
            str(candidate["doc_id"]),
            root_id=str(candidate["root_id"]),
            relative_path=str(candidate["relative_path"]),
            rebound_utc=utc_now(),
        )
        repaired += 1
    return repaired


def _resolve_document_replacement(conn: sqlite3.Connection, document_id: str) -> str:
    resolved = document_id
    seen: set[str] = set()
    for _ in range(16):
        if resolved in seen:
            raise DocumentLibraryError("Document replacement chain contains a cycle")
        seen.add(resolved)
        row = conn.execute(
            "SELECT new_doc_id FROM document_replacements WHERE old_doc_id=?",
            (resolved,),
        ).fetchone()
        if row is None:
            return resolved
        resolved = str(row["new_doc_id"])
    raise DocumentLibraryError("Document replacement chain exceeds its bound")


def _invalidate_root_locations(
    conn: sqlite3.Connection,
    root: sqlite3.Row,
    *,
    fallback: str,
) -> None:
    root_id = str(root["root_id"])
    doc_ids = [
        str(row["doc_id"])
        for row in conn.execute(
            "SELECT DISTINCT doc_id FROM document_locations WHERE root_id=?",
            (root_id,),
        )
    ]
    conn.execute(
        "UPDATE document_locations SET availability=? WHERE root_id=?",
        (fallback, root_id),
    )
    for doc_id in doc_ids:
        _refresh_document_availability(conn, doc_id, fallback=fallback)


def _mark_root_unavailable(
    conn: sqlite3.Connection, root: sqlite3.Row, reason: str
) -> dict[str, Any]:
    _invalidate_root_locations(conn, root, fallback="unavailable")
    conn.execute(
        "UPDATE root_grants SET status='unavailable',scan_state='unavailable',last_error=?,"
        "updated_by='filesystem_scan',updated_utc=? WHERE root_id=?",
        (reason[:1000], utc_now(), root["root_id"]),
    )
    conn.execute("DELETE FROM scan_queue WHERE root_id=?", (root["root_id"],))
    conn.commit()
    current = _require_root(conn, str(root["root_id"]))
    return {
        "ok": False,
        "complete": False,
        "root": _root_row(current),
        "counts": {},
        "remaining_directories": 0,
        "truncated_by": ["unavailable_root"],
    }


def _revoke_root_row(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    reason: str,
    actor: str,
) -> None:
    root_id = str(row["root_id"])
    doc_ids = [
        str(item["doc_id"])
        for item in conn.execute("SELECT doc_id FROM document_locations WHERE root_id=?", (root_id,))
    ]
    conn.execute(
        "UPDATE root_grants SET browse_enabled=0,index_enabled=0,agent_query_enabled=0,"
        "status='revoked',authority_revision=authority_revision+1,scan_state='revoked',"
        "last_error=?,updated_by=?,updated_utc=? WHERE root_id=?",
        (reason, actor, utc_now(), root_id),
    )
    conn.execute("DELETE FROM scan_queue WHERE root_id=?", (root_id,))
    conn.execute(
        "UPDATE document_locations SET availability='revoked' WHERE root_id=?",
        (root_id,),
    )
    for doc_id in doc_ids:
        _refresh_document_availability(conn, doc_id, fallback="revoked")


def _read_regular_file(
    root_fd: int,
    root_path: Path,
    root: sqlite3.Row,
    relative: Path,
    *,
    expected_stat: os.stat_result,
) -> tuple[bytes, os.stat_result]:
    _verify_root_binding(root_path, root_fd, root)
    file_fd = _open_beneath_fd(root_fd, relative.as_posix(), directory=False)
    try:
        before = os.fstat(file_fd)
        _verify_file_stat(before, expected_stat)
        if before.st_size > MAX_DOCUMENT_BYTES:
            raise DocumentLibraryError("document exceeds the content-size bound")
        chunks: list[bytes] = []
        remaining = MAX_DOCUMENT_BYTES + 1
        while remaining:
            chunk = os.read(file_fd, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = os.fstat(file_fd)
        _verify_file_stat(after, before)
        if len(data) != after.st_size or len(data) > MAX_DOCUMENT_BYTES:
            raise DocumentLibraryError("document changed or exceeded its bound during read")
        _verify_root_binding(root_path, root_fd, root)
        return data, after
    finally:
        os.close(file_fd)


def _verify_file_stat(current: os.stat_result, expected: os.stat_result) -> None:
    if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
        raise DocumentLibraryError("document is not an unambiguous regular file")
    facts = (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
    expected_facts = (expected.st_dev, expected.st_ino, expected.st_size, expected.st_mtime_ns)
    if facts != expected_facts:
        raise DocumentLibraryError("document identity changed during access")


def _open_root_directory(root: Path) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    return os.open(root, os.O_RDONLY | directory_flag | nofollow)


def _open_beneath_fd(root_fd: int, relative: str, *, directory: bool) -> int:
    relative_path = Path(relative) if relative else Path()
    if relative_path.is_absolute() or any(part in {"", ".", ".."} for part in relative_path.parts):
        raise DocumentLibraryError("document path escaped its authorized root")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    current_fd = os.dup(root_fd)
    parts = relative_path.parts
    if not parts:
        if directory:
            return current_fd
        os.close(current_fd)
        raise DocumentLibraryError("document path is empty")
    try:
        parent_prefix = "/"  # Lexical root is the held root_fd.
        for index, part in enumerate(parts):
            final = index == len(parts) - 1
            flags = os.O_RDONLY | nofollow
            if not final or directory:
                flags |= directory_flag
            else:
                flags |= getattr(os, "O_NONBLOCK", 0)
            name, parent_prefix = _selected_child(parent_prefix, part)
            next_fd = os.open(name, flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except Exception:
        os.close(current_fd)
        raise


def _verify_root_binding(root_path: Path, root_fd: int, root: sqlite3.Row) -> None:
    try:
        path_stat = _reject_symlink_components(root_path)
        pinned_stat = os.fstat(root_fd)
    except (DocumentLibraryError, OSError) as exc:
        raise RootIdentityChanged(f"authorized root identity changed: {exc}") from exc
    expected = (int(root["root_device"]), int(root["root_inode"]))
    path_identity = (int(path_stat.st_dev), int(path_stat.st_ino))
    pinned_identity = (int(pinned_stat.st_dev), int(pinned_stat.st_ino))
    if (
        not stat.S_ISDIR(path_stat.st_mode)
        or not stat.S_ISDIR(pinned_stat.st_mode)
        or path_identity != expected
        or pinned_identity != expected
    ):
        raise RootIdentityChanged(
            "authorized root identity changed; explicit reauthorization is required"
        )


def _excluded_path(
    path: Path,
    *,
    home: Path,
    traversal_relative: Path | None = None,
) -> bool:
    parts = (traversal_relative or path).parts
    if any(part.startswith(".") or part in _SENSITIVE_COMPONENTS for part in parts):
        return True
    try:
        relative_to_home = path.relative_to(home)
    except ValueError:
        return False
    lowered = tuple(part.casefold() for part in relative_to_home.parts)
    return any(
        len(lowered) >= len(prefix)

        and lowered[: len(prefix)] == tuple(part.casefold() for part in prefix)
        for prefix in _SENSITIVE_PREFIXES
    )


def _sensitive_root_path(path: Path, *, home: Path) -> bool:
    return _excluded_path(path, home=home)


def _raise_document_path_error(exc: OSError) -> None:
    if isinstance(exc, FileNotFoundError):
        raise DocumentLibraryError("The selected document does not exist at this path") from exc
    if isinstance(exc, PermissionError):
        raise DocumentLibraryError("The selected document cannot be accessed: permission denied") from exc
    raise DocumentLibraryError(f"The selected document path is unavailable: {exc}") from exc


def _reject_symlink_components(
    path: Path, *, document_path: bool = False,
) -> os.stat_result:
    """Inspect exact local metadata with no ancestor lookup through a symlink."""
    current = Path(path.anchor)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    directory = getattr(os, "O_DIRECTORY", None)
    if nofollow is None or directory is None or path.anchor not in {"/", "//"}:
        raise DocumentLibraryError("Safe local Library access is unavailable on this platform")
    # Prefer traversal without directory listing access. The read-only
    # fallback is for platforms that expose neither search descriptor.
    search = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY))
    flags = search | directory | nofollow
    parent_fd = None
    try:
        parent_fd = os.open("/", flags)
        item_stat = os.fstat(parent_fd)
        parts = path.parts[1:]
        parent_prefix = "/"
        for index, part in enumerate(parts):
            name, parent_prefix = _selected_child(parent_prefix, part)
            current /= name
            item_stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISLNK(item_stat.st_mode):
                if document_path:
                    raise DocumentLibraryError(
                        f"The selected document path contains a symbolic link: {current}"
                    )
                raise DocumentLibraryError(f"Library roots cannot contain symbolic links: {current}")
            if index < len(parts) - 1:
                child_fd = os.open(name, flags, dir_fd=parent_fd)
                previous_fd = parent_fd
                parent_fd = child_fd
                os.close(previous_fd)
                opened = os.fstat(child_fd)
                if (item_stat.st_dev, item_stat.st_ino) != (opened.st_dev, opened.st_ino):
                    raise OSError("Local path changed during inspection")
        return item_stat
    except OSError as exc:
        if document_path:
            _raise_document_path_error(exc)
        raise DocumentLibraryError(f"Library root is unavailable: {exc}") from exc
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def _ensure_storage(authority_root: Path | None) -> Path:
    storage = document_library_root(authority_root)
    parent = storage.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if parent.is_symlink():
        raise DocumentLibraryError("Workbench authority root cannot be a symbolic link")
    storage.mkdir(mode=0o700, exist_ok=True)
    if storage.is_symlink() or not storage.is_dir():
        raise DocumentLibraryError("Document Library storage must be a private directory")
    os.chmod(parent, 0o700)
    os.chmod(storage, 0o700)
    return storage


def _connect(storage: Path) -> sqlite3.Connection:
    path = storage / "library.sqlite3"
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS root_grants (
          root_id TEXT PRIMARY KEY,
          scope_kind TEXT NOT NULL,
          resolved_path TEXT NOT NULL,
          project_id TEXT NOT NULL,
          project_name TEXT NOT NULL,
          browse_enabled INTEGER NOT NULL,
          index_enabled INTEGER NOT NULL,
          agent_query_enabled INTEGER NOT NULL,
          status TEXT NOT NULL,
          authority_revision INTEGER NOT NULL,
          root_device INTEGER NOT NULL,
          root_inode INTEGER NOT NULL,
          created_by TEXT NOT NULL,
          updated_by TEXT NOT NULL,
          created_utc TEXT NOT NULL,
          updated_utc TEXT NOT NULL,
          scan_state TEXT NOT NULL,
          scan_generation INTEGER NOT NULL,
          last_refresh_utc TEXT NOT NULL,
          last_error TEXT NOT NULL,
          last_counts_json TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS uq_library_project_root
          ON root_grants(project_id) WHERE scope_kind='project';
        -- Discovery evidence only, never document-view authority.
        CREATE TABLE IF NOT EXISTS library_generation_coverage (
          root_id TEXT NOT NULL PRIMARY KEY REFERENCES root_grants(root_id) ON DELETE CASCADE,
          root_device INTEGER NOT NULL,
          root_inode INTEGER NOT NULL,
          authority_revision INTEGER NOT NULL,
          scan_generation INTEGER NOT NULL,
          unknown INTEGER NOT NULL CHECK (unknown IN (0,1)),
          sealed INTEGER NOT NULL CHECK (sealed IN (0,1))
        );
        -- The pinned predecessor publishes last_counts_json on every committed
        -- page, but cannot renew coverage. Its page must remain unknown even
        -- if a successor later resumes with a clean page.
        CREATE TRIGGER IF NOT EXISTS library_generation_coverage_unwitnessed_page
          AFTER UPDATE OF last_counts_json ON root_grants
          BEGIN
            UPDATE library_generation_coverage SET unknown=1
            WHERE root_id=NEW.root_id AND root_device=NEW.root_device
              AND root_inode=NEW.root_inode AND authority_revision=NEW.authority_revision
              AND scan_generation=NEW.scan_generation AND unknown=0;
          END;
        CREATE TABLE IF NOT EXISTS documents (
          doc_id TEXT PRIMARY KEY,
          device INTEGER NOT NULL,
          inode INTEGER NOT NULL,
          physical_path TEXT NOT NULL,
          title TEXT NOT NULL,
          suffix TEXT NOT NULL,
          media_type TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          mtime_ns INTEGER NOT NULL,
          digest_sha256 TEXT NOT NULL,
          previous_digest_sha256 TEXT NOT NULL,
          content_text TEXT NOT NULL,
          availability TEXT NOT NULL,
          freshness_state TEXT NOT NULL,
          discovered_utc TEXT NOT NULL,
          updated_utc TEXT NOT NULL,
          UNIQUE(device,inode)
        );
        CREATE TABLE IF NOT EXISTS document_locations (
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          root_id TEXT NOT NULL REFERENCES root_grants(root_id),
          relative_path TEXT NOT NULL,
          seen_generation INTEGER NOT NULL,
          availability TEXT NOT NULL,
          admission_state TEXT NOT NULL,
          PRIMARY KEY(root_id,relative_path)
        );
        CREATE INDEX IF NOT EXISTS idx_library_locations_doc ON document_locations(doc_id);
        CREATE TABLE IF NOT EXISTS document_replacements (
          old_doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id),
          new_doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          root_id TEXT NOT NULL,
          relative_path TEXT NOT NULL,
          rebound_utc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_library_replacements_new
          ON document_replacements(new_doc_id,old_doc_id);
        CREATE TABLE IF NOT EXISTS document_project_pins (
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          project_id TEXT NOT NULL,
          project_name TEXT NOT NULL,
          is_primary INTEGER NOT NULL,
          PRIMARY KEY(doc_id,project_id)
        );
        CREATE INDEX IF NOT EXISTS idx_library_project_pins_project
          ON document_project_pins(project_id,doc_id);
        CREATE TABLE IF NOT EXISTS document_tags (
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          tag_key TEXT NOT NULL,
          tag_name TEXT NOT NULL,
          PRIMARY KEY(doc_id,tag_key)
        );
        CREATE INDEX IF NOT EXISTS idx_library_document_tags_tag
          ON document_tags(tag_key,doc_id);
        CREATE TABLE IF NOT EXISTS collections (
          collection_id TEXT PRIMARY KEY,
          name_key TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL,
          created_by TEXT NOT NULL,
          updated_by TEXT NOT NULL,
          created_utc TEXT NOT NULL,
          updated_utc TEXT NOT NULL,
          sort_order INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS collection_documents (
          collection_id TEXT NOT NULL REFERENCES collections(collection_id),
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          sort_order INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(collection_id,doc_id)
        );
        CREATE INDEX IF NOT EXISTS idx_library_collection_documents_doc
          ON collection_documents(doc_id,collection_id);
        CREATE TABLE IF NOT EXISTS document_organization (
          doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id),
          updated_by TEXT NOT NULL,
          updated_utc TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS library_entries (
          doc_id TEXT PRIMARY KEY REFERENCES documents(doc_id),
          saved INTEGER NOT NULL,
          starred INTEGER NOT NULL,
          display_title TEXT NOT NULL,
          saved_by TEXT NOT NULL,
          saved_utc TEXT NOT NULL,
          last_opened_by TEXT NOT NULL,
          last_opened_utc TEXT NOT NULL,
          updated_by TEXT NOT NULL,
          updated_utc TEXT NOT NULL,
          sort_order INTEGER NOT NULL DEFAULT 0,
          star_sort_order INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_library_entries_saved
          ON library_entries(saved,updated_utc,doc_id);
        CREATE INDEX IF NOT EXISTS idx_library_entries_recent
          ON library_entries(last_opened_utc,doc_id);
        CREATE TABLE IF NOT EXISTS organization_suggestions (
          suggestion_id TEXT PRIMARY KEY,
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          project_ids_json TEXT NOT NULL,
          tags_json TEXT NOT NULL,
          reason TEXT NOT NULL,
          suggested_by TEXT NOT NULL,
          status TEXT NOT NULL,
          created_utc TEXT NOT NULL,
          resolved_by TEXT NOT NULL,
          resolved_utc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_library_suggestions_doc_status
          ON organization_suggestions(doc_id,status,created_utc);
        CREATE TABLE IF NOT EXISTS scan_queue (
          root_id TEXT NOT NULL REFERENCES root_grants(root_id),
          relative_dir TEXT NOT NULL,
          entry_offset INTEGER NOT NULL,
          dir_device INTEGER NOT NULL,
          dir_inode INTEGER NOT NULL,
          dir_mtime_ns INTEGER NOT NULL,
          PRIMARY KEY(root_id,relative_dir)
        );
        CREATE TABLE IF NOT EXISTS review_boundaries (
          boundary_kind TEXT NOT NULL,
          boundary_key TEXT NOT NULL,
          value_json TEXT NOT NULL,
          value_sha256 TEXT NOT NULL,
          revision INTEGER NOT NULL,
          updated_utc TEXT NOT NULL,
          PRIMARY KEY(boundary_kind,boundary_key)
        );
        CREATE TABLE IF NOT EXISTS document_evidence (
          doc_id TEXT NOT NULL REFERENCES documents(doc_id),
          project_id TEXT NOT NULL,
          value_json TEXT NOT NULL,
          value_sha256 TEXT NOT NULL,
          PRIMARY KEY(doc_id,project_id)
        );
        """
    )
    columns = {str(row[1]) for row in conn.execute("PRAGMA table_info(root_grants)")}
    if "updated_by" not in columns:
        conn.execute(
            "ALTER TABLE root_grants ADD COLUMN updated_by TEXT NOT NULL DEFAULT ''"
        )
    location_columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(document_locations)")
    }
    if "admission_state" not in location_columns:
        conn.execute(
            "ALTER TABLE document_locations ADD COLUMN admission_state TEXT NOT NULL "
            "DEFAULT 'unsupported'"
        )
        conn.execute(
            "UPDATE document_locations SET admission_state=("
            "SELECT d.availability FROM documents d WHERE d.doc_id=document_locations.doc_id"
            ")"
        )
    collection_columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(collections)")
    }
    if "sort_order" not in collection_columns:
        conn.execute(
            "ALTER TABLE collections ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0"
        )
        for position, row in enumerate(
            conn.execute(
                "SELECT collection_id FROM collections "
                "ORDER BY name COLLATE NOCASE,collection_id"
            )
        ):
            conn.execute(
                "UPDATE collections SET sort_order=? WHERE collection_id=?",
                (position, str(row["collection_id"])),
            )
    membership_columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(collection_documents)")
    }
    if "sort_order" not in membership_columns:
        conn.execute(
            "ALTER TABLE collection_documents ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0"
        )
        membership_rows = list(
            conn.execute(
                "SELECT collection_id,doc_id FROM collection_documents "
                "ORDER BY collection_id,doc_id"
            )
        )
        membership_positions: dict[str, int] = {}
        for row in membership_rows:
            collection_id = str(row["collection_id"])
            position = membership_positions.get(collection_id, 0)
            conn.execute(
                "UPDATE collection_documents SET sort_order=? "
                "WHERE collection_id=? AND doc_id=?",
                (position, collection_id, str(row["doc_id"])),
            )
            membership_positions[collection_id] = position + 1
    entry_columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(library_entries)")
    }
    if "sort_order" not in entry_columns:
        conn.execute(
            "ALTER TABLE library_entries ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0"
        )
        for position, row in enumerate(
            conn.execute(
                "SELECT doc_id FROM library_entries WHERE saved=1 "
                "ORDER BY updated_utc,doc_id"
            )
        ):
            conn.execute(
                "UPDATE library_entries SET sort_order=? WHERE doc_id=?",
                (position, str(row["doc_id"])),
            )
    if "star_sort_order" not in entry_columns:
        conn.execute(
            "ALTER TABLE library_entries ADD COLUMN star_sort_order "
            "INTEGER NOT NULL DEFAULT 0"
        )
        for position, row in enumerate(
            conn.execute(
                "SELECT doc_id FROM library_entries WHERE starred=1 "
                "ORDER BY updated_utc,doc_id"
            )
        ):
            conn.execute(
                "UPDATE library_entries SET star_sort_order=? WHERE doc_id=?",
                (position, str(row["doc_id"])),
            )
    conn.execute(
        "INSERT OR IGNORE INTO library_entries("
        "doc_id,saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
        "last_opened_utc,updated_by,updated_utc,sort_order) "
        "SELECT doc_id,1,0,'',updated_by,updated_utc,'','',updated_by,updated_utc,"
        "rowid FROM document_organization"
    )
    conn.commit()
    os.chmod(path, 0o600)
    return conn


def _require_root(conn: sqlite3.Connection, root_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM root_grants WHERE root_id=?", (root_id.strip(),)).fetchone()
    if row is None:
        raise DocumentLibraryError(f"Library root not found: {root_id}")
    return row


def _require_document(conn: sqlite3.Connection, document_id: str) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM documents WHERE doc_id=?",
        (document_id.strip(),),
    ).fetchone()
    if row is None:
        raise DocumentLibraryError(f"Library document not found: {document_id}")
    return row


def _root_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "root_id": str(row["root_id"]),
        "scope_kind": str(row["scope_kind"]),
        "resolved_path": str(row["resolved_path"]),
        "project_id": str(row["project_id"]),
        "project_name": str(row["project_name"]),
        "browse_enabled": bool(row["browse_enabled"]),
        "index_enabled": bool(row["index_enabled"]),
        "agent_query_enabled": bool(row["agent_query_enabled"]),
        "status": str(row["status"]),
        "authority_revision": int(row["authority_revision"]),
        "scan_state": str(row["scan_state"]),
        "last_refresh_utc": str(row["last_refresh_utc"]),
        "last_error": str(row["last_error"]),
        "last_counts": json.loads(str(row["last_counts_json"] or "{}")),
        "created_by": str(row["created_by"]),
        "updated_by": str(row["updated_by"]),
        "created_utc": str(row["created_utc"]),
        "updated_utc": str(row["updated_utc"]),
    }


def _document_row(
    row: sqlite3.Row,
    *,
    conn: sqlite3.Connection | None = None,
    selected_project_id: str = "",
) -> dict[str, Any]:
    result = {
        "document_id": str(row["doc_id"]),
        "title": str(row["title"]),
        "suffix": str(row["suffix"]),
        "media_type": str(row["media_type"]),
        "size_bytes": int(row["size_bytes"]),
        "availability": str(row["availability"]),
        "freshness_state": str(row["freshness_state"]),
        "discovered_utc": str(row["discovered_utc"]),
        "updated_utc": str(row["updated_utc"]),
    }
    if conn is None:
        return result
    document_id = str(row["doc_id"])
    pins = [
        {
            "project_id": str(item["project_id"]),
            "project_name": str(item["project_name"]),
            "is_primary": bool(item["is_primary"]),
            "resolved": bool(item["resolved"]),
        }
        for item in conn.execute(
            "SELECT p.project_id,p.project_name,p.is_primary,EXISTS("
            "SELECT 1 FROM root_grants r WHERE r.scope_kind='project' "
            "AND r.project_id=p.project_id AND r.status!='revoked') AS resolved "
            "FROM document_project_pins p "
            "WHERE doc_id=? ORDER BY is_primary DESC,project_name COLLATE NOCASE,project_id",
            (document_id,),
        )
    ]
    source_projects = [
        {
            "project_id": str(item["project_id"]),
            "project_name": str(item["project_name"]),
            "root_status": str(item["status"]),
        }
        for item in conn.execute(
            "SELECT DISTINCT r.project_id,r.project_name,r.status FROM document_locations l "
            "JOIN root_grants r ON r.root_id=l.root_id WHERE l.doc_id=? "
            "AND r.scope_kind='project' ORDER BY r.project_name COLLATE NOCASE,r.project_id",
            (document_id,),
        )
    ]
    result.update(
        {
            "project_pins": pins,
            "primary_project_id": next(
                (item["project_id"] for item in pins if item["is_primary"]),
                "",
            ),
            "source_projects": source_projects,
            "tags": [
                str(item["tag_name"])
                for item in conn.execute(
                    "SELECT tag_name FROM document_tags WHERE doc_id=? "
                    "ORDER BY tag_name COLLATE NOCASE,tag_key",
                    (document_id,),
                )
            ],
            "collections": [
                {
                    "collection_id": str(item["collection_id"]),
                    "name": str(item["name"]),
                    "sort_order": int(item["sort_order"]),
                }
                for item in conn.execute(
                    "SELECT c.collection_id,c.name,cd.sort_order "
                    "FROM collection_documents cd "
                    "JOIN collections c ON c.collection_id=cd.collection_id "
                    "WHERE cd.doc_id=? "
                    "ORDER BY c.sort_order,c.name COLLATE NOCASE,c.collection_id",
                    (document_id,),
                )
            ],
            "pending_suggestions": [
                _organization_suggestion_row(item)
                for item in conn.execute(
                    "SELECT * FROM organization_suggestions WHERE doc_id=? AND status='pending' "
                    "ORDER BY created_utc,suggestion_id LIMIT ?",
                    (document_id, MAX_ORGANIZATION_VALUES),
                )
            ],
            "organization": _document_organization_row(conn, document_id),
            "library_entry": _library_entry_row(conn, document_id),
        }
    )
    if selected_project_id:
        result["project_view_reason"] = (
            "pinned"
            if any(item["project_id"] == selected_project_id for item in pins)
            else "source"
        )
    return result


def _library_entry_row(
    conn: sqlite3.Connection,
    document_id: str,
) -> dict[str, Any]:
    row = conn.execute(
        "SELECT saved,starred,display_title,saved_by,saved_utc,last_opened_by,"
        "last_opened_utc,updated_by,updated_utc,sort_order,star_sort_order "
        "FROM library_entries WHERE doc_id=?",
        (document_id,),
    ).fetchone()
    if row is None:
        return {
            "saved": False,
            "starred": False,
            "display_title": "",
            "saved_by": "",
            "saved_utc": "",
            "last_opened_by": "",
            "last_opened_utc": "",
            "updated_by": "",
            "updated_utc": "",
            "sort_order": 0,
            "star_sort_order": 0,
        }
    return {
        "saved": bool(row["saved"]),
        "starred": bool(row["starred"]),
        "display_title": str(row["display_title"]),
        "saved_by": str(row["saved_by"]),
        "saved_utc": str(row["saved_utc"]),
        "last_opened_by": str(row["last_opened_by"]),
        "last_opened_utc": str(row["last_opened_utc"]),
        "updated_by": str(row["updated_by"]),
        "updated_utc": str(row["updated_utc"]),
        "sort_order": int(row["sort_order"]),
        "star_sort_order": int(row["star_sort_order"]),
    }


def _document_organization_row(
    conn: sqlite3.Connection,
    document_id: str,
) -> dict[str, str]:
    row = conn.execute(
        "SELECT updated_by,updated_utc FROM document_organization WHERE doc_id=?",
        (document_id,),
    ).fetchone()
    return {
        "updated_by": str(row["updated_by"]) if row is not None else "",
        "updated_utc": str(row["updated_utc"]) if row is not None else "",
    }


def _organization_suggestion_row(row: sqlite3.Row | None) -> dict[str, Any]:
    if row is None:
        raise DocumentLibraryError("organization suggestion was not stored")
    return {
        "suggestion_id": str(row["suggestion_id"]),
        "document_id": str(row["doc_id"]),
        "project_ids": list(json.loads(str(row["project_ids_json"]))),
        "tags": list(json.loads(str(row["tags_json"]))),
        "reason": str(row["reason"]),
        "suggested_by": str(row["suggested_by"]),
        "status": str(row["status"]),
        "created_utc": str(row["created_utc"]),
        "resolved_by": str(row["resolved_by"]),
        "resolved_utc": str(row["resolved_utc"]),
    }


def _next_sort_order(
    conn: sqlite3.Connection,
    table: str,
    *,
    column: str = "sort_order",
    where: str = "",
    params: tuple[Any, ...] = (),
) -> int:
    if table not in {"collections", "collection_documents", "library_entries"}:
        raise DocumentLibraryError("unsupported Library ordering table")
    if column not in {"sort_order", "star_sort_order"}:
        raise DocumentLibraryError("unsupported Library ordering column")
    suffix = f" WHERE {where}" if where else ""
    row = conn.execute(
        f"SELECT COALESCE(MAX({column}),-1)+1 FROM {table}{suffix}",
        params,
    ).fetchone()
    return int(row[0])


def _collection_catalog(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return [
        {
            "collection_id": str(row["collection_id"]),
            "name": str(row["name"]),
            "document_count": int(row["document_count"]),
            "sort_order": int(row["sort_order"]),
        }
        for row in conn.execute(
            "SELECT c.collection_id,c.name,c.sort_order,COUNT(cd.doc_id) AS document_count "
            "FROM collections c LEFT JOIN collection_documents cd "
            "ON cd.collection_id=c.collection_id "
            "GROUP BY c.collection_id,c.name,c.sort_order "
            "ORDER BY c.sort_order,c.name COLLATE NOCASE,c.collection_id"
        )
    ]


def _tag_catalog(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    return [
        {"name": str(row["tag_name"]), "document_count": int(row["document_count"])}
        for row in conn.execute(
            "SELECT MIN(tag_name) AS tag_name,COUNT(doc_id) AS document_count "
            "FROM document_tags GROUP BY tag_key ORDER BY tag_name COLLATE NOCASE,tag_key"
        )
    ]


def _normalized_projects(
    projects: Iterable[RegisteredProject | Mapping[str, Any]],
) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for project in projects:
        if isinstance(project, LibraryProjectMember) and project.membership_state != "available":
            continue
        if isinstance(project, RegisteredProject):
            identifier = project.id.strip()
            name = project.name.strip() or project.key.strip() or identifier
        else:
            identifier = str(project.get("id") or "").strip()
            name = str(project.get("name") or project.get("key") or identifier).strip()
        if identifier:
            normalized.setdefault(identifier, name or identifier)
    return dict(sorted(normalized.items(), key=lambda item: (item[1].casefold(), item[0])))


def _normalized_reviewed_after(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if len(value.encode("utf-8")) > 64:
        raise DocumentLibraryError("Library reviewed cursor is invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DocumentLibraryError("Library reviewed cursor is invalid") from exc
    if parsed.tzinfo is None:
        raise DocumentLibraryError("Library reviewed cursor must include a timezone")
    return parsed.astimezone(UTC).isoformat()


def _normalize_review_boundary_identity(
    boundary_kind: str,
    boundary_key: str,
) -> tuple[str, str]:
    kind = str(boundary_kind).strip()
    key = str(boundary_key).strip()
    if kind not in REVIEW_BOUNDARY_KINDS:
        raise DocumentLibraryError(f"unsupported private review boundary: {kind or 'empty'}")
    if not key:
        raise DocumentLibraryError("private review boundary key is required")
    if len(key.encode("utf-8")) > MAX_REVIEW_BOUNDARY_KEY_BYTES:
        raise DocumentLibraryError("private review boundary key is too long")
    return kind, key


def _normalized_ids(values: Iterable[str], *, field: str) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        item = str(value).strip()
        if not item or item in seen:
            continue
        if len(item.encode("utf-8")) > MAX_ORGANIZATION_VALUE_BYTES:
            raise DocumentLibraryError(f"{field} value is too long")
        seen.add(item)
        normalized.append(item)
        if len(normalized) > MAX_ORGANIZATION_VALUES:
            raise DocumentLibraryError(
                f"{field} is limited to {MAX_ORGANIZATION_VALUES} values"
            )
    return normalized


def _strict_collection_ids(values: Iterable[str]) -> list[str]:
    if not isinstance(values, (list, tuple)) or len(values) > MAX_ORGANIZATION_VALUES:
        raise DocumentLibraryError("collection_ids must be a bounded list of shelf IDs")
    seen: set[str] = set()
    normalized: list[str] = []
    for value in values:
        if (
            not isinstance(value, str)
            or len(value.encode("utf-8")) > MAX_ORGANIZATION_VALUE_BYTES
            or re.fullmatch(r"lcol_[A-Za-z0-9_-]+", value) is None
        ):
            raise DocumentLibraryError("collection_ids contains a malformed shelf ID")
        if value in seen:
            raise DocumentLibraryError("collection_ids contains a duplicate shelf ID")
        seen.add(value)
        normalized.append(value)
    return normalized


def _normalized_labels(values: Iterable[str], *, field: str) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        item = " ".join(str(value).strip().split())
        key = item.casefold()
        if not item or key in seen:
            continue
        if len(item.encode("utf-8")) > MAX_ORGANIZATION_VALUE_BYTES:
            raise DocumentLibraryError(f"{field} value is too long")
        seen.add(key)
        normalized.append(item)
        if len(normalized) > MAX_ORGANIZATION_VALUES:
            raise DocumentLibraryError(
                f"{field} is limited to {MAX_ORGANIZATION_VALUES} values"
            )
    return normalized


def _document_read_result(
    document: Mapping[str, Any],
    *,
    read_state: str,
    detail: str,
) -> dict[str, Any]:
    return {
        "schema": "agent-mesh.document-read.v1",
        "privacy_class": "sensitive_private",
        "document": dict(document),
        "read_state": read_state,
        "readable": read_state == "current",
        "detail": detail,
        "content": "",
        "content_bytes": 0,
        "observed_digest_sha256": "",
        "remote_resources_fetched": False,
        "model_calls": False,
        "canonical_events_written": False,
    }


def _document_search_row(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    query: str,
    selected_project_id: str,
    include_path: bool,
) -> dict[str, Any]:
    document = _document_row(
        row,
        conn=conn,
        selected_project_id=selected_project_id,
    )
    searchable = [
        str(row["title"]),
        *(document["tags"] or []),
        *(item["name"] for item in document["collections"]),
        *(item["project_name"] for item in document["project_pins"]),
        str(row["physical_path"]),
        str(row["content_text"]),
    ]
    snippet = _content_snippet(searchable, query=query)
    result = {
        "document_id": document["document_id"],
        "title": document["title"],
        "media_type": document["media_type"],
        "size_bytes": document["size_bytes"],
        "availability": document["availability"],
        "freshness_state": document["freshness_state"],
        "updated_utc": document["updated_utc"],
        "project_pins": document["project_pins"],
        "source_projects": document["source_projects"],
        "tags": document["tags"],
        "collections": document["collections"],
        "library_entry": document["library_entry"],
        "snippet": snippet,
    }
    if include_path:
        result["path"] = str(row["physical_path"])
    return result


def _document_search_index_scope(
    conn: sqlite3.Connection,
    *,
    project_id: str,
    for_agent: bool,
    agent_project_id: str,
) -> dict[str, Any]:
    """Describe the bounded index snapshot searched without claiming filesystem freshness."""

    rows, omitted_roots = _document_search_roots(
        conn,
        project_id=project_id,
        for_agent=for_agent,
        agent_project_id=agent_project_id,
    )
    roots: list[dict[str, Any]] = []
    state_counts: dict[str, int] = {}
    for row in rows:
        scan_state = str(row["scan_state"])
        state_counts[scan_state] = state_counts.get(scan_state, 0) + 1
        item = {
            "root_id": str(row["root_id"]),
            "scope_kind": str(row["scope_kind"]),
            "project_id": str(row["project_id"]),
            "status": str(row["status"]),
            "authority_revision": int(row["authority_revision"]),
            "scan_state": scan_state,
            "last_refresh_utc": str(row["last_refresh_utc"]),
            "index_enabled": bool(row["index_enabled"]),
        }
        if not for_agent:
            item["project_name"] = str(row["project_name"])
            item["resolved_path"] = str(row["resolved_path"])
        roots.append(item)
    refresh_required = any(
        str(row["status"]) != "active" or str(row["scan_state"]) != "complete"
        for row in rows
    )
    return {
        "basis": "indexed_snapshot",
        "filesystem_current": False,
        "root_count": len(rows),
        "omitted_roots": omitted_roots,
        "roots_complete": omitted_roots == 0,
        "scan_state_counts": state_counts,
        "refresh_required": refresh_required,
        "roots": roots,
    }


def _document_search_roots(
    conn: sqlite3.Connection,
    *,
    project_id: str,
    for_agent: bool,
    agent_project_id: str,
) -> tuple[list[sqlite3.Row], int]:
    clauses = ["browse_enabled=1"]
    params: list[Any] = []
    if for_agent:
        clauses.append(
            "(agent_query_enabled=1 AND (scope_kind!='project' OR project_id=?))"
        )
        params.append(agent_project_id)
    rows = conn.execute(
        "SELECT * FROM root_grants WHERE " + " AND ".join(clauses)
        + " ORDER BY scope_kind,project_id,created_utc LIMIT ?",
        (*params, MAX_ROOTS + 1),
    ).fetchall()
    omitted_roots = max(0, len(rows) - MAX_ROOTS)
    bounded = list(rows[:MAX_ROOTS])
    if not project_id:
        return bounded, omitted_roots
    project_root = _registered_project_root_row(conn, project_id)
    project_path = Path(str(project_root["resolved_path"])) if project_root is not None else None
    selected: list[sqlite3.Row] = []
    for row in bounded:
        inside_project = False
        if project_path is not None:
            try:
                Path(str(row["resolved_path"])).relative_to(project_path)
                inside_project = True
            except ValueError:
                pass
        pinned = conn.execute(
            "SELECT 1 FROM document_locations l JOIN document_project_pins p "
            "ON p.doc_id=l.doc_id WHERE l.root_id=? AND l.availability='current' "
            "AND p.project_id=? LIMIT 1",
            (str(row["root_id"]), project_id),
        ).fetchone()
        if inside_project or pinned is not None:
            selected.append(row)
    return selected, omitted_roots


def _registered_project_root_row(
    conn: sqlite3.Connection, project_id: str
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM root_grants WHERE scope_kind='project' AND project_id=? "
        "ORDER BY created_utc LIMIT 1",
        (project_id,),
    ).fetchone()


def _physical_project_search_root_ids(
    conn: sqlite3.Connection, project_id: str
) -> list[str]:
    """Return active browse roots physically at or beneath one registered project."""

    project_root = _registered_project_root_row(conn, project_id)
    if project_root is None:
        return []
    project_path = Path(str(project_root["resolved_path"]))
    identifiers: list[str] = []
    for row in conn.execute(
        "SELECT root_id,resolved_path FROM root_grants WHERE status='active' "
        "AND browse_enabled=1 ORDER BY scope_kind,project_id,created_utc LIMIT ?",
        (MAX_ROOTS,),
    ):
        try:
            Path(str(row["resolved_path"])).relative_to(project_path)
        except ValueError:
            continue
        identifiers.append(str(row["root_id"]))
    return identifiers


def _exact_document_path_matches(
    conn: sqlite3.Connection,
    query: str,
    *,
    project_id: str,
    for_agent: bool,
    agent_project_id: str,
    saved_only: bool,
) -> tuple[list[dict[str, Any]], _ExactDocumentPathProbe]:
    """Probe one exact supported path beneath authorized roots without indexing it."""

    probe: _ExactDocumentPathProbe = {
        "attempted": False,
        "basis": "authorized_exact_path",
        "complete": True,
        "roots_considered": 0,
        "roots_probed": 0,
        "omitted_roots": 0,
        "excluded": 0,
        "missing": 0,
        "unavailable": 0,
        "ineligible": 0,
        "already_indexed": 0,
        "authorization_missing": False,
        "path_base": "authorized_roots",
    }
    if saved_only:
        return [], probe
    requested = Path(query)
    if requested.suffix.casefold() not in SUPPORTED_SUFFIXES:
        return [], probe
    if "\x00" in query or "\\" in query or len(query.encode("utf-8")) > MAX_RELATIVE_PATH_BYTES:
        return [], probe
    if requested.is_absolute():
        if any(part in {"", ".", ".."} for part in requested.parts[1:]):
            return [], probe
    elif not requested.parts or any(part in {"", ".", ".."} for part in requested.parts):
        return [], probe

    candidate_path: Path | None = requested if requested.is_absolute() else None
    if project_id and not requested.is_absolute():
        project_root = _registered_project_root_row(conn, project_id)
        if project_root is None:
            probe.update(
                {
                    "attempted": True,
                    "complete": False,
                    "authorization_missing": True,
                    "path_base": "registered_project",
                }
            )
            return [], probe
        candidate_path = Path(str(project_root["resolved_path"])) / requested
        probe["path_base"] = "registered_project"

    rows, omitted_roots = _document_search_roots(
        conn,
        project_id="",
        for_agent=for_agent,
        agent_project_id=agent_project_id,
    )
    if candidate_path is not None:
        containing_rows: list[sqlite3.Row] = []
        for row in rows:
            try:
                candidate_path.relative_to(Path(str(row["resolved_path"])))
            except ValueError:
                continue
            containing_rows.append(row)
        rows = containing_rows
    probe.update(
        {
            "attempted": True,
            "roots_considered": len(rows),
            "omitted_roots": omitted_roots,
            "complete": omitted_roots == 0,
        }
    )
    if candidate_path is not None and not rows:
        probe["authorization_missing"] = True
        probe["complete"] = False
        return [], probe
    home_path = account_home()
    matches: list[dict[str, Any]] = []
    for row in rows:
        if str(row["status"]) != "active":
            probe["unavailable"] += 1
            probe["complete"] = False
            continue
        root_path = Path(str(row["resolved_path"]))
        if candidate_path is not None:
            try:
                relative = candidate_path.relative_to(root_path)
            except ValueError:
                continue
            if not relative.parts:
                continue
        else:
            relative = requested
        if _excluded_path(
            root_path / relative,
            home=home_path,
            traversal_relative=relative,
        ):
            probe["excluded"] += 1
            continue
        root_fd: int | None = None
        try:
            root_fd = _open_root_directory(root_path)
            _verify_root_binding(root_path, root_fd, row)
        except (DocumentLibraryError, OSError):
            if root_fd is not None:
                os.close(root_fd)
            probe["unavailable"] += 1
            probe["complete"] = False
            continue
        probe["roots_probed"] += 1
        file_fd: int | None = None
        try:
            try:
                file_fd = _open_beneath_fd(root_fd, relative.as_posix(), directory=False)
            except FileNotFoundError:
                probe["missing"] += 1
                continue
            observed = os.fstat(file_fd)
            _verify_root_binding(root_path, root_fd, row)
        except (DocumentLibraryError, OSError):
            probe["unavailable"] += 1
            probe["complete"] = False
            continue
        finally:
            if file_fd is not None:
                os.close(file_fd)
            os.close(root_fd)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
            or int(observed.st_dev) != int(row["root_device"])
            or observed.st_mode & 0o111
            or relative.suffix.casefold() in _EXECUTABLE_OR_CONTAINER_SUFFIXES
        ):
            probe["ineligible"] += 1
            continue
        indexed = conn.execute(
            "SELECT doc_id FROM document_locations WHERE root_id=? AND relative_path=? "
            "AND availability='current'",
            (str(row["root_id"]), relative.as_posix()),
        ).fetchone()
        if indexed is not None:
            probe["already_indexed"] += 1
        match = {
            "root_id": str(row["root_id"]),
            "authority_revision": int(row["authority_revision"]),
            "scope_kind": str(row["scope_kind"]),
            "project_id": str(row["project_id"]),
            "relative_path": relative.as_posix(),
            "path": str(root_path / relative),
            "media_type": SUPPORTED_SUFFIXES[relative.suffix.casefold()],
            "size_bytes": int(observed.st_size),
            "admission_state": "indexed" if indexed is not None else "not_indexed",
        }
        if indexed is not None:
            match["document_id"] = str(indexed["doc_id"])
        if not for_agent:
            match["project_name"] = str(row["project_name"])
            match["resolved_path"] = str(row["resolved_path"])
        matches.append(match)
    return matches, probe


def _content_snippet(values: Iterable[str], *, query: str) -> str:
    query_folded = query.casefold()
    selected = next(
        (value for value in values if query_folded in value.casefold()),
        "",
    )
    collapsed = " ".join(selected.split())
    if len(collapsed) <= MAX_DOCUMENT_SEARCH_SNIPPET_CHARS:
        return collapsed
    index = collapsed.casefold().find(query_folded)
    start = max(0, index - MAX_DOCUMENT_SEARCH_SNIPPET_CHARS // 3)
    end = start + MAX_DOCUMENT_SEARCH_SNIPPET_CHARS
    snippet = collapsed[start:end]
    return ("…" if start else "") + snippet + ("…" if end < len(collapsed) else "")


def _digest(value: Mapping[str, Any]) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_urlsafe(18)}"


class _ExactDocumentPathProbe(TypedDict):
    attempted: bool
    basis: str
    complete: bool
    roots_considered: int
    roots_probed: int
    omitted_roots: int
    excluded: int
    missing: int
    unavailable: int
    ineligible: int
    already_indexed: int
    authorization_missing: bool
    path_base: str
