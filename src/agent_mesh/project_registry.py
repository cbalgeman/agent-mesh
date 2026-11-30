"""Machine-local registry of agent-mesh projects."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from agent_mesh.config import ConfigError, LEGACY_STORE_ID_RE, STORE_ID_RE, load_config
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.lock import acquire


REGISTRY_SCHEMA_VERSION = 1
MAX_PROJECT_REGISTRY_BYTES = 2 * 1024 * 1024
_OPEN_SUPPORTS_DIR_FD = os.open in os.supports_dir_fd
_STAT_SUPPORTS_DIR_FD = os.stat in os.supports_dir_fd


class ProjectRegistryError(RuntimeError):
    """Raised when the machine-local project registry is invalid."""


class ProjectRegistrySnapshotError(ProjectRegistryError):
    """Raised when a strict, query-only registry snapshot cannot be produced."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class RegisteredProject:
    id: str
    key: str
    name: str
    root: Path

    def as_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "key": self.key,
            "name": self.name,
            "root": str(self.root),
        }


@dataclass(frozen=True)
class LibraryProjectMember(RegisteredProject):
    """One fully accounted registry row, not necessarily usable Library authority."""

    membership_state: str = "available"
    root_device: int | None = None
    root_inode: int | None = None


@dataclass(frozen=True)
class LibraryProjectMembershipSnapshot:
    """A complete bounded registry read; each row retains its authority state."""

    rows: tuple[LibraryProjectMember, ...]
    revision_sha256: str
    raw_row_count: int
    ignored_invalid_count: int


@dataclass(frozen=True)
class RegisteredProjectSnapshot:
    """One exact v1 registry row and its content-bound authority revision."""

    id: str
    key: str
    name: str
    root: Path
    revision_sha256: str


@dataclass(frozen=True)
class ProjectRegistrySnapshot:
    """A bounded, no-follow, non-migrating read of the machine registry."""

    path: Path
    revision_sha256: str
    file_device: int | None
    file_inode: int | None
    file_size: int
    file_mtime_ns: int | None
    entries: tuple[RegisteredProjectSnapshot, ...]


@dataclass(frozen=True)
class _BoundedRegistryRead:
    payload: bytes
    device: int | None
    inode: int | None
    size: int
    mtime_ns: int | None


@dataclass(frozen=True)
class ProjectUnregisterPlan:
    registry: Path
    root: Path
    registry_sha256: str
    records: tuple[tuple[tuple[str, str], ...], ...]

    @property
    def record_ids(self) -> tuple[str, ...]:
        return tuple(dict(record).get("id", "") for record in self.records)


def registry_dir() -> Path:
    override = os.environ.get("AGENT_MESH_CONFIG_HOME", "").strip()
    if override:
        return Path(override).expanduser().absolute()
    xdg_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_home:
        return (Path(xdg_home).expanduser() / "agent-mesh").absolute()
    return (Path.home() / ".config" / "agent-mesh").absolute()


def registry_path() -> Path:
    return registry_dir() / "projects.toml"


def project_id(root: str | Path) -> str:
    canonical = Path(root).expanduser().resolve()
    try:
        config = load_config(canonical)
    except (ConfigError, OSError, tomllib.TOMLDecodeError):
        config = None
    if config is not None and config.store_id:
        return config.store_id
    return legacy_project_id(canonical)


def legacy_project_id(root: str | Path) -> str:
    """Return the pre-store-identity ID used by legacy registry rows."""
    canonical = Path(root).expanduser().resolve()
    digest = hashlib.sha256(str(canonical).encode("utf-8")).hexdigest()[:16]
    return f"repo-{digest}"


def register_project(repo: str | Path) -> RegisteredProject:
    config = load_config(repo)
    validate_registered_project_storage(config)
    project = RegisteredProject(
        id=config.store_id or project_id(config.project_root),
        key=config.project_key,
        name=config.project_name or config.project_root.name,
        root=config.project_root.resolve(),
    )
    path = registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = acquire(path.parent / ".projects-lock")
    try:
        records = _read_records(path)
        for record in records:
            if record.get("key") == project.key and record.get("id") != project.id:
                raise ProjectRegistryError(
                    f"project key {project.key!r} is already registered to another store"
                )
            if record.get("id") != project.id:
                continue
            claimed_root = _record_root(record)
            if claimed_root == project.root:
                continue
            if claimed_root is None or claimed_root.exists():
                claimed_at = (
                    json.dumps(str(claimed_root), ensure_ascii=True)
                    if claimed_root is not None
                    else "an invalid root"
                )
                raise ProjectRegistryError(
                    f"store ID {project.id!r} is already registered at {claimed_at}; "
                    "refusing to reassign a live or unresolved project"
                )
        records = [
            record
            for record in records
            if record.get("id") != project.id and _record_root(record) != project.root
        ]
        records.append(project.as_dict())
        _write_records(path, records)
    finally:
        lock.release()
    return project


def unregister_project(repo: str | Path) -> bool:
    plan = prepare_project_unregistration(repo)
    return apply_project_unregistration(plan)


def prepare_project_unregistration(repo: str | Path) -> ProjectUnregisterPlan:
    root = Path(repo).expanduser().resolve()
    identifiers = {project_id(root), legacy_project_id(root)}
    path = registry_path()
    registry_bytes = path.read_bytes() if path.exists() else b""
    registry_sha256 = hashlib.sha256(registry_bytes).hexdigest()
    records = _records_from_bytes(path, registry_bytes)
    for record in records:
        record_root = _record_root(record)
        record_id = record.get("id")
        if record_id in identifiers and record_root != root:
            claimed_at = (
                json.dumps(str(record_root), ensure_ascii=True)
                if record_root is not None
                else "an invalid root"
            )
            raise ProjectRegistryError(
                f"project registry ID {record_id!r} is also claimed at {claimed_at}; "
                "refusing destructive unregistration"
            )
        if record_root == root and record_id not in identifiers:
            raise ProjectRegistryError(
                f"project registry root {json.dumps(str(root), ensure_ascii=True)} "
                f"has unexpected ID {record_id!r}; "
                "refusing destructive unregistration"
            )
    matched = [
        record
        for record in records
        if record.get("id") in identifiers and _record_root(record) == root
    ]
    frozen_records = tuple(
        tuple(sorted((str(key), str(value)) for key, value in record.items()))
        for record in matched
    )
    return ProjectUnregisterPlan(
        registry=path,
        root=root,
        registry_sha256=registry_sha256,
        records=frozen_records,
    )


def apply_project_unregistration(plan: ProjectUnregisterPlan) -> bool:
    path = plan.registry
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = acquire(path.parent / ".projects-lock")
    try:
        registry_bytes = path.read_bytes() if path.exists() else b""
        if hashlib.sha256(registry_bytes).hexdigest() != plan.registry_sha256:
            raise ProjectRegistryError(
                "project registry changed after confirmation; review the current entry and retry"
            )
        records = _records_from_bytes(path, registry_bytes)
        expected = set(plan.records)
        kept = [
            record
            for record in records
            if tuple(sorted((str(key), str(value)) for key, value in record.items())) not in expected
        ]
        if len(kept) == len(records):
            return False
        _write_records(path, kept)
    finally:
        lock.release()
    return True


def list_registered_projects() -> list[RegisteredProject]:
    """Return valid projects and atomically upgrade same-root legacy rows."""
    path = registry_path()
    if not path.exists():
        return []

    path.parent.mkdir(parents=True, exist_ok=True)
    lock = acquire(path.parent / ".projects-lock")
    try:
        records = _read_records(path)
        projects, migrated_records, changed = _projects_and_migrated_records(records)
        if changed:
            _write_records(path, migrated_records)
    finally:
        lock.release()
    return sorted(projects, key=lambda item: (item.name.casefold(), str(item.root)))


def list_registered_projects_bounded(
    *,
    max_entries: int,
    deadline: float,
    max_bytes: int = MAX_PROJECT_REGISTRY_BYTES,
) -> list[RegisteredProject]:
    """Read valid projects without migration under one byte/entry/time envelope."""

    if max_entries < 0 or max_bytes < 1:
        raise ProjectRegistryError("Invalid bounded project-registry limits")
    path = registry_path()
    payload = _bounded_registry_bytes(path, maximum=max_bytes)
    if time.monotonic() >= deadline:
        raise ProjectRegistryError("Project registry enumeration exceeded its time bound")
    records = _records_from_bytes(path, payload, max_entries=max_entries)
    if time.monotonic() >= deadline:
        raise ProjectRegistryError("Project registry enumeration exceeded its time bound")
    projects: list[RegisteredProject] = []
    seen: set[str] = set()
    for record in records:
        if time.monotonic() >= deadline:
            raise ProjectRegistryError("Project registry enumeration exceeded its time bound")
        root = _record_root(record)
        if root is None:
            continue
        try:
            config = load_config(root)
            validate_registered_project_storage(config)
        except (ConfigError, OSError, ProjectRegistryError, tomllib.TOMLDecodeError):
            continue
        if time.monotonic() >= deadline:
            raise ProjectRegistryError("Project registry enumeration exceeded its time bound")
        identifier = config.store_id or legacy_project_id(config.project_root)
        record_id = record.get("id")
        legacy_id = legacy_project_id(root)
        if record_id not in {identifier, legacy_id} or identifier in seen:
            continue
        if record_id == legacy_id and _record_id_claimed_elsewhere(
            records,
            identifier=identifier,
            root=config.project_root.resolve(),
        ):
            continue
        seen.add(identifier)
        projects.append(
            RegisteredProject(
                id=identifier,
                key=config.project_key,
                name=config.project_name or config.project_root.name,
                root=config.project_root.resolve(),
            )
        )
    return sorted(projects, key=lambda item: (item.name.casefold(), str(item.root)))


def _library_root_identity(root: Path) -> tuple[int, int] | None:
    """Read one lexical root without following any existing path component."""

    current = Path(root.anchor)
    for part in ("", *root.parts[1:]):
        current /= part
        try:
            observed = current.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            return None
        if stat.S_ISLNK(observed.st_mode):
            raise ProjectRegistryError("Library registry root contains a symbolic link")
    return (observed.st_dev, observed.st_ino) if stat.S_ISDIR(observed.st_mode) else None


def list_library_project_membership_bounded(
    *,
    max_entries: int,
    deadline: float,
    max_bytes: int = MAX_PROJECT_REGISTRY_BYTES,
) -> LibraryProjectMembershipSnapshot:
    """Read complete Library membership without migration or compatibility omissions.

    Unavailable and syntactically invalid rows remain marked so Library can
    compare them against prior exact grants before considering any revocation.
    No returned row by itself is a grant.
    """

    if max_entries < 0 or max_bytes < 1:
        raise ProjectRegistryError("Invalid bounded Library registry limits")
    if time.monotonic() >= deadline:
        raise ProjectRegistryError("Library registry enumeration exceeded its time bound")
    path = registry_path()
    bounded = _bounded_registry_read(path, maximum=max_bytes)
    if bounded.device is None:
        raise ProjectRegistryError("Library project registry is missing; membership is unverified")
    if time.monotonic() >= deadline:
        raise ProjectRegistryError("Library registry enumeration exceeded its time bound")
    try:
        data = tomllib.loads(bounded.payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ProjectRegistryError("Library project registry is malformed or truncated") from exc
    if (
        data.get("schema_version") != REGISTRY_SCHEMA_VERSION
        or set(data) - {"schema_version", "projects"}
        or not isinstance(data.get("projects", []), list)
    ):
        raise ProjectRegistryError("Library project registry schema is incompatible")
    raw_rows = data.get("projects", [])
    if len(raw_rows) > max_entries:
        raise ProjectRegistryError(f"Library project registry exceeds its entry bound ({max_entries})")
    seen_ids: set[str] = set()
    seen_roots: set[Path] = set()
    seen_keys: set[str] = set()
    effective_ids: set[str] = set()
    members: list[LibraryProjectMember] = []
    invalid_count = 0
    for index, raw in enumerate(raw_rows):
        if time.monotonic() >= deadline:
            raise ProjectRegistryError("Library registry enumeration exceeded its time bound")
        if not isinstance(raw, dict):
            raise ProjectRegistryError(f"Library registry row {index} is malformed")
        raw_id = raw.get("id")
        raw_root = raw.get("root")
        if not isinstance(raw_id, str) or not raw_id.strip() or not isinstance(raw_root, str):
            raise ProjectRegistryError(f"Library registry row {index} has ambiguous membership")
        if raw_id != raw_id.strip() or not raw_root or raw_root != raw_root.strip():
            raise ProjectRegistryError(f"Library registry row {index} has ambiguous membership")
        root = Path(raw_root)
        if not root.is_absolute() or str(Path(os.path.normpath(raw_root))) != raw_root:
            raise ProjectRegistryError(f"Library registry row {index} root is not lexical absolute")
        if raw_id in seen_ids or root in seen_roots:
            raise ProjectRegistryError("Library registry has conflicting IDs or roots")
        seen_ids.add(raw_id)
        seen_roots.add(root)
        raw_key = raw.get("key")
        raw_name = raw.get("name")
        valid_shape = (
            set(raw) == {"id", "key", "name", "root"}
            and isinstance(raw_key, str) and bool(raw_key.strip())
            and isinstance(raw_name, str) and bool(raw_name.strip())
            and raw_key == raw_key.strip() and raw_name == raw_name.strip()
        )
        if isinstance(raw_key, str) and raw_key:
            if raw_key in seen_keys:
                raise ProjectRegistryError("Library registry has conflicting keys")
            seen_keys.add(raw_key)
        valid_shape = valid_shape and bool(
            STORE_ID_RE.fullmatch(raw_id) or LEGACY_STORE_ID_RE.fullmatch(raw_id)
        )
        state = "invalid" if not valid_shape else "unavailable"
        identifier = raw_id
        key = raw_key if isinstance(raw_key, str) else ""
        name = raw_name if isinstance(raw_name, str) else ""
        identity = _library_root_identity(root)
        if valid_shape and identity is not None:
            try:
                config = load_config(root)
            except (ConfigError, OSError, tomllib.TOMLDecodeError):
                config = None
            if config is not None:
                current_id = config.store_id or legacy_project_id(config.project_root)
                if (config.project_root.resolve() != root
                    or raw_id not in {current_id, legacy_project_id(root)}
                    or config.project_key != raw_key):
                    raise ProjectRegistryError("Library registry project identity conflicts with config")
                if _library_root_identity(root) != identity:
                    raise ProjectRegistryError("Library registry root identity changed during read")
                try:
                    validate_registered_project_storage(config)
                except (ProjectRegistryError, OSError):
                    pass
                else:
                    if _library_root_identity(root) != identity:
                        raise ProjectRegistryError("Library registry root identity changed during read")
                    state = "available"
                    identifier = current_id
                    key = config.project_key
                    name = config.project_name or root.name
        if time.monotonic() >= deadline:
            raise ProjectRegistryError("Library registry enumeration exceeded its time bound")
        if identifier in effective_ids:
            raise ProjectRegistryError("Library registry has conflicting effective IDs")
        effective_ids.add(identifier)
        if state == "invalid":
            invalid_count += 1
        members.append(LibraryProjectMember(
            id=identifier, key=key, name=name, root=root, membership_state=state,
            root_device=identity[0] if state == "available" and identity is not None else None,
            root_inode=identity[1] if state == "available" and identity is not None else None,
        ))
    return LibraryProjectMembershipSnapshot(
        rows=tuple(members),
        revision_sha256=hashlib.sha256(bounded.payload).hexdigest(),
        raw_row_count=len(raw_rows),
        ignored_invalid_count=invalid_count,
    )


def read_project_registry_snapshot(
    *,
    max_entries: int,
    deadline: float,
    max_bytes: int = MAX_PROJECT_REGISTRY_BYTES,
) -> ProjectRegistrySnapshot:
    """Return a strict content-bound registry snapshot without migration or repair.

    This is the read primitive for cross-project authority resolution. Unlike the
    compatibility listing API, it rejects malformed and legacy rows instead of
    silently omitting them, so an incomplete authority set cannot look empty.
    """

    if max_entries < 0 or max_bytes < 1:
        raise ProjectRegistrySnapshotError(
            "incompatible", "Invalid bounded project-registry limits"
        )
    if time.monotonic() >= deadline:
        raise ProjectRegistrySnapshotError(
            "unavailable", "Project registry enumeration exceeded its time bound"
        )
    path = registry_path()
    try:
        bounded = _bounded_registry_read(path, maximum=max_bytes)
    except ProjectRegistryError as exc:
        message = str(exc)
        if "changed while it was read" in message:
            category = "stale"
        elif message.startswith("Cannot read project registry"):
            category = "unavailable"
        else:
            category = "incompatible"
        raise ProjectRegistrySnapshotError(category, message) from exc
    if time.monotonic() >= deadline:
        raise ProjectRegistrySnapshotError(
            "unavailable", "Project registry enumeration exceeded its time bound"
        )

    payload = bounded.payload
    revision = hashlib.sha256(payload).hexdigest()
    if not payload:
        return ProjectRegistrySnapshot(
            path=path,
            revision_sha256=revision,
            file_device=bounded.device,
            file_inode=bounded.inode,
            file_size=bounded.size,
            file_mtime_ns=bounded.mtime_ns,
            entries=(),
        )
    try:
        data = tomllib.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ProjectRegistrySnapshotError(
            "incompatible", f"Cannot read project registry {path}: {exc}"
        ) from exc
    if data.get("schema_version") != REGISTRY_SCHEMA_VERSION:
        raise ProjectRegistrySnapshotError(
            "incompatible",
            f"Unsupported project registry schema in {path}; "
            f"expected {REGISTRY_SCHEMA_VERSION}",
        )
    if set(data) - {"schema_version", "projects"}:
        raise ProjectRegistrySnapshotError(
            "incompatible", f"Project registry contains unsupported top-level fields: {path}"
        )
    raw_projects = data.get("projects", [])
    if not isinstance(raw_projects, list):
        raise ProjectRegistrySnapshotError(
            "incompatible", f"Invalid projects list in {path}"
        )
    if len(raw_projects) > max_entries:
        raise ProjectRegistrySnapshotError(
            "incompatible",
            f"Project registry exceeds its entry bound ({max_entries})",
        )

    entries: list[RegisteredProjectSnapshot] = []
    required = {"id", "key", "name", "root"}
    for index, raw in enumerate(raw_projects):
        if time.monotonic() >= deadline:
            raise ProjectRegistrySnapshotError(
                "unavailable", "Project registry enumeration exceeded its time bound"
            )
        if not isinstance(raw, dict) or set(raw) != required:
            raise ProjectRegistrySnapshotError(
                "incompatible", f"Project registry row {index} has an unsupported shape"
            )
        if not all(isinstance(raw[field], str) and raw[field].strip() for field in required):
            raise ProjectRegistrySnapshotError(
                "incompatible", f"Project registry row {index} requires non-empty strings"
            )
        normalized = {field: str(raw[field]).strip() for field in sorted(required)}
        root = Path(normalized["root"])
        if not root.is_absolute():
            raise ProjectRegistrySnapshotError(
                "incompatible", f"Project registry row {index} root must be absolute"
            )
        canonical_root = Path(os.path.normpath(normalized["root"]))
        if str(canonical_root) != normalized["root"]:
            raise ProjectRegistrySnapshotError(
                "incompatible",
                f"Project registry row {index} root must be lexically canonical",
            )
        entry_revision = hashlib.sha256(
            b"agent-mesh:project-registry-entry:v1\x00" + canonical_json(normalized)
        ).hexdigest()
        entries.append(
            RegisteredProjectSnapshot(
                id=normalized["id"],
                key=normalized["key"],
                name=normalized["name"],
                root=canonical_root,
                revision_sha256=entry_revision,
            )
        )
    return ProjectRegistrySnapshot(
        path=path,
        revision_sha256=revision,
        file_device=bounded.device,
        file_inode=bounded.inode,
        file_size=bounded.size,
        file_mtime_ns=bounded.mtime_ns,
        entries=tuple(entries),
    )


def _bounded_registry_bytes(path: Path, *, maximum: int) -> bytes:
    return _bounded_registry_read(path, maximum=maximum).payload


def _bounded_registry_read(path: Path, *, maximum: int) -> _BoundedRegistryRead:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        with _open_registry_directory(path.parent) as parent_fd:
            before = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
                raise ProjectRegistryError(f"Project registry is not a regular file: {path}")
            fd = os.open(path.name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return _BoundedRegistryRead(
            payload=b"", device=None, inode=None, size=0, mtime_ns=None
        )
    except ProjectRegistryError:
        raise
    except OSError as exc:
        raise ProjectRegistryError(f"Cannot read project registry {path}: {exc}") from exc
    try:
        opened = os.fstat(fd)
        if opened.st_size > maximum:
            raise ProjectRegistryError(
                f"Project registry exceeds its byte bound ({maximum})"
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
        raise ProjectRegistryError(f"Project registry exceeds its byte bound ({maximum})")
    if (
        before.st_dev != opened.st_dev
        or before.st_ino != opened.st_ino
        or opened.st_dev != after.st_dev
        or opened.st_ino != after.st_ino
        or opened.st_size != after.st_size
        or opened.st_mtime_ns != after.st_mtime_ns
    ):
        raise ProjectRegistryError("Project registry changed while it was read")
    return _BoundedRegistryRead(
        payload=payload,
        device=after.st_dev,
        inode=after.st_ino,
        size=after.st_size,
        mtime_ns=after.st_mtime_ns,
    )


@contextmanager
def _open_registry_directory(path: Path) -> Iterator[int]:
    """Walk a registry parent through retained POSIX no-follow descriptors."""

    if not (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and _OPEN_SUPPORTS_DIR_FD
        and _STAT_SUPPORTS_DIR_FD
    ):
        raise ProjectRegistryError(
            "Bounded managed Workbench project routing requires POSIX no-follow descriptors"
        )
    absolute = path.expanduser().absolute()
    if not absolute.is_absolute() or absolute.anchor != os.sep:
        raise ProjectRegistryError(f"Project registry parent must be absolute: {path}")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current_fd = os.open(absolute.anchor, flags)
    try:
        for part in absolute.parts[1:]:
            if part in {"", ".", ".."} or Path(part).name != part:
                raise ProjectRegistryError(f"Project registry parent is invalid: {path}")
            next_fd = os.open(part, flags, dir_fd=current_fd)
            info = os.fstat(next_fd)
            if not stat.S_ISDIR(info.st_mode):
                os.close(next_fd)
                raise ProjectRegistryError(
                    f"Project registry parent component is not a directory: {part}"
                )
            os.close(current_fd)
            current_fd = next_fd
        yield current_fd
    finally:
        os.close(current_fd)


def _projects_and_migrated_records(
    records: list[dict[str, Any]],
) -> tuple[list[RegisteredProject], list[dict[str, Any]], bool]:
    projects: list[RegisteredProject] = []
    seen: set[str] = set()
    migrated_records = [dict(record) for record in records]
    changed = False
    for index, record in enumerate(records):
        root = _record_root(record)
        if root is None:
            continue
        try:
            config = load_config(root)
            validate_registered_project_storage(config)
        except (ConfigError, OSError, ProjectRegistryError, tomllib.TOMLDecodeError):
            continue
        project = RegisteredProject(
            id=config.store_id or project_id(config.project_root),
            key=config.project_key,
            name=config.project_name or config.project_root.name,
            root=config.project_root.resolve(),
        )
        record_id = record.get("id")
        legacy_id = legacy_project_id(root)
        if record_id not in {project.id, legacy_id}:
            continue
        if project.id in seen:
            continue
        if record_id == legacy_id and _record_id_claimed_elsewhere(
            records,
            identifier=project.id,
            root=project.root,
        ):
            continue

        canonical_record = project.as_dict()
        if migrated_records[index] != canonical_record:
            migrated_records[index] = canonical_record
            changed = True
        seen.add(project.id)
        projects.append(project)

    return projects, migrated_records, changed


def _record_root(record: dict[str, Any]) -> Path | None:
    raw_root = record.get("root")
    if not isinstance(raw_root, str) or not raw_root.strip():
        return None
    return Path(raw_root).expanduser().resolve()


def _record_id_claimed_elsewhere(
    records: list[dict[str, Any]],
    *,
    identifier: str,
    root: Path,
) -> bool:
    for record in records:
        if record.get("id") != identifier:
            continue
        claimed_root = _record_root(record)
        if claimed_root is None or claimed_root != root:
            return True
    return False


def resolve_registered_project(identifier: str) -> RegisteredProject:
    for project in list_registered_projects():
        if project.id == identifier or project.key == identifier:
            return project
    raise ProjectRegistryError(f"Unknown or unavailable registered repo: {identifier}")


def validate_registered_project_storage(config: Any) -> None:
    """Require registered Workbench state to remain physically inside its repo."""
    paths = {
        ".agent-mesh": config.agent_dir,
        "config": config.config_path,
        "events": config.events_path,
        "database": config.db_path,
        "views": config.views_dir,
        "archive": config.archive_dir,
        "bodies": config.bodies_dir,
    }
    for label, path in paths.items():
        validate_registered_project_path(config.project_root, path, label=label)


def validate_registered_project_path(
    project_root: str | Path,
    path: str | Path,
    *,
    label: str,
) -> Path:
    """Resolve a Workbench path and reject containment or symlink escapes."""
    root = Path(project_root).expanduser().resolve()
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        relative = candidate.absolute().relative_to(root)
    except ValueError as exc:
        raise ProjectRegistryError(
            f"Registered repo {label} path must stay under {root}: {candidate}"
        ) from exc

    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ProjectRegistryError(
                f"Registered repo {label} path must not use symlinks: {current}"
            )

    resolved = candidate.resolve()
    if resolved != root and root not in resolved.parents:
        raise ProjectRegistryError(
            f"Registered repo {label} path must stay under {root}: {resolved}"
        )
    return resolved


def _read_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise ProjectRegistryError(f"Cannot read project registry {path}: {exc}") from exc
    return _records_from_bytes(path, payload)


def _records_from_bytes(
    path: Path,
    payload: bytes,
    *,
    max_entries: int | None = None,
) -> list[dict[str, Any]]:
    if not payload:
        return []
    try:
        data = tomllib.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ProjectRegistryError(f"Cannot read project registry {path}: {exc}") from exc
    if data.get("schema_version") != REGISTRY_SCHEMA_VERSION:
        raise ProjectRegistryError(
            f"Unsupported project registry schema in {path}; expected {REGISTRY_SCHEMA_VERSION}"
        )
    raw_projects = data.get("projects", [])
    if not isinstance(raw_projects, list):
        raise ProjectRegistryError(f"Invalid projects list in {path}")
    if max_entries is not None and len(raw_projects) > max_entries:
        raise ProjectRegistryError(
            f"Project registry exceeds its entry bound ({max_entries})"
        )
    return [dict(item) for item in raw_projects if isinstance(item, dict)]


def _write_records(path: Path, records: list[dict[str, Any]]) -> None:
    normalized = sorted(records, key=lambda item: str(item.get("root", "")))
    lines = [f"schema_version = {REGISTRY_SCHEMA_VERSION}", ""]
    for record in normalized:
        lines.extend(
            [
                "[[projects]]",
                f"id = {json.dumps(str(record.get('id', '')))}",
                f"key = {json.dumps(str(record.get('key', '')))}",
                f"name = {json.dumps(str(record.get('name', '')))}",
                f"root = {json.dumps(str(record.get('root', '')))}",
                "",
            ]
        )
    payload = "\n".join(lines)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix="projects-", suffix=".toml", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
