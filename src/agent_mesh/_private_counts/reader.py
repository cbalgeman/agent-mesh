"""Offline selected Library count with a retained send-boundary witness.

No HTTP authority is inferred here. ``project`` and ``db_path`` are trusted
server setup, never request input. ``selection_current()`` must return exactly
True only while the frozen registry/config selection remains authoritative.
Call finalize immediately before releasing bytes, inside the prepare context.
Release the final read transaction at the immutable sender decision, before
transport I/O. Context exit closes remaining descriptors. Freshness is defined
at that decision, not at eventual delivery. This deliberately refuses WAL.

Trusted setup must explicitly register the sibling native read-only VFS before
requests. An unavailable helper refuses; the default VFS is never a fallback.
Only SQLite's stock unix VFS opens/closes DB descriptors, preserving its POSIX
lock bookkeeping across concurrent connections. No raw DB fd cache is used.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat
import time

from agent_mesh import document_library as library


from . import readonly_vfs
from . import summary as _summary

SCHEMA = "agent-mesh.offline-library-count.v1"
MAX_DATABASE_BYTES = 256 * 1024 * 1024
MAX_QUERY_SECONDS = 1.0
MAX_VM_STEPS = 1_000_000
MAX_PREPARED_SECONDS = 30.0


def _payload(status, count=None):
    result = {"schema": SCHEMA, "status": status}
    if status != "denied":
        result.update(count=count if status == "complete" else None,
                      omitted=0 if status == "complete" else None)
    return result


def _identity(info):
    return info.st_dev, info.st_ino


def _file_stamp(info):
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_directory(path):
    """Open every component no-follow; return fd and physical ancestor chain."""
    if not path.is_absolute() or ".." in path.parts:
        raise OSError("noncanonical setup path")
    if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        raise OSError("no physical path support")
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    chain = [_identity(os.fstat(fd))]
    try:
        for part in path.parts[1:]:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            chain.append(_identity(os.fstat(fd)))
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise OSError("wrong physical kind")
        return fd, tuple(chain)
    except BaseException:
        os.close(fd)
        raise


def _file_binding(path):
    """No DB open/close here: fstatat through a no-follow directory walk."""
    parent, chain = _open_directory(path.parent)
    try:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("wrong database physical kind")
        if not 100 <= info.st_size <= MAX_DATABASE_BYTES:
            raise OSError("unbounded database")
        return chain, _file_stamp(info)
    finally:
        os.close(parent)


class LibraryRead:
    """One trusted selected project/store; no registry or Library write helpers."""

    def __init__(self, project, db_path, selection_current):
        self.project = project
        self.db_path = Path(db_path)
        self.selection_current = selection_current

    @contextmanager
    def prepare(self, query_string):
        prepared = _Prepared(self)
        try:
            prepared._prepare(query_string)
            yield prepared
        finally:
            prepared._close()


class _Prepared:
    def __init__(self, owner):
        self.owner = owner
        self.payload = _payload("incomplete")
        self.db = None
        self.root_fd = None
        self.closed = False
        self.finalized = False
        self.started = time.monotonic()
        self.deadline = self.started
        self.steps = 0

    def _selection_current(self):
        try:
            return self.owner.selection_current() is True
        except Exception:
            return False

    def _budget(self):
        self.deadline = time.monotonic() + MAX_QUERY_SECONDS
        self.steps = 0

    def _progress(self):
        self.steps += 1000
        return int(self.steps > MAX_VM_STEPS or time.monotonic() > self.deadline)

    def _physical(self):
        root, root_chain = _open_directory(self.owner.project.root)
        try:
            if root_chain != self.root_chain or _identity(os.fstat(root)) != _identity(os.fstat(self.root_fd)):
                raise OSError("root replaced")
        finally:
            os.close(root)
        chain, stamp = _file_binding(self.owner.db_path)
        if chain != self.file_chain or stamp != self.file_stamp:
            raise OSError("database replaced or changed")
        self._rollback_files()
        expected = f"{self.file_stamp[0]}:{self.file_stamp[1]}"
        if self.db.execute("PRAGMA main.agent_mesh_offline_binding").fetchone() != (expected,):
            raise OSError("SQL connection physical binding not verified")

    def _rollback_files(self):
        for suffix in ("-wal", "-shm", "-journal"):
            try:
                os.lstat(str(self.owner.db_path) + suffix)
            except FileNotFoundError:
                continue
            raise OSError("journal state not quiescent")

    def _snapshot(self):
        self.db.execute("BEGIN")
        # Establish a fresh read snapshot before sampling data_version. The
        # retained rollback read lock protects this witness through release.
        rows = self.db.execute("""
            SELECT r.root_id, r.root_device, r.root_inode,
                   r.authority_revision, r.scan_generation
            FROM root_grants r JOIN library_generation_coverage c
              USING (root_id, root_device, root_inode, authority_revision, scan_generation)
            WHERE r.scope_kind='project' AND r.project_id=? AND r.resolved_path=?
              AND r.status='active' AND r.browse_enabled=1 AND r.index_enabled=1
              AND r.scan_generation>0 AND r.scan_state='complete' AND r.last_error=''
              AND c.unknown=0 AND c.sealed=1 AND NOT EXISTS (
                SELECT 1 FROM scan_queue q WHERE q.root_id=r.root_id)
            LIMIT 2
        """, (self.owner.project.id, str(self.owner.project.root))).fetchall()
        if len(rows) != 1:
            raise ValueError("selection not fully qualified")
        witness = tuple(rows[0])
        if witness[1:3] != _identity(os.fstat(self.root_fd)):
            raise OSError("grant physical binding changed")
        if self.db.execute("PRAGMA main.journal_mode").fetchone() != ("delete",):
            raise OSError("unsupported journal mode")
        version = self.db.execute("PRAGMA main.data_version").fetchone()[0]
        count = _summary.selected_count(self.db, self.owner.project)
        if type(count) is not int or count < 0:
            raise ValueError("count not fully qualified")
        self._physical()
        return witness, version, count

    def _prepare(self, query_string):
        if (type(query_string) is not str
                or query_string != "project=" + self.owner.project.id
                or not self._selection_current()):
            self.payload = _payload("denied")
            return
        try:
            if not readonly_vfs.registered():
                raise OSError("native offline VFS not registered at setup")
            self.root_fd, self.root_chain = _open_directory(self.owner.project.root)
            self.file_chain, self.file_stamp = _file_binding(self.owner.db_path)
            self._rollback_files()
            self._budget()
            uri = self.owner.db_path.as_uri() + "?mode=ro&vfs=" + readonly_vfs.NAME
            self.db = sqlite3.connect(uri, uri=True,
                                      timeout=0, isolation_level=None)
            for category, limit in (
                (sqlite3.SQLITE_LIMIT_LENGTH, 1024 * 1024),
                (sqlite3.SQLITE_LIMIT_SQL_LENGTH, 256 * 1024),
                (sqlite3.SQLITE_LIMIT_COLUMN, 128),
                (sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 128),
                (sqlite3.SQLITE_LIMIT_ATTACHED, 0),
                (sqlite3.SQLITE_LIMIT_VDBE_OP, 100_000),
            ):
                self.db.setlimit(category, limit)
            self.db.set_progress_handler(self._progress, 1000)
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA temp_store=MEMORY")
            self.db.execute("PRAGMA mmap_size=0")
            self.db.execute("PRAGMA cache_size=-2048")
            self.witness, self.version, self.count = self._snapshot()
            self.db.execute("ROLLBACK")
            if not self._selection_current():
                self._refuse("denied")
                return
            self.payload = _payload("complete", self.count)
        except (OSError, ValueError, MemoryError, sqlite3.Error, library.DocumentLibraryError):
            self._refuse("incomplete")

    def _refuse(self, status):
        self.payload = _payload(status)
        if self.db is not None:
            self.db.set_progress_handler(None, 0)
            self.db.rollback()

    def finalize(self):
        """Revalidate immediately before first output; never reuse initial bytes."""
        if self.closed:
            return _payload("stale")
        if not self._selection_current():
            self._refuse("denied")
        elif self.payload["status"] == "complete":
            try:
                if time.monotonic() - self.started > MAX_PREPARED_SECONDS:
                    raise ValueError("prepared witness expired")
                self._budget()
                if not self.finalized:
                    witness, version, count = self._snapshot()
                    if (witness, version, count) != (self.witness, self.version, self.count):
                        raise ValueError("prepared witness changed")
                    self.finalized = True
                else:
                    self._physical()
                if not self._selection_current():
                    self._refuse("denied")
                else:
                    self.payload = _payload("complete", self.count)
            except (OSError, ValueError, MemoryError, sqlite3.Error, library.DocumentLibraryError):
                self._refuse("stale")
        return dict(self.payload)

    def release(self):
        """Invalidate this decision and unlock before any transport can stall."""
        self.closed = True
        if self.db is not None:
            try:
                self.db.set_progress_handler(None, 0)
                self.db.rollback()
            except Exception:
                # A failed rollback must not carry a read lock into output.
                try:
                    self.db.close()
                finally:
                    self.db = None
                raise

    def _close(self):
        self.closed = True
        if self.db is not None:
            # close rolls back any retained read transaction, including failures.
            self.db.close()
        if self.root_fd is not None:
            os.close(self.root_fd)
