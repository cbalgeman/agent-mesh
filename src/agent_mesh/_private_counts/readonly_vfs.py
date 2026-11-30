"""Private native VFS; register explicitly at selected startup only."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import threading

import _sqlite3

from .native_pins import BUILD_PINS


NAME = "agent_mesh_offline_ro_v1"
HERE = Path(__file__).resolve().parent
SOURCE = HERE / "readonly_vfs.c"
ARTIFACT = HERE / "readonly_vfs.dylib"
RECEIPT = HERE / "readonly_vfs.build.json"
_registration = None
_lock = threading.Lock()


class VFSUnavailable(RuntimeError):
    """The explicitly built native helper cannot be safely admitted."""


def _digest(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
            raise VFSUnavailable("unbounded helper input")
        data = os.read(fd, maximum + 1)
        current = os.fstat(fd)
        def stamp(row):
            return row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns
        if len(data) != info.st_size or stamp(current) != stamp(info):
            raise VFSUnavailable("changed helper input")
        return hashlib.sha256(data).hexdigest(), data
    finally:
        os.close(fd)




def register():
    """Admit and register the fixed sibling artifact during trusted setup only."""
    global _registration
    with _lock:
        if _registration is not None:
            return NAME
        try:
            receipt_sha, receipt_bytes = _digest(RECEIPT, 65536)
            if receipt_sha != BUILD_PINS['receipt_sha256']:
                raise VFSUnavailable('private native receipt mismatch')
            receipt = json.loads(receipt_bytes)
            expected = {
                "schema": "agent-mesh.offline-readonly-vfs-build.v1",
                "source_sha256": _digest(SOURCE, 1024 * 1024)[0],
                "artifact_sha256": _digest(ARTIFACT, 1024 * 1024)[0],
                "sqlite_extension_sha256": _digest(Path(_sqlite3.__file__), 16 * 1024 * 1024)[0],
                "sqlite_version": _sqlite3.sqlite_version,
            }
            if (any(receipt.get(key) != value for key, value in expected.items())
                    or any(BUILD_PINS.get(key) != value for key, value in expected.items())):
                raise VFSUnavailable("helper build receipt does not match")
            sqlite = ctypes.CDLL(_sqlite3.__file__)
            native = ctypes.CDLL(str(ARTIFACT))
            initialize = native.agent_mesh_offline_ro_register
            initialize.argtypes = [ctypes.c_void_p] * 5
            initialize.restype = ctypes.c_int
            symbols = [sqlite.sqlite3_vfs_find, sqlite.sqlite3_vfs_register, sqlite.sqlite3_malloc64,
                       sqlite.sqlite3_uri_key, sqlite.sqlite3_uri_parameter]
            result = initialize(*(ctypes.cast(symbol, ctypes.c_void_p) for symbol in symbols))
            if result != 0:
                raise VFSUnavailable("private VFS registration refused")
            # Keep code and its originating SQLite library alive with VFS pointers.
            _registration = sqlite, native
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise VFSUnavailable("native offline reader unavailable") from exc
        return NAME


def registered():
    """Read setup state only. Never load code on the request path."""
    return _registration is not None


