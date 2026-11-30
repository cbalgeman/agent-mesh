"""Bounded, view-only read of an explicitly selected local text file.

This reader has no Library, project, registry, index, or canonical-state input.
It does not remember a path or create an agent-readable document identity.
"""

from __future__ import annotations

import hashlib
import errno
import os
import stat
from contextlib import ExitStack
from pathlib import Path


MAX_EXPLICIT_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_EXPLICIT_PATH_BYTES = 32 * 1024
_MEDIA_TYPES = {
    ".md": "text/markdown",
    ".markdown": "text/markdown",
    ".txt": "text/plain",
}


class ExplicitDocumentViewError(RuntimeError):
    """Content-safe refusal; ``code`` is suitable for an HTTP error response."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _local_component(value: str) -> str:
    """Return an exact leaf name suitable for a single descriptor-relative operation."""
    name = os.path.basename(value)
    if name != value or name in {"", ".", ".."} or "\x00" in name:
        raise OSError(errno.EINVAL, "Expected one local filename component")
    return name


def _selected_child(parent_prefix: str, component: str) -> tuple[str, str]:
    """Bind one unchanged filename to the lexical path of the open parent."""
    # The root prefix starts at "/" and subsequent prefixes come only from
    # children visited through the corresponding no-follow directory fd.
    candidate = os.path.normpath(os.path.join(parent_prefix, component))
    if not candidate.startswith(parent_prefix):
        raise OSError(errno.EINVAL, "The selected path left its parent directory")
    name = _local_component(candidate[len(parent_prefix):])
    if name != component:
        raise OSError(errno.EINVAL, "The selected filename changed during normalization")
    return name, candidate + "/"


def _selected_path(path: str | Path) -> tuple[str, tuple[str, ...], str]:
    if not isinstance(path, (str, Path)):
        raise ExplicitDocumentViewError("invalid_path", "Select one absolute local file path.")
    raw = os.fspath(path)
    try:
        path_bytes = len(raw.encode("utf-8"))
    except UnicodeEncodeError:
        raise ExplicitDocumentViewError(
            "invalid_path", "Select one absolute local file path."
        ) from None
    if (
        not raw.startswith("/")
        or "\x00" in raw
        or path_bytes > MAX_EXPLICIT_PATH_BYTES
    ):
        raise ExplicitDocumentViewError("invalid_path", "Select one absolute local file path.")
    parts = tuple(raw.split("/")[1:])
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ExplicitDocumentViewError("invalid_path", "Select one absolute local file path.")
    suffix = Path(parts[-1]).suffix.casefold()
    if suffix not in _MEDIA_TYPES:
        raise ExplicitDocumentViewError(
            "unsupported_type", "Only UTF-8 Markdown and plain-text files can be viewed."
        )
    return raw, parts, _MEDIA_TYPES[suffix]


def _identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _verify_open_chain(chain: list[tuple[int, str, int]], file_fd: int) -> None:
    """Check each pathname still names the descriptor opened beneath its parent."""

    # Check upward last as well: replacing an ancestor while the leaf is being
    # verified must not make an orphaned descriptor look like the live path.
    for sequence in (chain, reversed(chain)):
        for parent_fd, name, child_fd in sequence:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            opened = os.fstat(child_fd)
            if _identity(named) != _identity(opened):
                raise ExplicitDocumentViewError(
                    "changed", "The selected file changed during the read. Select it again."
                )
    if chain[-1][2] != file_fd:  # pragma: no cover - descriptor-chain invariant
        raise ExplicitDocumentViewError("changed", "The selected file changed during the read.")


def view_document_path(path: str | Path) -> dict[str, object]:
    """Read one OS-readable regular text file without modifying or indexing it.

    Symbolic links, including intermediate components, are refused. A future
    user-selected symlink flow needs an explicit target-identity contract; this
    function never silently follows one or limits reads to registered roots.
    """

    raw, parts, media_type = _selected_path(path)
    nofollow = getattr(os, "O_NOFOLLOW", None)
    directory = getattr(os, "O_DIRECTORY", None)
    if nofollow is None or directory is None:
        raise ExplicitDocumentViewError(
            "unavailable", "Safe local file viewing is unavailable on this platform."
        )
    cloexec = getattr(os, "O_CLOEXEC", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    search = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY))
    chain: list[tuple[int, str, int]] = []
    selected: os.stat_result | None = None
    try:
        with ExitStack() as opened:
            parent_fd = os.open("/", search | directory | cloexec)
            opened.callback(os.close, parent_fd)
            parent_prefix = "/"
            for index, component in enumerate(parts):
                name, parent_prefix = _selected_child(parent_prefix, component)
                leaf = index == len(parts) - 1
                flags = nofollow | cloexec
                if leaf:
                    selected = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                    if stat.S_ISLNK(selected.st_mode):
                        raise OSError(errno.ELOOP, "The selected file is a symbolic link")
                    if not stat.S_ISREG(selected.st_mode) or selected.st_mode & 0o111:
                        raise ExplicitDocumentViewError(
                            "unsupported_file", "Select a regular, non-executable text file."
                        )
                    flags |= os.O_RDONLY | nonblock
                else:
                    flags |= search | directory
                child_fd = os.open(name, flags, dir_fd=parent_fd)
                opened.callback(os.close, child_fd)
                chain.append((parent_fd, name, child_fd))
                parent_fd = child_fd
            file_fd = parent_fd
            before = os.fstat(file_fd)
            if selected is None or _identity(before) != _identity(selected):
                raise ExplicitDocumentViewError(
                    "changed", "The selected file changed during the read. Select it again."
                )
            if before.st_size > MAX_EXPLICIT_DOCUMENT_BYTES:
                raise ExplicitDocumentViewError(
                    "oversized", "The selected text file exceeds the 2 MiB viewing limit."
                )
            chunks: list[bytes] = []
            remaining = MAX_EXPLICIT_DOCUMENT_BYTES + 1
            while remaining:
                chunk = os.read(file_fd, min(64 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            after = os.fstat(file_fd)
            if (
                _identity(before) != _identity(after)
                or len(data) != after.st_size
                or len(data) > MAX_EXPLICIT_DOCUMENT_BYTES
            ):
                raise ExplicitDocumentViewError(
                    "changed", "The selected file changed during the read. Select it again."
                )
            _verify_open_chain(chain, file_fd)
            try:
                content = data.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise ExplicitDocumentViewError(
                    "unsupported_encoding", "The selected file is not valid UTF-8 text."
                ) from None
            if "\x00" in content:
                raise ExplicitDocumentViewError(
                    "unsupported_content", "The selected file is not plain text."
                )
    except OSError:
        # No path or source bytes are included in API-visible failures.
        raise ExplicitDocumentViewError(
            "unavailable", "The selected local file is unavailable or changed."
        ) from None

    return {
        "schema": "explicit-document-view.v1",
        "privacy_class": "sensitive_private",
        "view_only": True,
        "source_modified": False,
        "indexed": False,
        "remembered": False,
        "agent_access_changed": False,
        "document": {
            "title": parts[-1],
            "physical_path": raw,
            "size_bytes": len(data),
            "content_sha256": hashlib.sha256(data).hexdigest(),
            "media_type": media_type,
        },
        "read": {
            "readable": True,
            "read_state": "current",
            "content": content,
        },
    }
