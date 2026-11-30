"""Private, bounded Needs You evidence; callers supply exact ask authorization.

Import functions are explicit author operations. A producer manifest is never a
read grant. Resolvers perform no network access, indexing, or canonical writes.
Display bytes are not an authorization receipt: resolve again inside the answer
writer's lock after validating the current ask and authenticated recipient.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import time

from agent_mesh.core.contract_documents import ContractReadSession, _open_contained, _identity
from agent_mesh.core.mcp_artifact_read import _validate_path
from agent_mesh.core.text_diff import MAX_DOCUMENT_BYTES, SHA256, read_text_diff

MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_MOV_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MEDIA_REFS = 8
MAX_TEXT_DIFF_ASSETS = 16
READ_SECONDS = 3.0
MEDIA_TYPES = frozenset({'image/png', 'image/jpeg', 'video/quicktime'})
_BLOB_DIR = '.agent-mesh/private/attachments/sha256'


@dataclass
class Evidence:
    status: str
    detail: str = ''
    document: dict | None = None
    images: dict[tuple[str, str], bytes] = field(default_factory=dict)
    media: list[dict] = field(default_factory=list)
    data: bytes | None = None
    media_type: str | None = None


def _text(value, label, limit=512):
    if type(value) is not str or not value or len(value.encode('utf-8')) > limit:
        raise ValueError('invalid_' + label)
    return value


def _digest(value):
    if type(value) is not str or not SHA256.fullmatch(value):
        raise ValueError('invalid_sha256')
    return value


def validate_media_ref(value) -> dict:
    if type(value) is not dict or value.keys() != {
            'schema', 'blob_sha256', 'media_type', 'size_bytes', 'label'}:
        raise ValueError('invalid_media_ref')
    if (value['schema'] != 'private_media.v1' or type(value['media_type']) is not str
            or value['media_type'] not in MEDIA_TYPES):
        raise ValueError('unsupported_media')
    _digest(value['blob_sha256'])
    _text(value['label'], 'label')
    size = value['size_bytes']
    limit = MAX_MOV_BYTES if value['media_type'] == 'video/quicktime' else MAX_IMAGE_BYTES
    if type(size) is not int or not 0 < size <= limit:
        raise ValueError('media_size_limit')
    return dict(value)


def normalize_media_refs(values) -> list[dict]:
    if values is None:
        return []
    if type(values) is not list or len(values) > MAX_MEDIA_REFS:
        raise ValueError('media_count_limit')
    refs = [validate_media_ref(value) for value in values]
    if sum(ref['size_bytes'] for ref in refs) > MAX_TOTAL_BYTES:
        raise ValueError('evidence_aggregate_limit')
    return refs


def validate_text_diff_ref(value) -> dict:
    if type(value) is not dict or value.keys() != {
            'schema', 'path', 'content_sha256', 'artifact_revision'}:
        raise ValueError('invalid_text_diff_ref')
    if value['schema'] != 'text_diff.v1':
        raise ValueError('unsupported_text_diff')
    _validate_path(value['path'])
    _digest(value['content_sha256'])
    _text(value['artifact_revision'], 'artifact_revision')
    return dict(value)


def normalize_text_diff_assets(values) -> list[dict]:
    if values is None:
        return []
    if type(values) is not list or len(values) > MAX_TEXT_DIFF_ASSETS:
        raise ValueError('asset_count_limit')
    result = []
    for value in values:
        if type(value) is not dict or value.keys() != {'path', 'content_sha256'}:
            raise ValueError('invalid_asset_pin')
        _validate_path(value['path'])
        _digest(value['content_sha256'])
        if value in result:
            raise ValueError('duplicate_asset_pin')
        result.append(dict(value))
    return result


def projected_evidence_metadata(row) -> dict:
    """Expose exact validated persisted v3 metadata, without resolving any bytes."""
    raw = json.loads(str(row['ask_evidence_json']))
    if type(raw) is not dict or not raw.keys() <= {'media_refs', 'text_diff_ref', 'text_diff_assets'}:
        raise ValueError('invalid_projected_evidence')
    result = {}
    if 'media_refs' in raw:
        result['media_refs'] = normalize_media_refs(raw['media_refs'])
    if 'text_diff_ref' in raw:
        result['text_diff_ref'] = validate_text_diff_ref(raw['text_diff_ref'])
    if 'text_diff_assets' in raw:
        result['text_diff_assets'] = normalize_text_diff_assets(raw['text_diff_assets'])
    return result


def _canonical_root(root: Path) -> Path:
    root = Path(root)
    if not root.is_absolute() or root != root.resolve():
        raise ValueError('noncanonical_root')
    return root


def _read_import(root: Path, path: str, limit: int) -> bytes:
    """Explicit author read, stable identity, no symlinks or special files."""
    root = _canonical_root(root)
    parts = tuple(path.split('/'))
    if not parts or any(p in {'', '.', '..'} for p in parts):
        raise ValueError('unsafe_import_path')
    fd = _open_contained(root, parts)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError('import_size_or_type')
        chunks, used = [], 0
        deadline = time.monotonic() + READ_SECONDS
        while True:
            if time.monotonic() >= deadline:
                raise ValueError('read_deadline')
            data = os.read(fd, min(65536, limit - used + 1))
            if not data:
                break
            used += len(data)
            if used > limit:
                raise ValueError('import_size_limit')
            chunks.append(data)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fd = _open_contained(root, parts)
    try:
        current = os.fstat(fd)
    finally:
        os.close(fd)
    if _identity(before) != _identity(after) or _identity(after) != _identity(current):
        raise ValueError('import_changed')
    result = b''.join(chunks)
    if len(result) != before.st_size:
        raise ValueError('import_changed')
    return result


def _media_signature(data: bytes, media_type: str) -> bool:
    # Signature checks identify the closed MIME family, not full codec validation.
    if media_type == 'image/png':
        return len(data) >= 24 and data.startswith(b'\x89PNG\r\n\x1a\n') and data[12:16] == b'IHDR'
    if media_type == 'image/jpeg':
        return len(data) >= 4 and data.startswith(b'\xff\xd8\xff') and data.endswith(b'\xff\xd9')
    if media_type == 'video/quicktime':
        return len(data) >= 12 and data[4:8] in {b'ftyp', b'moov', b'mdat', b'wide'}
    return False


def _blob_directory(root: Path) -> int:
    root = _canonical_root(root)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for index, part in enumerate(_BLOB_DIR.split('/')):
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            if index > 0 and stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
                raise ValueError('attachment_store_not_private')
        return fd
    except BaseException:
        os.close(fd)
        raise


def validate_media_bytes(data: bytes, *, label: str, media_type: str) -> dict:
    """Validate an explicit upload before any store write; return its exact ref."""
    if type(data) is not bytes:
        raise ValueError('invalid_media_bytes')
    ref = validate_media_ref({'schema': 'private_media.v1', 'blob_sha256': sha256(data).hexdigest(),
                              'media_type': media_type, 'size_bytes': len(data), 'label': label})
    if not _media_signature(data, media_type):
        raise ValueError('invalid_media_signature')
    return ref


def import_media_bytes(root: Path, data: bytes, *, label: str, media_type: str) -> dict:
    """Copy an explicitly selected author buffer into the project private store."""
    ref = validate_media_bytes(data, label=label, media_type=media_type)
    directory = _blob_directory(root)
    name = ref['blob_sha256']
    temporary = '.import-' + os.urandom(16).hex()
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory,
                        follow_symlinks=False)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary, dir_fd=directory)
    finally:
        os.close(directory)
    result = resolve_media(root, ref)
    if result.status != 'verified':
        raise ValueError('attachment_store_verification_failed')
    return ref


def import_media(root: Path, source_path: str | Path, *, label: str,
                 media_type: str | None = None) -> dict:
    """Explicit author-selected path; never callable with browser supplied paths."""
    source = Path(source_path)
    if not source.is_absolute():
        source = _canonical_root(root) / source
    inferred = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
                '.mov': 'video/quicktime'}.get(source.suffix.lower())
    media_type = media_type or inferred
    if media_type not in MEDIA_TYPES:
        raise ValueError('unsupported_media')
    limit = MAX_MOV_BYTES if media_type == 'video/quicktime' else MAX_IMAGE_BYTES
    data = _read_import(Path(source.anchor), source.as_posix().lstrip('/'), limit)
    return import_media_bytes(root, data, label=label, media_type=media_type)


def _read(session, path, digest, limit):
    status, _, data = session.read(path, digest, max_file_bytes=limit, require_utf8=False)
    if status != 'matching' or type(data) is not bytes:
        raise _EvidenceFailure('stale' if status == 'changed' else 'unavailable',
                               {'missing': 'missing_file', 'omitted': 'evidence_read_limit',
                                'changed': 'digest_or_identity_changed'}.get(status, 'unsafe_or_unreadable'))
    return data


class _EvidenceFailure(ValueError):
    def __init__(self, status, detail):
        self.status, self.detail = status, detail


def resolve_media(root: Path, ref: dict) -> Evidence:
    try:
        ref = validate_media_ref(ref)
        limit = MAX_MOV_BYTES if ref['media_type'] == 'video/quicktime' else MAX_IMAGE_BYTES
        session = ContractReadSession(_canonical_root(root), time.monotonic() + READ_SECONDS,
                                      max_reads=1, max_metadata_bytes=limit)
        data = _read(session, _BLOB_DIR + '/' + ref['blob_sha256'], ref['blob_sha256'],
                     limit)
        if len(data) != ref['size_bytes']:
            return Evidence('stale', 'media_size_changed')
        if not _media_signature(data, ref['media_type']):
            return Evidence('unavailable', 'invalid_media_bytes')
        return Evidence('verified', data=data, media_type=ref['media_type'])
    except _EvidenceFailure as exc:
        return Evidence(exc.status, exc.detail)
    except (OSError, ValueError, TypeError):
        return Evidence('unavailable', 'invalid_or_unreadable_media')


def resolve_action_evidence(root: Path, payload: dict) -> Evidence:
    """Fresh full bundle read. Host must authorize the exact current ask first."""
    try:
        media = normalize_media_refs(payload.get('media_refs'))
        assets = normalize_text_diff_assets(payload.get('text_diff_assets'))
        reference = payload.get('text_diff_ref')
        if reference is None and assets:
            raise ValueError('assets_without_diff')
        if reference is None and not media:
            return Evidence('no_reference')
        result = Evidence('verified')
        session = ContractReadSession(_canonical_root(root), time.monotonic() + READ_SECONDS,
                                      max_reads=1 + MAX_MEDIA_REFS + MAX_TEXT_DIFF_ASSETS,
                                      max_metadata_bytes=MAX_TOTAL_BYTES)
        for ref in media:
            limit = MAX_MOV_BYTES if ref['media_type'] == 'video/quicktime' else MAX_IMAGE_BYTES
            data = _read(session, _BLOB_DIR + '/' + ref['blob_sha256'], ref['blob_sha256'],
                         limit)
            if len(data) != ref['size_bytes']:
                return Evidence('stale', 'media_size_changed')
            if not _media_signature(data, ref['media_type']):
                raise ValueError('invalid_media_bytes')
            result.media.append({'ref': ref, 'data': data})
        if reference is not None:
            ref = validate_text_diff_ref(reference)
            data = _read(session, ref['path'], ref['content_sha256'], MAX_DOCUMENT_BYTES)
            parsed = read_text_diff(data, ref['content_sha256'])
            if parsed.status != 'parsed':
                return Evidence('unavailable', 'text_diff_' + parsed.status)
            required = {(a[side + '_path'], a[side + '_sha256'])
                        for a in parsed.document['assets'] for side in ('before', 'after')
                        if a[side + '_path'] is not None}
            grants = {(a['path'], a['content_sha256']) for a in assets}
            if not required <= grants:
                return Evidence('unavailable', 'asset_not_authorized')
            for path, digest in required:
                _validate_path(path)
                image = _read(session, path, digest, MAX_IMAGE_BYTES)
                if not any(_media_signature(image, mime) for mime in ('image/png', 'image/jpeg')):
                    raise ValueError('unsupported_diff_image')
                result.images[(path, digest)] = image
            result.document = parsed.document
        return result
    except _EvidenceFailure as exc:
        return Evidence(exc.status, exc.detail)
    except (OSError, ValueError, TypeError, KeyError):
        return Evidence('unavailable', 'invalid_or_unreadable_evidence')


def import_text_diff(root: Path, manifest_path: str, *, artifact_revision: str,
                     asset_paths: Iterable[str] = ()) -> tuple[dict, list[dict]]:
    """Bind a producer file plus independently explicitly selected image paths."""
    _validate_path(manifest_path)
    paths = list(asset_paths)
    if len(paths) > MAX_TEXT_DIFF_ASSETS or len(set(paths)) != len(paths):
        raise ValueError('asset_count_or_duplicate')
    data = _read_import(root, manifest_path, MAX_DOCUMENT_BYTES)
    ref = validate_text_diff_ref({'schema': 'text_diff.v1', 'path': manifest_path,
                                 'content_sha256': sha256(data).hexdigest(),
                                 'artifact_revision': artifact_revision})
    inventory, total = [], len(data)
    for path in paths:
        _validate_path(path)
        image = _read_import(root, path, MAX_IMAGE_BYTES)
        total += len(image)
        if total > MAX_TOTAL_BYTES:
            raise ValueError('evidence_aggregate_limit')
        inventory.append({'path': path, 'content_sha256': sha256(image).hexdigest()})
    result = resolve_action_evidence(root, {'text_diff_ref': ref, 'text_diff_assets': inventory})
    if result.status != 'verified':
        raise ValueError(result.status + ':' + result.detail)
    return ref, inventory


@dataclass(frozen=True)
class AskSnapshot:
    """Trusted authorized host data; never built from the producer document."""
    root: Path
    store_id: str
    ask_id: str
    ask_revision: str
    allowed_pins: frozenset[tuple[str, str]]
    reference: tuple[str, str, str, str] | None


def _scope_status(expected, actual, required, *, inventory_complete, final=False):
    if actual is None or (actual.root, actual.store_id, actual.ask_id) != (
            expected.root, expected.store_id, expected.ask_id):
        return 'unavailable'
    if not required <= actual.allowed_pins or not required <= expected.allowed_pins:
        return 'unavailable'
    if (actual.ask_revision, actual.reference) != (expected.ask_revision, expected.reference):
        if inventory_complete or expected.allowed_pins <= actual.allowed_pins:
            return 'stale'
        if final:
            return 'unavailable'
    return None


def resolve_text_diff(expected: AskSnapshot, current: Callable[[], AskSnapshot | None]) -> Evidence:
    """Recheck authority before/after reads; loss of relevant grant beats staleness."""
    required = {expected.reference[1:3]} if expected.reference else set()
    complete = expected.reference is None
    try:
        entry = current()
        status = _scope_status(expected, entry, required, inventory_complete=complete)
        if status:
            return Evidence(status)
        if expected.reference is None:
            return Evidence('no_reference')
        schema, path, digest, revision = expected.reference
        # Read only the independently authorized manifest to discover required pins.
        ref = validate_text_diff_ref(dict(schema=schema, path=path, content_sha256=digest,
                                         artifact_revision=revision))
        session = ContractReadSession(expected.root, time.monotonic() + READ_SECONDS,
                                      max_reads=1, max_metadata_bytes=MAX_DOCUMENT_BYTES)
        data = _read(session, path, digest, MAX_DOCUMENT_BYTES)
        parsed = read_text_diff(data, digest)
        if parsed.status != 'parsed':
            raise ValueError('invalid_diff')
        required.update((a[s + '_path'], a[s + '_sha256']) for a in parsed.document['assets']
                        for s in ('before', 'after') if a[s + '_path'] is not None)
        complete = True
        status = _scope_status(expected, entry, required, inventory_complete=True)
        if status:
            latest = _scope_status(expected, current(), required, inventory_complete=True)
            return Evidence('unavailable' if latest == 'unavailable' else status)
        result = resolve_action_evidence(expected.root, {'text_diff_ref': ref,
            'text_diff_assets': [{'path': p, 'content_sha256': d}
                                 for p, d in required if (p, d) != (path, digest)]})
    except _EvidenceFailure as exc:
        result = Evidence(exc.status, exc.detail)
    except (OSError, ValueError, TypeError):
        result = Evidence('unavailable', 'invalid_or_unreadable_evidence')
    status = _scope_status(expected, current(), required, inventory_complete=complete, final=True)
    if not status and not complete:
        status = _scope_status(expected, entry, required, inventory_complete=False, final=True)
    return Evidence(status) if status else result
