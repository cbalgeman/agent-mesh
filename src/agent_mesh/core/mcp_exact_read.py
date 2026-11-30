"""Internal exact reads with snapshot/content-bound UTF-8 continuations."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from typing import Any

from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_schema_registry import DECISION_DIGEST, DECISION_SCHEMA, decision_schema_bytes
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema

_DOMAINS = {'decision', 'backlog', 'request', 'response', 'review_assurance',
            'human_action', 'agent_ruling', 'handoff', 'dispatch', 'instance'}
_HASH = re.compile(r'[0-9a-f]{64}')
_CONTINUATION = 'agent-mesh.mcp-read-continuation.v1'


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _validate(request):
    if type(request) is not dict or set(request) - {'reference', 'offset_bytes', 'max_bytes', 'continuation'}:
        raise BacklogAdapterError('invalid_input')
    ref = request.get('reference')
    if type(ref) is not dict:
        raise BacklogAdapterError('invalid_input')
    if set(ref) == {'domain', 'id', 'revision_sha256'}:
        valid = (ref['domain'] in _DOMAINS if type(ref['domain']) is str else False)
        valid = valid and type(ref['id']) is str and 1 <= len(ref['id']) <= 128
        digest = ref['revision_sha256']
    elif set(ref) == {'path', 'sha256'}:
        path = ref['path']
        valid = (type(path) is str and 1 <= len(path) <= 4096 and not path.startswith('/')
                 and not re.match(r'[A-Za-z]:', path) and '\\' not in path and '\0' not in path
                 and '..' not in path.split('/'))
        digest = ref['sha256']
    elif set(ref) == {'kind', 'schema', 'revision_sha256'}:
        valid = ref == {'kind': 'schema_document', 'schema': DECISION_SCHEMA, 'revision_sha256': DECISION_DIGEST}
        digest = ref['revision_sha256']
    else:
        raise BacklogAdapterError('invalid_input')
    if not valid or type(digest) is not str or not _HASH.fullmatch(digest):
        raise BacklogAdapterError('invalid_input')
    offset, budget = request.get('offset_bytes', 0), request.get('max_bytes', 16384)
    if type(offset) is not int or not 0 <= offset <= 67108864 or type(budget) is not int or not 1024 <= budget <= 16384:
        raise BacklogAdapterError('invalid_input')
    continuation = request.get('continuation')
    if offset == 0:
        if 'continuation' in request:
            raise BacklogAdapterError('invalid_input')
    elif (type(continuation) is not dict or set(continuation) != {
            'schema', 'expected_store_id', 'expected_source_log_sha256', 'expected_content_sha256'}
            or continuation['schema'] != _CONTINUATION
            or type(continuation['expected_store_id']) is not str
            or not 1 <= len(continuation['expected_store_id']) <= 128
            or any(type(continuation[k]) is not str or not _HASH.fullmatch(continuation[k])
                   for k in ('expected_source_log_sha256', 'expected_content_sha256'))):
        raise BacklogAdapterError('invalid_input')
    return ref, offset, budget, continuation


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8'))


def _bounded_failure(status, code, snapshot, budget, current_reference=None):
    result = _failure('mesh_read', status, code, snapshot)
    if current_reference is not None:
        result['recovery'] = {'kind': 'agent_read', 'reference': current_reference}
    if _size(result) > budget:
        result['recovery'] = None
    if _size(result) > budget:
        result['snapshot'] = None
    return result


def _page(content, reference, format_name, provenance, offset, budget, limitations):
    try:
        content.decode('utf-8')
        content[:offset].decode('utf-8')
    except UnicodeDecodeError:
        raise BacklogAdapterError('invalid_input') from None
    if offset > len(content):
        raise BacklogAdapterError('invalid_input')
    digest = _sha(content)

    def build(length):
        text = content[offset:offset + length].decode('utf-8', errors='ignore')
        returned = text.encode('utf-8')
        end = offset + len(returned)
        result = _envelope('mesh_read')
        result['snapshot'] = provenance
        result['result'] = {'reference': reference, 'format': format_name, 'content': text,
            'content_revision_sha256': digest, 'returned_sha256': _sha(returned),
            'offset_bytes': offset, 'returned_bytes': len(returned),
            'next_offset_bytes': end if end < len(content) else None, 'total_bytes': len(content)}
        if end < len(content):
            result['omissions'].append({'component': 'content', 'count': len(content) - end, 'reason': 'byte_limit'})
        if limitations:
            result['omissions'].append({'component': 'record_detail', 'count': None, 'reason': 'unavailable'})
            result['diagnostics'].append({'code': 'source_warning', 'component': 'record_detail'})
        if result['omissions']:
            result['status'] = 'incomplete'
        return result

    if len(content) - offset <= budget:
        complete = build(len(content) - offset)
        if _size(complete) <= budget:
            return complete
    low, high, fitted = 0, min(len(content) - offset, budget), None
    while low <= high:
        count = (low + high) // 2
        candidate = build(count)
        if _size(candidate) <= budget:
            fitted, low = candidate, count + 1
        else:
            high = count - 1
    if fitted is None or (offset < len(content) and fitted['result']['returned_bytes'] == 0):
        result = _bounded_failure('unavailable', 'source_unavailable', provenance, budget)
        result['omissions'] = [{'component': 'content', 'count': None, 'reason': 'metadata_too_large'}]
        return result
    return fitted


def read_exact(context, request: Any, *, authorize=None):
    from agent_mesh.core.mcp_artifact_read import ArtifactReadError, read_artifact_bytes
    from agent_mesh.core.mcp_record_content import RecordContentError, record_content

    ref, offset, budget, continuation = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    provenance = _provenance(context, canonical)
    try:
        allowed = callable(authorize) and authorize(context, domain='exact_read', action='read', reference=dict(ref)) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    deadline, conn = time.monotonic() + 5, None
    try:
        if 'path' in ref:
            content = read_artifact_bytes(context.config.project_root, ref['path'], ref['sha256'], deadline=deadline)
            reference = {'kind': 'project_artifact', 'path': ref['path'], 'revision_sha256': ref['sha256']}
            format_name, limitations = 'utf8', []
        elif ref.get('kind') == 'schema_document':
            content, reference = decision_schema_bytes(), dict(ref)
            format_name, limitations = 'json_schema', []
        else:
            conn = sqlite3.connect(':memory:')
            conn.row_factory = sqlite3.Row
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            initialize_schema(conn)
            for record in canonical.records:
                if time.monotonic() >= deadline:
                    raise BacklogAdapterError('authoritative_projection_unavailable')
                apply_record(dict(record), context.config, conn=conn, require_next=True, manage_transaction=False)
            selected = record_content(conn, ref['domain'], ref['id'], ref['revision_sha256'],
                binding=context.binding, config=context.config, records=canonical.records,
                deadline=deadline, context=context, authorize=authorize)
            if selected is None:
                context.recapture_canonical(require_unchanged=True)
                return _bounded_failure('not_found', 'record_not_found', provenance, budget)
            content, reference = selected['content'], selected['reference']
            format_name, limitations = selected['format'], selected.get('limitations', [])
            if selected['content_revision_sha256'] != _sha(content):
                raise BacklogAdapterError('authoritative_projection_unavailable')
        if type(content) is not bytes or len(content) > 67108864:
            raise BacklogAdapterError('authoritative_projection_unavailable')
        if continuation and (continuation['expected_store_id'] != provenance['store_id']
                or continuation['expected_source_log_sha256'] != provenance['source_log_sha256']
                or continuation['expected_content_sha256'] != _sha(content)):
            context.recapture_canonical(require_unchanged=True)
            return _bounded_failure('invalid', 'stale_artifact' if 'path' in ref else 'stale_subject', provenance, budget)
        result = _page(content, reference, format_name, provenance, offset, budget, limitations)
        context.recapture_canonical(require_unchanged=True)
        return result
    except (ArtifactReadError, RecordContentError) as exc:
        context.recapture_canonical(require_unchanged=True)
        code = getattr(exc, 'code', str(exc))
        mapping = {'invalid_input': ('invalid', 'invalid_input'), 'access_denied': ('denied', 'access_denied'),
                   'stale_artifact': ('invalid', 'stale_artifact'), 'stale_subject': ('invalid', 'stale_subject'),
                   'stale_reference': ('invalid', 'stale_subject'),
                   'invalid_record_reference': ('invalid', 'invalid_input'),
                   'unsupported_record_revision': ('unsupported', 'unsupported_operation'),
                   'unsupported_record_domain': ('unsupported', 'unsupported_operation'),
                   'unsupported_contract_version': ('unsupported', 'unsupported_operation'),
                   'unsupported_operation': ('unsupported', 'unsupported_operation')}
        status, code = mapping.get(code, ('unavailable', 'source_unavailable'))
        return _bounded_failure(status, code, provenance, budget, getattr(exc, 'current_reference', None))
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        if conn is not None:
            conn.close()
