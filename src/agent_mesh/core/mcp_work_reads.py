"""Snapshot-bound native outcome export for protected internal MCP adapters."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_host import LockedSessionContext
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.core.work_outcomes import build_work_outcome_export
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


def _validate(request: Any) -> tuple[str, int, int]:
    if (type(request) is not dict or set(request) - {'work_id', 'bounds'}
            or type(request.get('work_id')) is not str
            or not 1 <= len(request['work_id']) <= 128 or not request['work_id'].strip()):
        raise BacklogAdapterError('invalid_input')
    bounds = request.get('bounds', {})
    if type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}:
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 16384)
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError('invalid_input')
    return request['work_id'], limit, max_bytes


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':')).encode('utf-8'))


def _count(value: dict[str, Any]) -> int:
    work = value.get('work') or {}
    bindings = value.get('native_attribution_bindings') or {}
    return (len(work.get('links', []))
            + sum(len(bindings.get(key, [])) for key in ('active', 'history', 'unknown'))
            + sum(len(value.get(key, [])) for key in
                  ('contributions', 'reviews', 'corrections', 'decisions')))


def read_work_outcomes(context: LockedSessionContext, request: Any, *,
                       authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Return the frozen native export within one bounded full tool envelope.

    Authorization explicitly covers this project-private native export, whose
    attribution IDs are intentional. This is not recipient-filtered work context.
    The host supplies authorization; tool arguments cannot select or override it.
    No canonical events, disk projection, recovery or native usage are written.
    """
    work_id, limit, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain='work_outcomes', action='read', item_id=work_id) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    provenance = _provenance(context, canonical)
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    started = time.monotonic()
    # CPU/query work also has a ceiling; the final recapture enforces the tighter
    # original host deadline and proves the result still names this exact prefix.
    conn.set_progress_handler(lambda: int(time.monotonic() - started > 5), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() - started > 5:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)

        def build(effective_limit: int, *, original_count: int | None = None):
            native = build_work_outcome_export(conn, work_id=work_id,
                                               repository=provenance, limit=effective_limit)
            native['request'].update(limit=limit, effective_limit=effective_limit,
                                     max_bytes=max_bytes)
            native['omitted']['byte_limit'] = (0 if original_count is None else
                                               max(0, original_count - _count(native)))
            if original_count is not None:
                native['complete'] = False
                native['context_status'] = 'incomplete'
                native['diagnostics'].append('Additional records omitted by byte limit.')
            result = _envelope('mesh_work_outcomes')
            result['snapshot'] = provenance
            result['result'] = native
            if not native['complete']:
                result['status'] = 'incomplete'
                result['omissions'] = [
                    {'component': name, 'count': count,
                     'reason': 'byte_limit' if name == 'byte_limit' else 'row_limit'}
                    for name, count in native['omitted'].items() if count
                ]
                if not result['omissions']:
                    result['omissions'] = [{'component': 'native_export', 'count': None,
                                           'reason': 'byte_limit'}]
            return result

        result = build(limit)
        if _size(result) > max_bytes:
            original_count = _count(result['result'])
            low, high, fitted = 1, limit, None
            while low <= high:
                candidate_limit = (low + high) // 2
                candidate = build(candidate_limit, original_count=original_count)
                if _size(candidate) <= max_bytes:
                    fitted, low = candidate, candidate_limit + 1
                else:
                    high = candidate_limit - 1
            if fitted is None:
                result = _failure('mesh_work_outcomes', 'unavailable',
                                  'source_unavailable', provenance)
                result['omissions'] = [{'component': 'native_export', 'count': None,
                                       'reason': 'metadata_too_large'}]
                if _size(result) > max_bytes:
                    result['snapshot'] = None
            else:
                result = fitted
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
