"""Bounded, recipient-filtered search over one verified canonical projection."""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.agent_instances import instance_full_record_revision
from agent_mesh.core.external_native_attribution import DISPATCH_REVISION_DOMAIN, canonical_record_revision
from agent_mesh.core.human_actions import human_action_reference_freshness
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_record_content import _SPECS, _clean, _visible
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema

_DOMAINS = frozenset(_SPECS)
_TEXT = {
    'decision': ('title',), 'backlog': ('title', 'summary'),
    'request': ('title', 'summary'), 'response': ('title', 'summary'),
    'review_assurance': ('disposition',), 'human_action': ('ask', 'reason'),
    'agent_ruling': ('question', 'ruling'), 'handoff': ('objective',),
    'dispatch': ('classification', 'status'), 'instance': ('label',),
}
_STATUS = {
    'decision': 'status', 'backlog': 'status', 'request': 'status', 'response': 'status',
    'review_assurance': 'disposition', 'human_action': 'state',
    'agent_ruling': 'lifecycle_state', 'handoff': 'lane',
    'dispatch': 'status', 'instance': 'status',
}


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':')).encode('utf-8'))


def _validate(request: Any) -> tuple[str, tuple[str, ...], str, int, int]:
    if type(request) is not dict or set(request) - {'query', 'domains', 'mode', 'bounds'}:
        raise BacklogAdapterError('invalid_input')
    query, domains = request.get('query'), request.get('domains')
    if (type(query) is not str or not 1 <= len(query) <= 1024 or not query.strip()
            or type(domains) is not list or not 1 <= len(domains) <= 10
            or any(type(domain) is not str or domain not in _DOMAINS for domain in domains)):
        raise BacklogAdapterError('invalid_input')
    mode, bounds = request.get('mode', 'text'), request.get('bounds', {})
    if (type(mode) is not str or mode not in {'exact', 'text'}
            or type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}):
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 16384)
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError('invalid_input')
    return query, tuple(dict.fromkeys(domains)), mode, limit, max_bytes


def _reference(conn, domain: str, public_id: str, row) -> dict[str, str]:
    if domain == 'instance':
        revision = instance_full_record_revision(conn, row)
    elif domain == 'dispatch':
        revision = canonical_record_revision(DISPATCH_REVISION_DOMAIN, row)
    else:
        revision = human_action_reference_freshness(conn, {'kind': 'canonical_reference',
            'domain': domain, 'public_id': public_id, 'revision_sha256': ''})['current_revision_sha256']
    if not revision:
        raise BacklogAdapterError('authoritative_projection_unavailable')
    return {'kind': 'canonical_reference', 'domain': domain,
            'public_id': public_id, 'revision_sha256': revision}


def read_search(context, request: Any, *,
                authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    query, domains, mode, limit, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    for domain in domains:
        try:
            allowed = callable(authorize) and authorize(
                context, domain=domain, action='search') is True
        except Exception:
            allowed = False
        context.recapture_canonical(require_unchanged=True)
        if not allowed:
            raise BacklogAdapterError('write_not_authorized')
    provenance = _provenance(context, canonical)
    deadline = time.monotonic() + 5
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)
        needle = query.casefold()
        total, matches = 0, []
        redactions: set[str] = set()
        for domain in domains:
            table, id_column = _SPECS[domain]
            for row in conn.execute(f'SELECT * FROM {table} ORDER BY {id_column}'):
                if time.monotonic() >= deadline:
                    raise BacklogAdapterError('authoritative_projection_unavailable')
                if not _visible(conn, domain, row, context.binding):
                    continue
                public_id = str(row[id_column])
                if domain in {'request', 'response'} and row['kind'] != domain:
                    continue
                limitations: set[str] = set()
                text = [str(_clean(str(row[field] or ''), conn, context.binding,
                                   limitations, deadline)) for field in _TEXT[domain]]
                if not (any(needle == value.casefold() for value in (public_id, *text)) if mode == 'exact'
                        else any(needle in value.casefold() for value in (public_id, *text))):
                    continue
                total += 1
                if len(matches) >= limit:
                    continue
                redactions.update(limitations)
                reference = _reference(conn, domain, public_id, row)
                state = str(_clean(str(row[_STATUS[domain]] or ''), conn,
                                   context.binding, redactions, deadline))
                matches.append({'reference': reference, 'title': text[0][:256],
                                'status': state[:64],
                                'summary': (text[1] if len(text) > 1 else '')[:1024]})

        def build(count: int) -> dict[str, Any]:
            result = _envelope('mesh_search')
            result['snapshot'] = provenance
            result['result'] = {'matches': matches[:count], 'matching_total': total}
            omitted = total - count
            if omitted:
                result['status'] = 'incomplete'
                result['omissions'] = [{'component': 'matches', 'count': omitted,
                                        'reason': 'row_limit' if count == limit else 'byte_limit'}]
                result['diagnostics'] = [{'code': 'bounded_result', 'component': 'matches'}]
            if redactions:
                result['status'] = 'incomplete'
                result['omissions'].append({'component': 'record_detail', 'count': None,
                                            'reason': 'unavailable'})
                result['diagnostics'].append({'code': 'source_warning', 'component': 'record_detail'})
            return result

        result = build(len(matches))
        if _size(result) > max_bytes:
            for count in range(len(matches) - 1, -1, -1):
                candidate = build(count)
                if _size(candidate) <= max_bytes:
                    result = candidate
                    break
            else:
                result = _failure('mesh_search', 'unavailable', 'source_unavailable', provenance)
                result['omissions'] = [{'component': 'matches', 'count': None,
                                       'reason': 'metadata_too_large'}]
                result['diagnostics'] = [{'code': 'metadata_too_large', 'component': 'matches'}]
                if _size(result) > max_bytes:
                    result['snapshot'] = None
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
