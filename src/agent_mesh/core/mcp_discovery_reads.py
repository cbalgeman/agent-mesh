"""Protected D043 decision preflight read over one verified canonical prefix.

The embedding host owns the bound session, authorizer, lock and source snapshot.
This module does not register an MCP tool or open a second store.
"""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.decision_applicability import (
    DecisionApplicabilityBudgetExceeded, DecisionPathError,
    evaluate_decision_applicability, normalize_candidate_paths,
)
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':')).encode('utf-8'))


def _validate(request: Any) -> tuple[tuple[str, ...], int, int]:
    if type(request) is not dict or set(request) - {'paths', 'bounds'}:
        raise BacklogAdapterError('invalid_input')
    paths = request.get('paths')
    if (type(paths) is not list or not 1 <= len(paths) <= 64
            or any(type(path) is not str or '\\' in path
                   or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
                   for path in paths)):
        raise BacklogAdapterError('invalid_input')
    bounds = request.get('bounds', {})
    if type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}:
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 16384)
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError('invalid_input')
    try:
        selected = normalize_candidate_paths(paths)
    except DecisionPathError:
        raise BacklogAdapterError('invalid_input') from None
    if not selected:
        raise BacklogAdapterError('invalid_input')
    return selected, limit, max_bytes


def _unavailable(snapshot: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    result = _failure('mesh_preflight', 'unavailable', 'source_unavailable', snapshot)
    result['omissions'] = [{'component': 'decisions', 'count': None, 'reason': 'unavailable'}]
    if _size(result) > max_bytes:
        result['snapshot'] = None
    return result


def _row_within_schema(row: dict[str, Any]) -> bool:
    limits = {'title': 256, 'status': 64, 'tier': 64,
              'configured_enforcement': 64, 'effective_enforcement': 64,
              'evaluation_status': 64, 'applicability_scope': 64}
    if any(type(row[key]) is not str or not 1 <= len(row[key]) <= bound
           for key, bound in limits.items()):
        return False
    arrays = {'matches': (64, 4096), 'required_checks': (64, 1024),
              'verification_commands': (64, 4096), 'warnings': (32, 1024)}
    for key, (count, text_bound) in arrays.items():
        values = row[key]
        if type(values) is not list or len(values) > count:
            return False
        if key == 'matches':
            if any(type(match) is not dict or set(match) != {'path', 'pattern'}
                   or any(value is not None and (type(value) is not str or not 1 <= len(value) <= text_bound)
                          for value in match.values()) for match in values):
                return False
        elif any(type(value) is not str or not 1 <= len(value) <= text_bound for value in values):
            return False
    return row['would_block'] is None or type(row['would_block']) is bool


def read_preflight(context, request: Any, *,
                   authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Return bounded native rule applicability without interpreting it as approval.

    Partial output remains explicitly incomplete. An evaluator failure never
    becomes an empty applicable-decision list.
    """
    paths, limit, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain='decision', action='preflight', paths=paths) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    provenance = _provenance(context, canonical)
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    deadline = time.monotonic() + 5
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)
        try:
            evaluated, decisions = evaluate_decision_applicability(
                conn, paths, max_operations=250_000, max_result_items=20_000,
                max_estimated_bytes=2 * 1024 * 1024)
        except DecisionApplicabilityBudgetExceeded:
            context.recapture_canonical(require_unchanged=True)
            return _unavailable(provenance, max_bytes)
        rows = []
        for item in decisions:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            row = conn.execute('SELECT * FROM decisions WHERE human_id=?', (item['id'],)).fetchone()
            if row is None:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            revision = decision_revision_sha_from_projection(conn, row)
            public = {
                'reference': {'kind': 'canonical_reference', 'domain': 'decision',
                              'public_id': item['id'], 'revision_sha256': revision},
                'title': item['title'], 'status': item['status'], 'tier': item['tier'],
                'configured_enforcement': item['configured_enforcement'],
                'effective_enforcement': item['effective_enforcement'],
                'evaluation_status': item['evaluation_status'],
                'applicability_scope': item['applicability_scope'],
                'matches': item['matches'], 'required_checks': item['required_checks'],
                'verification_commands': item['verification_commands'],
                'warnings': item['warnings'], 'would_block': item['would_block'],
            }
            if not _row_within_schema(public):
                context.recapture_canonical(require_unchanged=True)
                return _unavailable(provenance, max_bytes)
            rows.append(public)
        def build(count: int) -> dict[str, Any]:
            result = _envelope('mesh_preflight')
            result['snapshot'] = provenance
            result['result'] = {'decisions': rows[:count], 'paths_evaluated': list(evaluated)}
            omitted = len(rows) - count
            if omitted:
                result['status'] = 'incomplete'
                result['omissions'] = [{'component': 'decisions', 'count': omitted,
                                        'reason': 'row_limit' if count == limit else 'byte_limit'}]
                result['diagnostics'] = [{'code': 'bounded_result', 'component': 'decisions'}]
            return result
        result = build(min(len(rows), limit))
        if _size(result) > max_bytes:
            # Only a fitting prefix may be returned. A large decision or path
            # metadata must fail closed; no truncation of an individual rule.
            for count in range(min(len(rows), limit) - 1, -1, -1):
                candidate = build(count)
                if _size(candidate) <= max_bytes:
                    result = candidate
                    break
            else:
                result = _unavailable(provenance, max_bytes)
                result['omissions'] = [{'component': 'decisions', 'count': None,
                                       'reason': 'metadata_too_large'}]
                result['diagnostics'] = [{'code': 'metadata_too_large', 'component': 'decisions'}]
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
