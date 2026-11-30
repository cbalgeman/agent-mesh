"""Bounded, source-only discovery for a bound instance's bootstrap context.

This is an internal service fragment, not a registered MCP tool. The embedding
host owns the session and the authorizer; callers cannot choose the instance.
"""
from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.backlog_tracking import backlog_projection_revision_sha256
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_record_content import _clean
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':')).encode('utf-8'))


def _authorize(context, authorize: Callable[..., bool] | None, *, domain: str) -> None:
    try:
        allowed = callable(authorize) and authorize(
            context, domain=domain, action='bootstrap_list',
            owner_instance=context.binding.public_instance_handle) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')


def read_bootstrap_discovery(context, *, authorize: Callable[..., bool] | None = None,
                             limit: int = 20, max_bytes: int = 16384) -> dict[str, Any]:
    """Return only owner-selected work and current relevant handoff references.

    The result is a fragment for a future bootstrap composer. It is never a
    complete ``mesh_bootstrap`` envelope or permission to expose that tool.
    """
    if (type(limit) is not int or not 1 <= limit <= 20
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 32768):
        raise BacklogAdapterError('invalid_input')
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    # Both instance-addressed selectors need a host decision before even their
    # existence or matching counts are inspected.
    _authorize(context, authorize, domain='backlog')
    _authorize(context, authorize, domain='handoff')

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

        instance_id = context.binding.instance_id
        work_rows = conn.execute(
            'SELECT * FROM backlog_items WHERE owner_instance_id=? '
            'ORDER BY priority ASC, updated_utc DESC, id ASC', (instance_id,)
        ).fetchall()
        handoff_rows = conn.execute(
            'SELECT h.handoff_id, h.revision_sha256 FROM handoffs h '
            'WHERE NOT EXISTS (SELECT 1 FROM handoffs successor '
            'WHERE successor.supersedes=h.handoff_id) AND '
            '(h.actor_instance_id=? OR EXISTS ('
            'SELECT 1 FROM handoff_references r JOIN backlog_items b '
            "ON b.id=json_extract(r.ref_json, '$.public_id') "
            'WHERE r.handoff_id=h.handoff_id AND '
            "json_extract(r.ref_json, '$.domain')='backlog' "
            'AND b.owner_instance_id=?)) '
            'ORDER BY h.event_seq DESC, h.handoff_id ASC',
            (instance_id, instance_id),
        ).fetchall()

        limitations: set[str] = set()
        assigned_work = []
        for row in work_rows[:limit]:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            def safe(field: str, bound: int) -> str:
                value = str(_clean(str(row[field] or ''), conn, context.binding,
                                   limitations, deadline))
                if len(value) > bound:
                    limitations.add('summary_truncated')
                    return value[:bound]
                return value
            assigned_work.append({
                'reference': {'kind': 'canonical_reference', 'domain': 'backlog',
                              'public_id': str(row['id']),
                              'revision_sha256': backlog_projection_revision_sha256(row)},
                'title': safe('title', 256), 'status': safe('status', 64),
                'summary': safe('summary', 1024),
            })
        resume_handoffs = [
            {'kind': 'canonical_reference', 'domain': 'handoff',
             'public_id': str(row['handoff_id']),
             'revision_sha256': str(row['revision_sha256'])}
            for row in handoff_rows[:limit]
        ]
        row_omitted_work = len(work_rows) - len(assigned_work)
        row_omitted_handoffs = len(handoff_rows) - len(resume_handoffs)
        byte_omitted_work = 0
        byte_omitted_handoffs = 0

        def build() -> dict[str, Any]:
            omissions = []
            for component, row_count, byte_count in (
                    ('assigned_work', row_omitted_work, byte_omitted_work),
                    ('resume_handoffs', row_omitted_handoffs, byte_omitted_handoffs)):
                if row_count:
                    omissions.append({'component': component, 'count': row_count,
                                      'reason': 'row_limit'})
                if byte_count:
                    omissions.append({'component': component, 'count': byte_count,
                                      'reason': 'byte_limit'})
            if limitations:
                omissions.append({'component': 'assigned_work_detail', 'count': None,
                                  'reason': 'unavailable'})
            return {'status': 'incomplete' if omissions else 'complete',
                    'assigned_work': assigned_work,
                    'resume_handoffs': resume_handoffs,
                    'omissions': omissions,
                    'diagnostics': ([{'code': 'source_warning', 'component': 'assigned_work_detail'}]
                                    if limitations else [])}

        result = build()
        while _size(result) > max_bytes and (assigned_work or resume_handoffs):
            # Trim the larger list first, retaining a deterministic prefix of
            # each native ordering and exact omitted counts.
            if len(assigned_work) >= len(resume_handoffs) and assigned_work:
                assigned_work.pop()
                byte_omitted_work += 1
            else:
                resume_handoffs.pop()
                byte_omitted_handoffs += 1
            result = build()
        if _size(result) > max_bytes:
            result = {'status': 'unavailable', 'assigned_work': [], 'resume_handoffs': [],
                      'omissions': [{'component': 'assigned_work', 'count': None,
                                     'reason': 'metadata_too_large'},
                                    {'component': 'resume_handoffs', 'count': None,
                                     'reason': 'metadata_too_large'}],
                      'diagnostics': [{'code': 'metadata_too_large', 'component': 'bootstrap_discovery'}]}
        if time.monotonic() >= deadline:
            raise BacklogAdapterError('authoritative_projection_unavailable')
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
