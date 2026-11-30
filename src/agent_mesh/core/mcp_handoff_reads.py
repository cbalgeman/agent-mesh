"""Protected exact checkpoint resume from an in-memory canonical replay."""
from __future__ import annotations

import json
import re
import sqlite3
import time
from types import SimpleNamespace
from typing import Any, Callable

from agent_mesh.core.handoff import HandoffStopLine, handoff_references
from agent_mesh.core.handoff_context import build_handoff_context, public_handoff_row, select_handoff
from agent_mesh.core.mcp_artifact_read import ArtifactReadError, _validate_path
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_context_records import _HIDDEN
from agent_mesh.core.mcp_record_content import _clean, _row, _visible
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import PROJECTION_VERSION, apply_record
from agent_mesh.store.sqlite import initialize_schema

_HOF = re.compile(r'HOF-[0-9A-HJKMNP-TV-Z]{26}')
_LINKED_FIELDS = frozenset({'reference', 'available', 'title', 'status',
    'saved_revision_sha256', 'current_revision_sha256', 'freshness',
    'priority', 'lane', 'recipient', 'attention', 'attention_origin',
    'human_pinned', 'tier', 'requires_attention', 'disposition'})
_TEXT_FIELDS = ('lane', 'objective', 'verified_completed_summary', 'stop_line',
    'next_safe_action')
_TEXT_LISTS = ('open_questions', 'assumptions', 'risks', 'unverified_notes',
    'user_steering', 'acceptance_criteria', 'constraints')


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(',', ':')).encode('utf-8'))


def _validate(request: Any) -> tuple[str, str, int]:
    if type(request) is not dict or set(request) - {'selector', 'bounds'}:
        raise BacklogAdapterError('invalid_input')
    selector = request.get('selector')
    if type(selector) is not dict or len(selector) != 1:
        raise BacklogAdapterError('invalid_input')
    name, value = next(iter(selector.items()))
    if (name not in {'handoff_id', 'lane', 'work_id'} or type(value) is not str
            or not value.strip() or value != value.strip() or len(value) > 128
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
            or (name == 'handoff_id' and not _HOF.fullmatch(value))):
        raise BacklogAdapterError('invalid_input')
    bounds = request.get('bounds', {})
    if type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}:
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 32768)
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 32768):
        raise BacklogAdapterError('invalid_input')
    return name, value, max_bytes


def read_handoff_resume(context, request: Any, *,
                        authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    name, value, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain='handoff', action='resume', selector={name: value}) is True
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
        try:
            row = select_handoff(conn, handoff_id=value if name == 'handoff_id' else '',
                                 lane=value if name == 'lane' else '',
                                 work=value if name == 'work_id' else '')
        except HandoffStopLine as exc:
            if exc.code == 'HANDOFF_NOT_FOUND':
                result = _failure('mesh_handoff_resume', 'not_found', 'record_not_found', provenance)
                context.recapture_canonical(require_unchanged=True)
                return result
            if exc.code == 'HANDOFF_LANE_AMBIGUOUS':
                raise BacklogAdapterError('operation_conflict') from None
            raise BacklogAdapterError('invalid_input') from None
        # The native context expands linked titles and checks artifact freshness.
        # Authorize every nested selector before invoking that expansion; a
        # handoff grant alone is not an artifact-read or recipient-visibility grant.
        saved = public_handoff_row(conn, row)
        for reference in handoff_references(saved):
            if reference['kind'] == 'project_artifact':
                try:
                    _validate_path(reference['path'])
                except ArtifactReadError:
                    raise BacklogAdapterError('write_not_authorized') from None
                selector = {'path': reference['path'], 'sha256': reference['revision_sha256']}
            else:
                domain, identifier = reference['domain'], reference['public_id']
                if _HIDDEN.search(identifier) or '/' in identifier or '\\' in identifier:
                    raise BacklogAdapterError('write_not_authorized')
                selected = _row(conn, domain, identifier)
                if selected is not None and not _visible(conn, domain, selected, context.binding):
                    raise BacklogAdapterError('write_not_authorized')
                selector = {'domain': domain, 'id': identifier,
                            'revision_sha256': reference['revision_sha256']}
            try:
                nested_allowed = callable(authorize) and authorize(context,
                    domain='exact_read', action='read', reference=selector) is True
            except Exception:
                nested_allowed = False
            context.recapture_canonical(require_unchanged=True)
            if not nested_allowed:
                raise BacklogAdapterError('write_not_authorized')
        snapshot = SimpleNamespace(conn=conn, event_seq=canonical.event_seq,
            source_log_sha256=canonical.source_log_sha256,
            projection_version=PROJECTION_VERSION, records=canonical.records)
        native = build_handoff_context(context.config, snapshot, row)
        if (not native['handoff']['author_instance']
                or len(native['freshness']['references']) > 24
                or len(native['linked_records']) > 24):
            result = _failure('mesh_handoff_resume', 'unavailable', 'source_unavailable', provenance)
            result['omissions'] = [{'component': 'handoff', 'count': None,
                                   'reason': 'metadata_too_large'}]
            context.recapture_canonical(require_unchanged=True)
            return result
        limitations: set[str] = set()
        handoff = dict(native['handoff'])
        def safe(value):
            return _clean(value, conn, context.binding, limitations, deadline)
        for field in _TEXT_FIELDS:
            handoff[field] = safe(handoff[field])
        for field in _TEXT_LISTS:
            if field in handoff:
                handoff[field] = [safe(value) for value in handoff[field]]
        handoff['verified_completed'] = [
            {**item, 'summary': safe(item['summary'])}
            for item in handoff['verified_completed']]
        if 'next_work' in handoff:
            handoff['next_work'] = [
                {**item, **{field: safe(item[field]) for field in
                           ('action', 'reason', 'unresolved_reason') if field in item}}
                for item in handoff['next_work']]
        linked = []
        for item in native['linked_records']:
            reference = {'kind': 'canonical_reference', 'domain': item['domain'],
                         'public_id': item['id'], 'revision_sha256': item['saved_revision_sha256']}
            detail = {key: val for key, val in {**item, 'reference': reference}.items()
                      if key in _LINKED_FIELDS}
            for field in ('title', 'status', 'priority', 'lane', 'recipient',
                          'attention', 'attention_origin', 'tier', 'disposition'):
                if field in detail:
                    detail[field] = safe(detail[field])
            linked.append(detail)
        result = _envelope('mesh_handoff_resume')
        result['snapshot'] = provenance
        result['result'] = {
            'handoff': handoff,
            'store_freshness': native['freshness']['store'],
            'repository': {'status': native['freshness']['repository']['status'],
                           'current_revision_sha256': native['freshness']['repository'].get('current_revision_sha256')},
            'references': native['freshness']['references'],
            'actionability': {'status': native['actionability']['status'],
                              'reason_codes': native['actionability']['reasons']},
            'linked_records': linked,
        }
        if limitations:
            result['status'] = 'incomplete'
            result['omissions'] = [{'component': 'record_detail', 'count': None,
                                    'reason': 'unavailable'}]
            result['diagnostics'] = [{'code': 'source_warning', 'component': 'record_detail'}]
        if _size(result) > max_bytes:
            result = _failure('mesh_handoff_resume', 'unavailable', 'source_unavailable', provenance)
            result['omissions'] = [{'component': 'handoff', 'count': None,
                                   'reason': 'metadata_too_large'}]
            result['diagnostics'] = [{'code': 'metadata_too_large', 'component': 'handoff'}]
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
