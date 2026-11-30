"""Prefix-verified, selector-bound change reads for a trusted MCP session.

This deliberately does not turn the event log into a general subscription. A
change is consumed only when its relationship to the selected work, request,
or bound instance is established at both sides of the event. Unknown material
events stop the scan; they never become an apparently current cursor.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.hashing import SENTINEL_PREV_HASH, canonical_json, hash_event_line
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_context_records import message_visible, public_record
from agent_mesh.core.mcp_host import HostBoundaryError, LockedSessionContext
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import _infer_ref_type, apply_record
from agent_mesh.store.sqlite import initialize_schema

_SCAN_LIMIT = 512
# Reviewed no-op event kinds may be added here only with a source-level proof
# that they cannot change any selected work/instance/request closure.
_SAFE_IRRELEVANT_KINDS: frozenset[str] = frozenset()
_REQUEST_LIFECYCLE_KINDS = frozenset({
    'dispatch_policy_frozen', 'dispatch_run_planned', 'dispatch_run_blocked',
    'dispatch_lease_acquired', 'dispatch_lease_released',
    'dispatch_run_started', 'dispatch_run_completed', 'dispatch_run_failed',
    'dispatch_run_terminated', 'dispatch_retry_exhausted',
    'agent_instance_launch_bound', 'agent_instance_launch_released',
})
_EVENT_DOMAINS = {
    'backlog_item_upserted': 'backlog', 'backlog_link_added': 'backlog',
    'backlog_event_recorded': 'backlog', 'req_created': 'request',
    'req_status_changed': 'request', 'req_hygiene_changed': 'request',
    'req_claimed': 'request', 'req_unclaimed': 'request',
    'res_posted': 'response', 'message_ref_added': 'message',
    'decision_proposed': 'decision', 'decision_metadata_updated': 'decision',
    'decision_accepted': 'decision', 'decision_rejected': 'decision',
    'decision_revisited': 'decision', 'decision_retired': 'decision',
    'decision_superseded': 'decision', 'decision_verification_recorded': 'decision',
    'decision_drift_detected': 'decision',
    'review_assurance_recorded': 'review_assurance',
    'review_assurance_flagged': 'review_assurance',
    'review_assurance_retired': 'review_assurance',
    'agent_ruling_recorded': 'agent_ruling', 'agent_ruling_revised': 'agent_ruling',
    'agent_ruling_withdrawn': 'agent_ruling',
    'agent_ruling_acknowledged': 'agent_ruling',
    'agent_ruling_challenged': 'agent_ruling',
    'human_action_created': 'human_action', 'human_action_revised': 'human_action',
    'human_action_withdrawn': 'human_action', 'human_action_reopened': 'human_action',
    'human_action_responded': 'human_action', 'human_action_resolved': 'human_action',
    'human_action_curated': 'human_action',
    'human_action_human_pin_released': 'human_action',
    'handoff_written': 'handoff',
}
_ALIASES = {'req': 'request', 'res': 'response', 'review_request': 'request',
            'review_response': 'response', 'proposed_decision': 'decision'}
_REF_DOMAINS = frozenset({'backlog', 'request', 'response', 'decision',
                          'review_assurance', 'agent_ruling', 'human_action', 'handoff'})
_PRIVATE_DOMAINS = frozenset({'request', 'response', 'review_assurance',
                              'agent_ruling', 'human_action'})
_CLOSURE_LIMIT = 512


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _size(value: Any) -> int:
    return len(canonical_json(value))


def _validate(request: Any) -> tuple[dict[str, Any], str | None, int, int]:
    if type(request) is not dict or set(request) - {
            'work_ids', 'reply_request_ids', 'for_current_instance', 'cursor', 'bounds'}:
        raise BacklogAdapterError('invalid_input')
    work, replies, current = (request.get('work_ids'), request.get('reply_request_ids'),
                              request.get('for_current_instance'))
    if (type(work) is not list or type(replies) is not list or type(current) is not bool
            or len(work) > 8 or len(replies) > 16 or not (work or replies or current)):
        raise BacklogAdapterError('invalid_input')
    for values in (work, replies):
        if (any(type(value) is not str or not 1 <= len(value) <= 128
                or value != value.strip() or any(ord(c) < 32 for c in value)
                for value in values) or len(set(values)) != len(values)):
            raise BacklogAdapterError('invalid_input')
    cursor = request.get('cursor')
    if cursor is not None and (type(cursor) is not str or not 1 <= len(cursor) <= 4096):
        raise BacklogAdapterError('invalid_input')
    bounds = request.get('bounds', {})
    if type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}:
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 16384)
    if (type(limit) is not int or not 1 <= limit <= 200 or type(max_bytes) is not int
            or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError('invalid_input')
    return {'work_ids': sorted(work), 'reply_request_ids': sorted(replies),
            'for_current_instance': current}, cursor, limit, max_bytes


def _cursor_material(context: LockedSessionContext, selector: dict[str, Any],
                     lines: list[bytes], seq: int) -> dict[str, Any]:
    prefix = b''.join(lines[:seq])
    return {'version': 1,
            'store': _digest([context.binding.project_key, context.binding.store_id]),
            'scope': _digest([context.binding.expected_authority_sha256,
                              context.binding.instance_id]),
            'selector': _digest(selector), 'event_seq': seq,
            'source_prefix_sha256': hashlib.sha256(prefix).hexdigest(),
            'event_sha256': hash_event_line(lines[seq - 1]) if seq else SENTINEL_PREV_HASH}


def _encode_cursor(context: LockedSessionContext, material: dict[str, Any]) -> dict[str, Any]:
    body = canonical_json(material)
    tag = context.sign_change_cursor(body)
    return {'opaque': base64.urlsafe_b64encode(body + tag).decode('ascii'), 'version': 1}


def _decode_cursor(context: LockedSessionContext, value: str) -> dict[str, Any] | None:
    try:
        raw = base64.b64decode(value, altchars=b'-_', validate=True)
        body, tag = raw[:-32], raw[-32:]
        if not context.verify_change_cursor(body, tag):
            return None
        parsed = json.loads(body)
        if (type(parsed) is not dict or set(parsed) != {'version', 'store', 'scope',
                'selector', 'event_seq', 'source_prefix_sha256', 'event_sha256'}
                or type(parsed['event_seq']) is not int or parsed['event_seq'] < 0
                or parsed['version'] != 1):
            return None
        return parsed
    except (ValueError, UnicodeError, TypeError, KeyError):
        return None


def _refs(value: Any) -> set[tuple[str, str]] | None:
    if value is None:
        return set()
    if isinstance(value, str):
        value = {'type': _infer_ref_type(value), 'value': value}
    if isinstance(value, dict):
        domain = _ALIASES.get(value.get('domain') or value.get('type'),
                              value.get('domain') or value.get('type'))
        identifier = value.get('public_id') or value.get('value')
        if domain in {'origin', 'commit', 'feedback', None}:
            return set()
        if domain in _REF_DOMAINS and type(identifier) is str:
            return {(domain, identifier)}
        return None
    if isinstance(value, list):
        result: set[tuple[str, str]] = set()
        for item in value:
            found = _refs(item)
            if found is None:
                return None
            result.update(found)
        return result
    return None


def _selected_closure(conn, selector: dict[str, Any], binding) -> set[tuple[str, str]] | None:
    """Resolve visible typed links as a finite graph at one exact event prefix.

    The same closure is computed before and after every scanned event. It follows
    direct work links, reverse message refs, replies, assurance/ruling links,
    actions and handoffs. Hidden records cannot become traversal bridges.
    """
    selected: set[tuple[str, str]] = set()
    queue: list[tuple[str, str]] = []

    def add(domain: str, identifier: str) -> bool:
        if domain not in _REF_DOMAINS or type(identifier) is not str or not identifier:
            raise ValueError('unresolved_reference')
        key = domain, identifier
        if key in selected:
            return False
        if len(selected) >= _CLOSURE_LIMIT:
            raise ValueError('unresolved_reference')
        visible = public_record(conn, domain, identifier, binding=binding,
                                _include_evidence=False)
        if visible is None:
            if domain in _PRIVATE_DOMAINS:
                return False
            raise ValueError('unresolved_reference')
        selected.add(key)
        queue.append(key)
        return True

    try:
        for identifier in selector['work_ids']:
            add('backlog', identifier)
        for identifier in selector['reply_request_ids']:
            add('request', identifier)
        if selector['for_current_instance']:
            for row in conn.execute('SELECT id FROM backlog_items WHERE owner_instance_id=?',
                                    (binding.instance_id,)):
                add('backlog', row['id'])
            for row in conn.execute("SELECT * FROM messages WHERE kind='request'"):
                if message_visible(conn, row, binding):
                    add('request', row['id'])

        while True:
            while queue:
                domain, identifier = queue.pop()
                if domain == 'backlog':
                    row = conn.execute('SELECT refs_json FROM backlog_items WHERE id=?',
                                       (identifier,)).fetchone()
                    raw = json.loads(row['refs_json'] or '[]') if row else []
                    refs = _refs(raw)
                    if refs is None:
                        raise ValueError('unresolved_reference')
                    for link in conn.execute('SELECT ref_type,ref_value FROM backlog_item_links '
                                             'WHERE item_id=?', (identifier,)):
                        extra = _refs({'type': link['ref_type'], 'value': link['ref_value']})
                        if extra is None:
                            raise ValueError('unresolved_reference')
                        refs.update(extra)
                    for ref in refs:
                        add(*ref)
                    for row in conn.execute('SELECT DISTINCT m.id,m.kind FROM messages m '
                                            'JOIN message_refs r ON r.message_id=m.id '
                                            "WHERE r.ref_type='backlog' AND r.ref_value=?",
                                            (identifier,)):
                        if row['kind'] in {'request', 'response'}:
                            add(row['kind'], row['id'])
                elif domain == 'request':
                    for row in conn.execute("SELECT id FROM messages WHERE kind='response' "
                                            'AND request_id=?', (identifier,)):
                        add('response', row['id'])
                    for row in conn.execute('SELECT assurance_id FROM review_assurances '
                                            'WHERE request_id=?', (identifier,)):
                        add('review_assurance', row['assurance_id'])
                    for row in conn.execute('SELECT ruling_id FROM agent_rulings '
                                            'WHERE request_id=?', (identifier,)):
                        add('agent_ruling', row['ruling_id'])
                elif domain == 'response':
                    for row in conn.execute('SELECT assurance_id FROM review_assurances '
                                            'WHERE originating_response_id=?', (identifier,)):
                        add('review_assurance', row['assurance_id'])
                elif domain == 'review_assurance':
                    for row in conn.execute('SELECT replacement_assurance_id FROM '
                                            'review_assurance_lifecycle WHERE assurance_id=? '
                                            'AND replacement_assurance_id IS NOT NULL',
                                            (identifier,)):
                        add('review_assurance', row['replacement_assurance_id'])

            changed = False
            for row in conn.execute('SELECT action_id,source_ref_json,assumption_refs_json,'
                                    'evidence_refs_json FROM human_actions'):
                if ('human_action', row['action_id']) in selected:
                    continue
                refs: set[tuple[str, str]] = set()
                for field in ('source_ref_json', 'assumption_refs_json', 'evidence_refs_json'):
                    value = _refs(json.loads(row[field]))
                    if value is None:
                        raise ValueError('unresolved_reference')
                    refs.update(value)
                if refs & selected:
                    changed = add('human_action', row['action_id']) or changed
            for row in conn.execute('SELECT handoff_id,ref_json FROM handoff_references'):
                if ('handoff', row['handoff_id']) in selected:
                    continue
                refs = _refs(json.loads(row['ref_json']))
                if refs is None:
                    raise ValueError('unresolved_reference')
                if refs & selected:
                    changed = add('handoff', row['handoff_id']) or changed
            if not changed:
                return selected
    except (TypeError, ValueError, sqlite3.Error):
        return None


def _relation(domain: str, identifier: str, closure: set[tuple[str, str]],
              selector: dict[str, Any], binding, actor_instance_id: str) -> bool:
    if (domain, identifier) in closure:
        return True
    return selector['for_current_instance'] and actor_instance_id == binding.instance_id


def _subject(conn, record: dict[str, Any]) -> tuple[str, str] | None:
    kind = record['kind']
    domain = _EVENT_DOMAINS.get(kind)
    if kind in _REQUEST_LIFECYCLE_KINDS:
        payload = record.get('payload', {})
        request_id = payload.get('input_message_id') or payload.get('request_id')
        run_id = payload.get('run_id')
        if not request_id and run_id:
            row = conn.execute('SELECT input_message_id FROM dispatch_runs WHERE run_id=?',
                               (run_id,)).fetchone()
            request_id = row['input_message_id'] if row else None
        if not request_id and payload.get('policy_id'):
            row = conn.execute('SELECT request_id FROM dispatch_policies WHERE policy_id=?',
                               (payload['policy_id'],)).fetchone()
            request_id = row['request_id'] if row else None
        if type(request_id) is str and request_id:
            return 'request', request_id
    if domain is None:
        return None
    identifier = str(record.get('entity_id') or '')
    if domain == 'message':
        identifier = str(record.get('payload', {}).get('source_message_id') or identifier)
        row = conn.execute('SELECT kind FROM messages WHERE id=?', (identifier,)).fetchone()
        domain = row['kind'] if row and row['kind'] in {'request', 'response'} else ''
    elif domain == 'decision':
        row = conn.execute('SELECT human_id FROM decisions WHERE dec_ulid=? OR human_id=?',
                           (identifier, identifier)).fetchone()
        identifier = row['human_id'] if row else ''
    return (domain, identifier) if domain and identifier else None


def _change_kind(kind: str) -> str:
    if kind == 'res_posted':
        return 'created'
    if kind in _REQUEST_LIFECYCLE_KINDS:
        return 'lifecycle_changed'
    if kind.endswith(('_created', '_proposed', '_written', '_recorded')) or kind == 'backlog_item_upserted':
        return 'created' if kind in {'req_created', 'res_posted', 'decision_proposed',
                                    'handoff_written', 'human_action_created'} else 'revised'
    if kind.endswith(('_link_added', '_ref_added')):
        return 'linked'
    if kind.endswith(('_link_removed', '_ref_removed')):
        return 'unlinked'
    if kind in {'review_assurance_flagged', 'decision_drift_detected'}:
        return 'invalidated'
    if kind.startswith(('req_', 'human_action_')):
        return 'lifecycle_changed'
    return 'revised'


def read_changes(context: LockedSessionContext, request: Any, *,
                 authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Return prompt, bounded changes or a fail-closed continuation state.

    Cursor integrity is protected by host-owned durable keying. A key rotation
    invalidates old cursors and requires a fresh scoped baseline.
    """
    selector, opaque, limit, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    provenance = _provenance(context, canonical)
    try:
        allowed = callable(authorize) and authorize(
            context, domain='changes', action='read', selector=dict(selector)) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    try:
        context.sign_change_cursor(b'')
    except HostBoundaryError:
        context.recapture_canonical(require_unchanged=True)
        return _failure('mesh_changes', 'unavailable', 'source_unavailable', provenance)
    lines = canonical.source_bytes.splitlines(keepends=True)
    if len(lines) != canonical.event_seq or len(canonical.records) != canonical.event_seq:
        raise BacklogAdapterError('authoritative_projection_unavailable')
    if opaque is None:
        start = canonical.event_seq
    else:
        parsed = _decode_cursor(context, opaque)
        if parsed is None or parsed['event_seq'] > canonical.event_seq or parsed != _cursor_material(
                context, selector, lines, parsed['event_seq']):
            context.recapture_canonical(require_unchanged=True)
            return _failure('mesh_changes', 'invalid', 'invalid_cursor', provenance)
        start = parsed['event_seq']
    result = _envelope('mesh_changes')
    result['snapshot'] = provenance
    result['result'] = {'changes': [], 'next_cursor': _encode_cursor(context,
        _cursor_material(context, selector, lines, start)),
        'scan_remaining': False, 'caught_up_at_snapshot': start == canonical.event_seq}
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    deadline = time.monotonic() + 4.5
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    position, reason = start, None
    try:
        initialize_schema(conn)
        for record in canonical.records[:start]:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            apply_record(dict(record), context.config, conn=conn, require_next=True,
                         manage_transaction=False)
        for work_id in selector['work_ids']:
            if public_record(conn, 'backlog', work_id, binding=context.binding) is None:
                context.recapture_canonical(require_unchanged=True)
                return _failure('mesh_changes', 'not_found', 'record_not_found', provenance)
        for request_id in selector['reply_request_ids']:
            if public_record(conn, 'request', request_id, binding=context.binding) is None:
                context.recapture_canonical(require_unchanged=True)
                return _failure('mesh_changes', 'not_found', 'record_not_found', provenance)
        if start == canonical.event_seq:
            if _size(result) > max_bytes:
                return _failure('mesh_changes', 'unavailable', 'source_unavailable', provenance)
            context.recapture_canonical(require_unchanged=True)
            return result
        for record in canonical.records[start:start + _SCAN_LIMIT]:
            if time.monotonic() >= deadline:
                reason = 'scan_limit'
                break
            kind = record['kind']
            before_closure = _selected_closure(conn, selector, context.binding)
            if before_closure is None:
                reason = 'unresolved_reference'
                break
            before_subject = _subject(conn, record)
            before = (_relation(*before_subject, before_closure, selector, context.binding,
                                str(record.get('actor_instance_id') or ''))
                      if before_subject else False)
            apply_record(dict(record), context.config, conn=conn, require_next=True,
                         manage_transaction=False)
            after_closure = _selected_closure(conn, selector, context.binding)
            if after_closure is None:
                reason = 'unresolved_reference'
                break
            after_subject = _subject(conn, record)
            subject = after_subject or before_subject
            if subject is None:
                if kind not in _SAFE_IRRELEVANT_KINDS:
                    reason = 'unresolved_reference'
                    break
                position = record['event_seq']
                continue
            after = _relation(*subject, after_closure, selector, context.binding,
                              str(record.get('actor_instance_id') or ''))
            if before or after:
                visible = public_record(conn, *subject, binding=context.binding)
                if visible is None:
                    # Private linked material never contributes a count or ID.
                    if subject[0] in {'request', 'response', 'human_action',
                                      'review_assurance', 'agent_ruling'}:
                        position = record['event_seq']
                        continue
                    reason = 'unresolved_reference'
                    break
                change = {'event': {'event_id': record['event_id'],
                                    'event_seq': record['event_seq'], 'kind': kind},
                          'subject': visible['reference'],
                          'kind': ('unlinked' if before and not after else
                                   _change_kind(kind))}
                candidate = dict(result)
                candidate['result'] = dict(result['result'])
                candidate['result']['changes'] = [*result['result']['changes'], change]
                candidate['result']['next_cursor'] = _encode_cursor(context,
                    _cursor_material(context, selector, lines, record['event_seq']))
                if len(candidate['result']['changes']) > limit or _size(candidate) > max_bytes:
                    reason = 'row_limit' if len(candidate['result']['changes']) > limit else 'byte_limit'
                    break
                result = candidate
            position = record['event_seq']
        if reason is None and position < canonical.event_seq:
            reason = 'scan_limit'
        result['result']['next_cursor'] = _encode_cursor(context,
            _cursor_material(context, selector, lines, position))
        result['result']['scan_remaining'] = position < canonical.event_seq
        result['result']['caught_up_at_snapshot'] = position == canonical.event_seq
        if reason:
            result['status'] = 'incomplete'
            result['omissions'] = [{'component': 'changes', 'count': None,
                                    'reason': reason}]
            result['diagnostics'] = [{'code': 'unresolved_reference' if reason == 'unresolved_reference'
                                      else 'bounded_result', 'component': 'changes'}]
        if _size(result) > max_bytes:
            return _failure('mesh_changes', 'unavailable', 'source_unavailable', provenance)
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
