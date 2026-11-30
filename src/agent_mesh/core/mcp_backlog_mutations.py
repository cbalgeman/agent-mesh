"""Protected create/set-fields adapters with exact durable request recovery.

No transport or authorization policy lives here. The host supplies ordinary
write permission; canonical append still owns attention and transition gates.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import json
import re
import sqlite3
from typing import Any

from agent_mesh.core.agent_instances import resolve_agent_instance_from_records
from agent_mesh.core.backlog_tracking import backlog_projection_revision_sha256
from agent_mesh.core.events import EventProtocolError, append_event, utc_now
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest, prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema

_REQUEST_SCHEMA = 'agent-mesh.mcp-work-request.v1'
_FIELDS = {'title': 256, 'summary': 8192, 'status': 64, 'priority': 16, 'owner_instance': 128,
    'lane': 128, 'item_type': 128, 'root_cause_summary': 8192, 'architectural_category': 128,
    'launch_scope': 128, 'release_phase': 128, 'production_state': 128, 'disposition': 128,
    'notes': 16384, 'workflow_origin': 128}
_REF_TYPES = {'request', 'response', 'backlog', 'decision', 'review_request', 'review_response', 'origin'}


def _validate(request, action):
    required = {'operation_key', 'fields'} if action == 'create' else {
        'operation_key', 'work_id', 'expected_revision_sha256', 'action', 'fields', 'reason'}
    if type(request) is not dict or set(request) != required:
        raise BacklogAdapterError('invalid_input')
    if type(request['operation_key']) is not str:
        raise BacklogAdapterError('invalid_input')
    fields = request['fields']
    permitted = set(_FIELDS) | ({'refs'} if action == 'create' else set())
    if type(fields) is not dict or not fields or set(fields) - permitted:
        raise BacklogAdapterError('invalid_input')
    if action == 'create' and 'title' not in fields:
        raise BacklogAdapterError('invalid_input')
    for key, value in fields.items():
        if key != 'refs' and (type(value) is not str or not 1 <= len(value) <= _FIELDS[key]):
            raise BacklogAdapterError('invalid_input')
    if 'refs' in fields:
        refs = fields['refs']
        if (type(refs) is not list or len(refs) > 48 or any(type(ref) is not dict
                or set(ref) != {'type', 'value'} or type(ref['type']) is not str
                or ref['type'] not in _REF_TYPES or type(ref['value']) is not str
                or not 1 <= len(ref['value']) <= 256 for ref in refs)):
            raise BacklogAdapterError('invalid_input')
    if 'owner_instance' in fields and (fields['owner_instance'].startswith('AI-') or not re.fullmatch(
            r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', fields['owner_instance'])):
        raise BacklogAdapterError('invalid_input')
    if 'workflow_origin' in fields and fields['workflow_origin'] not in {
            'self-hosting', 'runtime-integration', 'external-input'}:
        raise BacklogAdapterError('invalid_input')
    if action == 'update' and (request['action'] != 'set_fields'
            or type(request['work_id']) is not str or not 1 <= len(request['work_id']) <= 128
            or type(request['reason']) is not str or not 1 <= len(request['reason']) <= 1024
            or type(request['expected_revision_sha256']) is not str
            or not re.fullmatch('[0-9a-f]{64}', request['expected_revision_sha256'])):
        raise BacklogAdapterError('invalid_input')
    normalized_input_digest(request)
    return json.loads(json.dumps(request, allow_nan=False))


@contextmanager
def _projection(snapshot, through_seq):
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in snapshot.records[:through_seq]:
            apply_record(dict(record), snapshot.config, conn=conn, require_next=True, manage_transaction=False)
        yield conn
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()


def _compose(snapshot, request, action, *, item_id, through_seq, metadata):
    from agent_mesh.core.backlog_service import backlog_payload_from_row, compose_backlog_payload
    with _projection(snapshot, through_seq) as conn:
        row = conn.execute('SELECT * FROM backlog_items WHERE id=?', (item_id,)).fetchone()
        if action == 'create':
            if row is not None:
                raise BacklogAdapterError('reconciliation_required')
            existing = None
        else:
            if row is None:
                raise BacklogAdapterError('record_not_found')
            if backlog_projection_revision_sha256(row) != request['expected_revision_sha256']:
                raise BacklogAdapterError('revision_conflict')
            existing = backlog_payload_from_row(row)
    changes = dict(request['fields'])
    owner = changes.pop('owner_instance', None)
    if owner is not None:
        try:
            instance = resolve_agent_instance_from_records(snapshot.records[:through_seq], owner)
        except Exception:
            raise BacklogAdapterError('owner_unavailable') from None
        if instance is None or instance.status != 'active' or owner.lower() not in instance.aliases:
            raise BacklogAdapterError('owner_unavailable')
        changes['owner_instance_id'] = instance.id
    payload = compose_backlog_payload(existing, changes, item_id=item_id)
    payload['write_intent'] = action
    payload[OPERATION_PAYLOAD_KEY] = metadata
    payload['mcp_request'] = {'schema': _REQUEST_SCHEMA, 'input': request}
    return payload


def _receipt(binding, snapshot, action, proof, *, replayed, derived_available):
    event = snapshot.records[proof['event_seq'] - 1]
    capsule = event['payload'].get('mcp_request')
    if type(capsule) is not dict or set(capsule) != {'schema', 'input'} or capsule['schema'] != _REQUEST_SCHEMA:
        raise BacklogAdapterError('reconciliation_required')
    try:
        request = _validate(capsule['input'], action)
        metadata = prepare_operation_binding(binding, snapshot, domain='backlog', action=action,
            operation_key=request['operation_key'], normalized_input=request)
        if (metadata != event['payload'][OPERATION_PAYLOAD_KEY]
                or metadata['normalized_input_sha256'] != proof['normalized_input_sha256']
                or event['thread_id'] != proof['entity_id']
                or (action == 'update' and request['work_id'] != proof['entity_id'])):
            raise BacklogAdapterError('reconciliation_required')
        expected = _compose(snapshot, request, action, item_id=proof['entity_id'],
                            through_seq=proof['event_seq'] - 1, metadata=metadata)
        actual = {k: v for k, v in event['payload'].items() if k != 'review_gate'}
        if actual != expected:
            raise BacklogAdapterError('reconciliation_required')
    except Exception:
        raise BacklogAdapterError('reconciliation_required') from None
    # Existing apply_record validates any append-added review_gate. The exact
    # committed row revision comes from this prefix, never current mutable state.
    with _projection(snapshot, proof['event_seq']) as conn:
        row = conn.execute('SELECT * FROM backlog_items WHERE id=?', (proof['entity_id'],)).fetchone()
        if row is None:
            raise BacklogAdapterError('reconciliation_required')
        revision = backlog_projection_revision_sha256(row)
    return {'schema': 'agent-mesh.mcp-operation-receipt.v1',
        'operation_key': request['operation_key'], 'domain': 'backlog', 'action': action,
        'normalized_input_sha256': proof['normalized_input_sha256'],
        'commit_state': 'committed' if derived_available else 'committed_derived_unavailable',
        'derived_state': 'available' if derived_available else 'unavailable',
        'result_references': [{'kind': 'canonical_reference', 'domain': 'backlog',
            'public_id': proof['entity_id'], 'revision_sha256': revision}],
        'events': [{'event_id': event['event_id'], 'event_seq': event['event_seq'], 'kind': event['kind']}],
        'stages': [], 'replayed': replayed}


def resolve_backlog_work_operation(context, action, operation_key):
    if action not in {'create', 'update'}:
        raise BacklogAdapterError('unsupported_operation')
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain='backlog', action=action,
                             operation_key=operation_key)
    if proof['status'] == 'not_found':
        return None
    return _receipt(context.binding, context.snapshot, action, proof, replayed=True, derived_available=True)


def _mutate(context, supplied, action, authorize):
    from agent_mesh.core.backlog_service import allocate_backlog_id, upsert_backlog_item
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    metadata = prepare_operation_binding(binding, snapshot, domain='backlog', action=action,
        operation_key=request['operation_key'], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain='backlog', action=action,
        operation_key=request['operation_key'], expected_input_sha256=metadata['normalized_input_sha256'])
    if proof['status'] == 'event_proven':
        return _receipt(binding, snapshot, action, proof, replayed=True, derived_available=True)
    try:
        allowed = callable(authorize) and authorize(context, domain='backlog', action=action,
            item_id=request.get('work_id')) is True
    except Exception:
        allowed = False
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    context.recapture_canonical(require_unchanged=True)
    occurred_utc = utc_now()
    if action == 'create':
        with _projection(snapshot, len(snapshot.records)) as conn:
            item_ids = [row['id'] for row in conn.execute('SELECT id FROM backlog_items')]
        item_id = allocate_backlog_id(item_ids, occurred_utc=occurred_utc,
                                     project_timezone=context.config.project_timezone)
    else:
        item_id = request['work_id']
    result = None

    def prepare():
        context.recapture_canonical(require_unchanged=True)
        return _compose(snapshot, request, action, item_id=item_id,
                        through_seq=len(snapshot.records), metadata=metadata)

    def commit(event):
        nonlocal result
        context.recapture_canonical(require_unchanged=True)
        failure = None
        try:
            append_event(context.config.events_path, event, lock_acquired=True, _lock_handle=context.lock_handle)
        except Exception as exc:
            failure = exc
        captured = context.recapture_canonical(allow_pending_journal=True)
        after = replace(snapshot, records=captured.records)
        proof = lookup_operation(binding, after, domain='backlog', action=action,
            operation_key=request['operation_key'], expected_input_sha256=metadata['normalized_input_sha256'])
        if proof['status'] != 'event_proven' or proof['event_id'] != event.event_id:
            # Classify known preappend policy rejections only while the exact
            # admission boundary still holds and no recovery journal exists.
            context.recapture_canonical(require_unchanged=True)
            if isinstance(failure, EventProtocolError):
                if str(failure).startswith('REVIEW_ASSURANCE_TRANSITION_BLOCKED:'):
                    raise BacklogAdapterError('transition_not_authorized')
                if str(failure).startswith(('BACKLOG_ATTENTION_EXPLICIT_WITHDRAWAL_REQUIRED:',
                                             'BACKLOG_ATTENTION_WITHDRAWAL_AUTHORITY_REQUIRED:')):
                    raise BacklogAdapterError('attention_not_authorized')
            raise BacklogAdapterError('reconciliation_required')
        result = _receipt(binding, after, action, proof, replayed=False, derived_available=failure is None)
        return captured.records[proof['event_seq'] - 1], True, failure is None

    upsert_backlog_item(context.config, lock_handle=context.lock_handle, actor=binding.participant,
        actor_instance_id=binding.instance_id, item_id=item_id, occurred_utc=occurred_utc,
        write_intent=action, prepare_payload=prepare, commit=commit)
    if result is None:
        raise BacklogAdapterError('reconciliation_required')
    return result


def create_backlog_work(context, request: Any, *, authorize=None):
    return _mutate(context, request, 'create', authorize)


def update_backlog_work(context, request: Any, *, authorize=None):
    return _mutate(context, request, 'update', authorize)
