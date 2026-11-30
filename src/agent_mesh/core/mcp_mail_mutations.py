"""Protected request and response writes, independent of CLI and MCP transport.

The host owns the locked session and ordinary-write authorizer. Canonical events
and the existing reducer remain authoritative for addressed mail semantics.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import json
import re
import sqlite3
from typing import Any

from agent_mesh.core.agent_instances import resolve_agent_instance_from_records
from agent_mesh.core.agent_rulings import AgentRulingSchemaError, normalize_request_ruling_scope
from agent_mesh.core.events import Event, append_event, generate_event_id
from agent_mesh.core.ids import new_public_message_id
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, lookup_operation, normalized_input_digest, prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


class MailMutationError(ValueError):
    """Closed service code; never embeds mail bodies or identity records."""


_SCHEMA = 'agent-mesh.mcp-mail-request.v1'
_HANDLE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
_SHA = re.compile(r'[0-9a-f]{64}')
_LINK_TYPES = frozenset({'request', 'response', 'backlog', 'decision', 'review_request',
                         'review_response', 'origin'})
_FIDELITY = frozenset({'full', 'inferred', 'metadata_only', 'missing', 'reconstructed', 'redacted'})
_AUTHORITY = frozenset({'agent_mail', 'agent_summary', 'tool_payload', 'unknown'})


def _string(value, limit):
    return type(value) is str and 1 <= len(value) <= limit


def _validate(request: Any, action: str) -> dict[str, Any]:
    if action in {'close', 'reopen'}:
        action = 'update'
    common = {'operation_key'}
    if action == 'create':
        required = common | {'title', 'body', 'response_mode', 'refs', 'provenance'}
        optional = {'to_participants', 'to_instances', 'ruling_scope'}
    elif action == 'record':
        required = common | {'parent_id', 'expected_parent_revision_sha256', 'summary',
                             'details', 'refs', 'provenance'}
        optional = set()
    elif action == 'update':
        required = common | {'request_id', 'expected_revision_sha256', 'transition', 'reason'}
        optional = set()
    else:
        raise MailMutationError('unsupported_operation')
    if type(request) is not dict or not required <= set(request) or set(request) - required - optional:
        raise MailMutationError('invalid_input')
    if not _string(request['operation_key'], 128):
        raise MailMutationError('invalid_input')
    if action in {'create', 'record'}:
        for field, limit in ((('title', 256), ('body', 16384)) if action == 'create'
                             else (('parent_id', 128), ('summary', 1024), ('details', 16384))):
            if not _string(request[field], limit):
                raise MailMutationError('invalid_input')
        refs = request['refs']
        if type(refs) is not list or len(refs) > 24 or any(
                type(ref) is not dict or set(ref) != {'type', 'value'}
                or type(ref['type']) is not str or ref['type'] not in _LINK_TYPES
                or not _string(ref['value'], 256) for ref in refs):
            raise MailMutationError('invalid_input')
        provenance = request['provenance']
        if (type(provenance) is not dict or set(provenance) != {
                'source_channel', 'source_uri', 'body_fidelity', 'body_authority'}
                or not _string(provenance['source_channel'], 128)
                or not _string(provenance['source_uri'], 4096)
                or type(provenance['body_fidelity']) is not str
                or provenance['body_fidelity'] not in _FIDELITY
                or type(provenance['body_authority']) is not str
                or provenance['body_authority'] not in _AUTHORITY):
            raise MailMutationError('invalid_input')
    if action == 'create':
        if type(request['response_mode']) is not str or request['response_mode'] not in {'single', 'multi'}:
            raise MailMutationError('invalid_input')
        if not ({'to_participants', 'to_instances'} & set(request)):
            raise MailMutationError('invalid_input')
        for field in ('to_participants', 'to_instances'):
            if field in request:
                values = request[field]
                if (type(values) is not list or not 1 <= len(values) <= 16
                        or any(not _string(v, 128) or not _HANDLE.fullmatch(v)
                               or v.startswith('AI-') for v in values)
                        or len(set(values)) != len(values)):
                    raise MailMutationError('invalid_input')
        if 'ruling_scope' in request:
            if ('to_participants' in request or len(request.get('to_instances', [])) != 1
                    or request['response_mode'] != 'single'):
                raise MailMutationError('invalid_input')
            try:
                scope = normalize_request_ruling_scope(request['ruling_scope'])
            except AgentRulingSchemaError:
                raise MailMutationError('invalid_input') from None
            if scope['instance_handle'] != request['to_instances'][0]:
                raise MailMutationError('invalid_input')
    elif action == 'record':
        if (type(request['expected_parent_revision_sha256']) is not str
                or not _SHA.fullmatch(request['expected_parent_revision_sha256'])):
            raise MailMutationError('invalid_input')
    else:
        if (not _string(request['request_id'], 128)
                or type(request['transition']) is not str
                or request['transition'] not in {'close', 'reopen'}
                or not _string(request['reason'], 1024)
                or type(request['expected_revision_sha256']) is not str
                or not _SHA.fullmatch(request['expected_revision_sha256'])):
            raise MailMutationError('invalid_input')
    normalized_input_digest(request)
    return json.loads(json.dumps(request, allow_nan=False))


@contextmanager
def _projection(snapshot, through_seq):
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in snapshot.records[:through_seq]:
            apply_record(dict(record), snapshot.config, conn=conn, require_next=True,
                         manage_transaction=False)
        yield conn
    except MailMutationError:
        raise
    except Exception:
        raise MailMutationError('authoritative_projection_unavailable') from None
    finally:
        conn.close()


def _provenance(request):
    value = request['provenance']
    return {'source_context_refs': [{'channel': value['source_channel'],
                                     'source_uri': value['source_uri']}],
            'body_fidelity': value['body_fidelity'], 'body_authority': value['body_authority']}


def _compose(snapshot, binding, request, action, *, entity_id, through_seq, metadata):
    with _projection(snapshot, through_seq) as conn:
        if action == 'create':
            if conn.execute('SELECT 1 FROM messages WHERE id=?', (entity_id,)).fetchone():
                raise MailMutationError('reconciliation_required')
            recipients = []
            for name in request.get('to_participants', []):
                for expanded in snapshot.config.canonical_recipients(name):
                    if expanded not in snapshot.config.participants:
                        raise MailMutationError('recipient_unavailable')
                    recipients.append(expanded)
            instances = []
            for handle in request.get('to_instances', []):
                instance = resolve_agent_instance_from_records(snapshot.records[:through_seq], handle)
                if (instance is None or instance.status != 'active'
                        or handle.lower() not in instance.aliases):
                    raise MailMutationError('recipient_unavailable')
                instances.append(instance.id)
                recipients.append(instance.participant)
            if not recipients:
                raise MailMutationError('recipient_unavailable')
            payload = {'from': binding.participant, 'to': list(dict.fromkeys(recipients)),
                       'title': request['title'], 'body': request['body'], 'feature': '',
                       'refs': request['refs'], 'response_mode': request['response_mode'],
                       **_provenance(request)}
            if instances:
                payload['to_instances'] = instances
                payload['original_to_instances'] = request['to_instances']
            if 'ruling_scope' in request:
                payload['ruling_scope'] = normalize_request_ruling_scope(request['ruling_scope'])
            thread_id = entity_id
        elif action == 'record':
            parent = conn.execute('SELECT * FROM messages WHERE id=?', (request['parent_id'],)).fetchone()
            if parent is None or parent['kind'] not in {'request', 'response'}:
                raise MailMutationError('record_not_found')
            thread_id = parent['id'] if parent['kind'] == 'request' else parent['thread_id']
            origin = conn.execute('SELECT * FROM messages WHERE id=? AND kind="request"',
                                  (thread_id,)).fetchone()
            if origin is None:
                raise MailMutationError('record_not_found')
            recipients = json.loads(origin['recipients_json'] or '[]')
            instance_ids = json.loads(origin['recipient_instance_ids_json'] or '[]')
            addressed_participants = {row['participant'] for row in conn.execute(
                'SELECT participant FROM agent_instances WHERE id IN ('
                + ','.join('?' for _ in instance_ids) + ')', tuple(instance_ids)).fetchall()} if instance_ids else set()
            if (binding.participant not in recipients or (binding.participant in addressed_participants
                    and binding.instance_id not in instance_ids)):
                # Inaccessible and absent parents are indistinguishable.
                raise MailMutationError('record_not_found')
            if parent['body_sha'] != request['expected_parent_revision_sha256']:
                raise MailMutationError('revision_conflict')
            if origin['status'] != 'open':
                raise MailMutationError('request_closed')
            if (parent['kind'] == 'request'
                    and json.loads(origin['meta_json'] or '{}').get('response_mode', 'single') == 'single'):
                exists = conn.execute('SELECT 1 FROM messages WHERE request_id=? AND kind="response" '
                    'AND parent_id=? LIMIT 1', (thread_id, thread_id)).fetchone()
                if exists:
                    raise MailMutationError('response_mode_conflict')
            payload = {'from': binding.participant, 'request_id': thread_id,
                       'parent_id': parent['id'], 'parent_kind': parent['kind'],
                       'summary': request['summary'], 'body': request['details'],
                       'response_id': entity_id, 'refs': request['refs'], **_provenance(request)}
        else:
            row = conn.execute('SELECT * FROM messages WHERE id=? AND kind="request"',
                               (request['request_id'],)).fetchone()
            if row is None:
                raise MailMutationError('record_not_found')
            if row['sender'] != binding.participant or row['sender_instance_id'] != binding.instance_id:
                # A foreign exact ID is not an existence or revision oracle.
                raise MailMutationError('record_not_found')
            if row['body_sha'] != request['expected_revision_sha256']:
                raise MailMutationError('revision_conflict')
            wanted = 'closed' if request['transition'] == 'close' else 'open'
            if row['status'] == wanted:
                raise MailMutationError('transition_conflict')
            payload = {'from_status': row['status'], 'to_status': wanted,
                       'reason': request['reason'], 'actor': binding.participant}
            thread_id = entity_id
    payload[OPERATION_PAYLOAD_KEY] = metadata
    payload['mcp_request'] = {'schema': _SCHEMA, 'input': request}
    return payload, thread_id


def _receipt(binding, snapshot, action, proof, *, replayed, derived_available):
    event = snapshot.records[proof['event_seq'] - 1]
    capsule = event['payload'].get('mcp_request')
    if (type(capsule) is not dict or set(capsule) != {'schema', 'input'}
            or capsule['schema'] != _SCHEMA or event['event_id'] != proof['event_id']):
        raise MailMutationError('reconciliation_required')
    try:
        request = _validate(capsule['input'], action)
        domain = 'response' if action == 'record' else 'request'
        if action in {'close', 'reopen'} and request['transition'] != action:
            raise MailMutationError('reconciliation_required')
        metadata = prepare_operation_binding(binding, snapshot, domain=domain, action=action,
            operation_key=request['operation_key'], normalized_input=request)
        expected, thread = _compose(snapshot, binding, request, action, entity_id=proof['entity_id'],
            through_seq=proof['event_seq'] - 1, metadata=metadata)
        if (event['payload'] != expected or event['thread_id'] != thread
                or metadata['normalized_input_sha256'] != proof['normalized_input_sha256']
                or (action in {'close', 'reopen'} and proof['entity_id'] != request['request_id'])):
            raise MailMutationError('reconciliation_required')
        with _projection(snapshot, proof['event_seq']) as conn:
            kind = 'response' if action == 'record' else 'request'
            row = conn.execute('SELECT body_sha FROM messages WHERE id=? AND kind=?',
                               (proof['entity_id'], kind)).fetchone()
            if row is None:
                raise MailMutationError('reconciliation_required')
            revision = row['body_sha']
    except Exception:
        raise MailMutationError('reconciliation_required') from None
    return {'schema': 'agent-mesh.mcp-operation-receipt.v1',
        'operation_key': request['operation_key'], 'domain': domain, 'action': action,
        'normalized_input_sha256': proof['normalized_input_sha256'],
        'commit_state': 'committed' if derived_available else 'committed_derived_unavailable',
        'derived_state': 'available' if derived_available else 'unavailable',
        'result_references': [{'kind': 'canonical_reference', 'domain': kind,
            'public_id': proof['entity_id'], 'revision_sha256': revision}],
        'events': [{'event_id': event['event_id'], 'event_seq': event['event_seq'],
                    'kind': event['kind']}], 'stages': [], 'replayed': replayed}


def resolve_mail_operation(context, domain: str, action: str, operation_key: str):
    if (domain, action) not in {('request', 'create'), ('request', 'close'),
                                ('request', 'reopen'), ('response', 'record')}:
        raise MailMutationError('unsupported_operation')
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(context.binding, context.snapshot, domain=domain, action=action,
                             operation_key=operation_key)
    if proof['status'] == 'not_found':
        return None
    return _receipt(context.binding, context.snapshot, action, proof,
                    replayed=True, derived_available=True)


def _mutate(context, supplied, action, authorize):
    context.require_active()
    context.recapture_canonical(require_unchanged=True)
    binding, snapshot = context.binding, context.snapshot
    request = _validate(supplied, action)
    domain = 'response' if action == 'record' else 'request'
    operation_action = request['transition'] if action == 'update' else action
    metadata = prepare_operation_binding(binding, snapshot, domain=domain, action=operation_action,
        operation_key=request['operation_key'], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain=domain, action=operation_action,
        operation_key=request['operation_key'], expected_input_sha256=metadata['normalized_input_sha256'])
    if proof['status'] == 'event_proven':
        return _receipt(binding, snapshot, operation_action, proof, replayed=True, derived_available=True)
    try:
        allowed = callable(authorize) and authorize(context, domain=domain, action=operation_action,
            item_id=request.get('request_id', request.get('parent_id'))) is True
    except Exception:
        allowed = False
    if not allowed:
        raise MailMutationError('write_not_authorized')
    context.recapture_canonical(require_unchanged=True)
    entity_id = (new_public_message_id('REQ', binding.participant) if action == 'create'
                 else new_public_message_id('RES', binding.participant) if action == 'record'
                 else request['request_id'])
    payload, thread_id = _compose(snapshot, binding, request, action, entity_id=entity_id,
                                  through_seq=len(snapshot.records), metadata=metadata)
    event = Event(event_id=generate_event_id(), actor=binding.participant,
                  actor_instance_id=binding.instance_id,
                  kind={'create': 'req_created', 'record': 'res_posted',
                        'update': 'req_status_changed'}[action],
                  entity_id=entity_id, thread_id=thread_id, payload=payload)
    context.recapture_canonical(require_unchanged=True)
    failure = None
    try:
        append_event(context.config.events_path, event, lock_acquired=True,
                     _lock_handle=context.lock_handle)
    except Exception as exc:
        failure = exc
    captured = context.recapture_canonical(allow_pending_journal=True)
    after = replace(snapshot, records=captured.records)
    proof = lookup_operation(binding, after, domain=domain, action=operation_action,
        operation_key=request['operation_key'], expected_input_sha256=metadata['normalized_input_sha256'])
    if proof['status'] != 'event_proven' or proof['event_id'] != event.event_id:
        context.recapture_canonical(require_unchanged=True)
        raise MailMutationError('reconciliation_required')
    return _receipt(binding, after, operation_action, proof, replayed=False,
                    derived_available=failure is None)


def create_request(context, request: Any, *, authorize=None):
    return _mutate(context, request, 'create', authorize)


def update_request(context, request: Any, *, authorize=None):
    return _mutate(context, request, 'update', authorize)


def record_response(context, request: Any, *, authorize=None):
    return _mutate(context, request, 'record', authorize)
