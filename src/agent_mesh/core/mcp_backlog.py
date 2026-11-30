"""Internal add-ref adapter and public receipt resolver; no MCP transport.

The host must supply its protected ordinary-write authorizer. Session identity
and dispatch grant witnesses are not write permission. An already-present link
is recorded as one durable audit outcome, without another semantic link.
"""
from __future__ import annotations

from dataclasses import replace
import re
import json
import sqlite3
from typing import Any, Callable

from agent_mesh.core.backlog_tracking import backlog_projection_revision_sha256
from agent_mesh.core.events import append_event
from agent_mesh.core.mcp_host import LockedSessionContext
from agent_mesh.core.mcp_operations import (
    OPERATION_PAYLOAD_KEY, OperationError, lookup_operation, normalized_input_digest,
    prepare_operation_binding,
)
from agent_mesh.store.rebuild import apply_record, _infer_ref_type
from agent_mesh.store.sqlite import initialize_schema

_REF_TYPES = frozenset({'request', 'response', 'backlog', 'decision',
                        'review_request', 'review_response', 'origin'})


class BacklogAdapterError(ValueError):
    """Closed domain diagnosis; no tool values or source contents in errors."""


def _validate(request: Any) -> dict[str, Any]:
    fields = {'operation_key', 'work_id', 'expected_revision_sha256', 'action', 'ref', 'reason'}
    if type(request) is not dict or set(request) != fields:
        raise BacklogAdapterError('invalid_input')
    for name, limit in (('operation_key', 128), ('work_id', 128), ('reason', 1024)):
        if type(request[name]) is not str or not 1 <= len(request[name]) <= limit:
            raise BacklogAdapterError('invalid_input')
    ref = request['ref']
    if (request['action'] != 'add_ref' or type(ref) is not dict or set(ref) != {'type', 'value'}
            or type(ref['type']) is not str or ref['type'] not in _REF_TYPES
            or type(ref['value']) is not str or not 1 <= len(ref['value']) <= 256
            or type(request['expected_revision_sha256']) is not str
            or not re.fullmatch('[0-9a-f]{64}', request['expected_revision_sha256'])):
        raise BacklogAdapterError('invalid_input')
    # Digest validates the finite JSON and byte bound. Copy only after validation.
    normalized_input_digest(request)
    return {**request, 'ref': dict(ref)}


def _project(snapshot, *, through_seq: int, item_id: str):
    """Use the existing canonical reducer at an exact prefix, never a live DB."""
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in snapshot.records[:through_seq]:
            apply_record(dict(record), snapshot.config, conn=conn, require_next=True,
                         manage_transaction=False)
        row = conn.execute('SELECT * FROM backlog_items WHERE id=?', (item_id,)).fetchone()
        if row is None:
            raise BacklogAdapterError('record_not_found')
        links = conn.execute('SELECT ref_type, ref_value FROM backlog_item_links WHERE item_id=?',
                             (item_id,)).fetchall()
        active = {(r['ref_type'], r['ref_value']) for r in links}
        for ref in json.loads(row['refs_json']):
            if isinstance(ref, dict):
                active.add((ref.get('type'), ref.get('value')))
            elif isinstance(ref, str):
                kind = _infer_ref_type(ref)
                value = ref.partition(':')[2].strip() if kind == 'origin' else ref
                active.add((kind, value))
        aliases = {'req': 'request', 'res': 'response'}
        active = {(aliases.get(kind, kind), value) for kind, value in active}
        return backlog_projection_revision_sha256(row), active
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()


def backlog_item_revision(context: LockedSessionContext, item_id: str) -> str:
    """Internal current item-field CAS witness; append-only links are separate."""
    context.require_active()
    context.binding.require_current(context.snapshot)
    context.recapture_canonical(require_unchanged=True)
    revision, _ = _project(context.snapshot, through_seq=len(context.records), item_id=item_id)
    return revision


def _receipt(binding, snapshot, request, proof, *, replayed, derived_available):
    event = snapshot.records[proof['event_seq'] - 1]
    payload = event['payload']
    noop = event['kind'] == 'backlog_event_recorded'
    values = payload.get('details', {}) if noop else payload
    if (event['event_id'] != proof['event_id'] or event['entity_id'] != request['work_id']
            or event.get('thread_id') != request['work_id']
            or payload.get('item_id') != request['work_id']
            or values.get('ref_type') != request['ref']['type']
            or values.get('ref_value') != request['ref']['value']
            or values.get('reason') != request['reason']):
        raise BacklogAdapterError('reconciliation_required')
    # Outcome evidence must prove admission at the original prefix. A later
    # matching link cannot retroactively justify a no-op audit or its CAS.
    prior_revision, prior_links = _project(snapshot, through_seq=proof['event_seq'] - 1,
                                           item_id=request['work_id'])
    reference = (request['ref']['type'], request['ref']['value'])
    if (prior_revision != request['expected_revision_sha256']
            or (reference in prior_links) != noop):
        raise BacklogAdapterError('reconciliation_required')
    revision, links = _project(snapshot, through_seq=proof['event_seq'], item_id=request['work_id'])
    if reference not in links or revision != prior_revision:
        raise BacklogAdapterError('reconciliation_required')
    return {'schema': 'agent-mesh.mcp-operation-receipt.v1',
            'operation_key': request['operation_key'], 'domain': 'backlog', 'action': 'link',
            'effect': 'reference_already_present' if noop else 'reference_added',
            'normalized_input_sha256': proof['normalized_input_sha256'],
            'commit_state': 'committed' if derived_available else 'committed_derived_unavailable',
            'derived_state': 'available' if derived_available else 'unavailable',
            'result_references': [{'kind': 'canonical_reference', 'domain': 'backlog',
                'public_id': request['work_id'], 'revision_sha256': revision}],
            'events': [{'event_id': event['event_id'], 'event_seq': event['event_seq'],
                        'kind': event['kind']}], 'stages': [], 'replayed': replayed}


def add_backlog_reference(context: LockedSessionContext, request: Any, *,
                          authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Trusted service callback. Return a P0 receipt, not the outer MCP envelope.

    ``authorize`` must be protected host wiring, never selected by tool input.
    It decides ordinary backlog/link write permission including runtime policy.
    No execution grant is required for this nondispatch domain. Without an
    explicit authorizer new mutation is denied. Existing exact retries are reads.
    """
    from agent_mesh.core.backlog_service import link_backlog_reference

    context.require_active()
    binding, snapshot = context.binding, context.snapshot
    binding.require_current(snapshot)
    context.recapture_canonical(require_unchanged=True)
    request = _validate(request)
    metadata = prepare_operation_binding(binding, snapshot, domain='backlog', action='link',
        operation_key=request['operation_key'], normalized_input=request)
    proof = lookup_operation(binding, snapshot, domain='backlog', action='link',
        operation_key=request['operation_key'], expected_input_sha256=metadata['normalized_input_sha256'])
    if proof['status'] == 'event_proven':
        return _receipt(binding, snapshot, request, proof, replayed=True, derived_available=True)

    def admit():
        context.require_active()
        binding.require_current(snapshot)
        try:
            allowed = callable(authorize) and authorize(context, domain='backlog', action='link',
                                                        item_id=request['work_id']) is True
        except Exception:
            allowed = False
        if not allowed:
            raise BacklogAdapterError('write_not_authorized')
        context.recapture_canonical(require_unchanged=True)
        revision, links = _project(snapshot, through_seq=len(snapshot.records), item_id=request['work_id'])
        if revision != request['expected_revision_sha256']:
            raise BacklogAdapterError('revision_conflict')
        if (request['ref']['type'], request['ref']['value']) in links:
            return 'reference_already_present'
        return 'reference_added'

    result = None

    def commit(event):
        nonlocal result
        context.require_active()
        binding.require_current(snapshot)
        context.recapture_canonical(require_unchanged=True)
        derived_available = True
        try:
            append_event(context.config.events_path, event, lock_acquired=True,
                         _lock_handle=context.lock_handle)
        except Exception:
            # An append can be durable before projection or reply failure. Resolve
            # only from verified canonical bytes, never exception wording.
            derived_available = False
        try:
            captured = context.recapture_canonical(allow_pending_journal=True)
            if list(captured.records[:len(snapshot.records)]) != list(snapshot.records):
                raise BacklogAdapterError('reconciliation_required')
            after = replace(snapshot, records=captured.records)
            proof = lookup_operation(binding, after, domain='backlog', action='link',
                operation_key=request['operation_key'],
                expected_input_sha256=metadata['normalized_input_sha256'])
            if proof['status'] != 'event_proven' or proof['event_id'] != event.event_id:
                raise BacklogAdapterError('reconciliation_required')
            result = _receipt(binding, after, request, proof, replayed=False,
                              derived_available=derived_available)
            context.require_active()
            return captured.records[proof['event_seq'] - 1], True, derived_available
        except (BacklogAdapterError, OperationError):
            raise
        except Exception:
            raise BacklogAdapterError('reconciliation_required') from None

    link_backlog_reference(context.config, lock_handle=context.lock_handle,
        actor=binding.participant, actor_instance_id=binding.instance_id,
        item_id=request['work_id'], ref_type=request['ref']['type'], ref_value=request['ref']['value'],
        require_item=admit, commit=commit,
        extra_payload={OPERATION_PAYLOAD_KEY: metadata, 'reason': request['reason']})
    if result is None:
        raise BacklogAdapterError('reconciliation_required')
    return result


def resolve_backlog_link_operation(context: LockedSessionContext, operation_key: str) -> dict[str, Any] | None:
    """Resolve this session's key without input or writes; None is a proven miss.

    The original request can be recovered only because this adapter's closed
    input has exactly the event's values plus the canonical pre-event item
    revision. Its recomputed digest MUST equal the durable binding. No current
    revision, guessed default, or legacy operation may replace that evidence.
    """
    context.require_active()
    binding, snapshot = context.binding, context.snapshot
    binding.require_current(snapshot)
    context.recapture_canonical(require_unchanged=True)
    proof = lookup_operation(binding, snapshot, domain='backlog', action='link',
                             operation_key=operation_key)
    if proof['status'] == 'not_found':
        return None
    event = snapshot.records[proof['event_seq'] - 1]
    values = event['payload'].get('details', {}) if event['kind'] == 'backlog_event_recorded' else event['payload']
    try:
        prior_revision, _ = _project(snapshot, through_seq=proof['event_seq'] - 1,
                                     item_id=proof['entity_id'])
    except BacklogAdapterError as exc:
        if str(exc) == 'record_not_found':
            raise BacklogAdapterError('reconciliation_required') from None
        raise
    try:
        request = _validate({'operation_key': operation_key, 'work_id': proof['entity_id'],
            'expected_revision_sha256': prior_revision, 'action': 'add_ref',
            'ref': {'type': values.get('ref_type'), 'value': values.get('ref_value')},
            'reason': values.get('reason')})
        if normalized_input_digest(request) != proof['normalized_input_sha256']:
            raise BacklogAdapterError('reconciliation_required')
    except (OperationError, BacklogAdapterError):
        raise BacklogAdapterError('reconciliation_required') from None
    receipt = _receipt(binding, snapshot, request, proof, replayed=True, derived_available=True)
    context.require_active()
    return receipt
