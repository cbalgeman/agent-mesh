"""Protected, snapshot-bound public work context; no canonical writes or tools.

All joins are exact IDs/typed references. Recipient filtering precedes DTOs and
counts. Missing and invisible message targets have the same public treatment.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any

from agent_mesh.core.contract_documents import ContractReadSession, contract_document_context
from agent_mesh.core.decision_applicability import evaluate_decision_applicability, normalize_candidate_paths
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record, _infer_ref_type
from agent_mesh.store.sqlite import initialize_schema

_LIMITATIONS = {'review_details_omitted', 'review_subject_unsupported', 'finding_text_bounded',
                 'evidence_refs_omitted', 'title_truncated', 'private_metadata_omitted', 'correction_history_omitted', 'findings_omitted'}
_NAMES = ('links', 'requests', 'responses', 'reviews', 'corrections', 'governing_rules', 'human_gates', 'handoffs')
_DOMAINS = {'request': 'request', 'req': 'request', 'review_request': 'request',
    'response': 'response', 'res': 'response', 'review_response': 'response',
    'backlog': 'backlog', 'decision': 'decision', 'proposed_decision': 'decision',
    'human_action': 'human_action', 'handoff': 'handoff', 'review_assurance': 'review_assurance',
    'agent_ruling': 'agent_ruling'}


def _validate(request):
    if (type(request) is not dict or set(request) - {'work_id', 'paths', 'bounds'}
            or type(request.get('work_id')) is not str or not 1 <= len(request['work_id']) <= 128):
        raise BacklogAdapterError('invalid_input')
    paths = request.get('paths', [])
    if (type(paths) is not list or len(paths) > 64 or any(type(path) is not str
            or not 1 <= len(path) <= 4096 or path.startswith('/') or '\\' in path or '\0' in path
            or re.match('[A-Za-z]:', path) or '..' in path.split('/') for path in paths)):
        raise BacklogAdapterError('invalid_input')
    try:
        normalize_candidate_paths(paths)
    except ValueError:
        raise BacklogAdapterError('invalid_input') from None
    bounds = request.get('bounds', {})
    if type(bounds) is not dict or set(bounds) - {'limit', 'max_bytes'}:
        raise BacklogAdapterError('invalid_input')
    limit, max_bytes = bounds.get('limit', 200), bounds.get('max_bytes', 16384)
    if type(limit) is not int or not 1 <= limit <= 200 or type(max_bytes) is not int or not 1024 <= max_bytes <= 16384:
        raise BacklogAdapterError('invalid_input')
    return request['work_id'], paths, limit, max_bytes


def _json(value, default):
    parsed = json.loads(value) if isinstance(value, str) else value
    return default if parsed is None else parsed


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode())


def _component():
    return {'status': 'complete', 'records': [], 'omitted': 0, 'diagnostics': []}


def _incomplete(component, code, *, count=None):
    component['status'] = 'incomplete'
    component['omitted'] = count
    diagnostic = {'code': code, 'component': None}
    if diagnostic not in component['diagnostics']:
        component['diagnostics'].append(diagnostic)


def _refs(value):
    """Extract only explicitly typed canonical references, never free text."""
    if isinstance(value, dict) and value.get('kind') == 'canonical_reference':
        domain, identifier = value.get('domain'), value.get('public_id')
        return {(domain, identifier)} if isinstance(domain, str) and isinstance(identifier, str) else set()
    if isinstance(value, list):
        return set().union(*(_refs(item) for item in value)) if value else set()
    return set()


def _reference_values(value):
    if isinstance(value, dict) and value.get('kind') in {'canonical_reference', 'project_artifact'}:
        return [value]
    if isinstance(value, list):
        return [ref for item in value for ref in _reference_values(item)]
    return []


def _references_current(conn, values, binding, read_session):
    from agent_mesh.core.mcp_context_records import public_record
    for ref in values:
        if ref.get('kind') == 'project_artifact':
            path = ref.get('path', '')
            if any(part.startswith('.') for part in path.split('/')):
                return False
            status, _, _ = read_session.read(path, ref.get('revision_sha256', ''))
            if status != 'matching':
                return False
        else:
            target = public_record(conn, ref['domain'], ref['public_id'], binding=binding)
            if target is None or target['revision_sha256'] != ref.get('revision_sha256'):
                return False
    return True


def _add(component, record):
    if record is None:
        return
    key = (record['reference']['domain'], record['reference']['public_id'])
    existing = next((item for item in component['records']
        if (item['reference']['domain'], item['reference']['public_id']) == key), None)
    if existing is None:
        component['records'].append(record)
    else:
        for name, cap in (('findings', 32), ('evidence_refs', 24)):
            for value in record[name]:
                if value not in existing[name]:
                    if len(existing[name]) < cap:
                        existing[name].append(value)
                    else:
                        _incomplete(component, 'source_warning')
    if any(f['code'] in _LIMITATIONS for f in record['findings']):
        _incomplete(component, 'source_warning')


def _finding(record, code, summary):
    from agent_mesh.core.mcp_context_records import _bounded_summary
    text = _bounded_summary(summary, record['findings'])
    if len(record['findings']) >= 31:
        record['findings'] = record['findings'][:30]
        record['findings'].append({'code': 'finding_text_bounded', 'severity': 'info',
            'summary': 'Additional findings exceed the record bound.', 'evidence_refs': []})
    record['findings'].append({'code': code, 'severity': 'info', 'summary': text,
                               'evidence_refs': [record['reference']]})


def _finish(result, limit, max_bytes):
    components = result['result']['components']
    reasons = {}
    for name, component in components.items():
        if len(component['records']) > limit:
            omitted = len(component['records']) - limit
            component['records'] = component['records'][:limit]
            component['omitted'] = None if component['omitted'] is None else component['omitted'] + omitted
            component['status'] = 'incomplete'
            reasons[name] = 'row_limit'
    if len(result['result']['next_requirements']) > 12:
        result['omissions'].append({'component': 'next_requirements',
            'count': len(result['result']['next_requirements']) - 12, 'reason': 'row_limit'})
        result['result']['next_requirements'] = result['result']['next_requirements'][:12]

    def update():
        result['omissions'] = [item for item in result['omissions'] if item['component'] not in _NAMES]
        for name, component in components.items():
            if component['status'] != 'complete':
                code = next((item['code'] for item in component['diagnostics']), 'bounded_result')
                reason = reasons.get(name, {'paths_required': 'paths_required',
                    'unresolved_reference': 'unresolved_reference', 'component_unavailable': 'unavailable'}.get(code, 'unavailable'))
                result['omissions'].append({'component': name, 'count': component['omitted'], 'reason': reason})
            for item in component['diagnostics']:
                item['component'] = name
        result['status'] = 'incomplete' if result['omissions'] else 'complete'
    update()
    # Drop whole referenced summaries; never truncate serialized UTF-8 or forge
    # a complete component. Work metadata alone may make the requested cap impossible.
    while _size(result) > max_bytes:
        if result['result']['next_requirements']:
            result['result']['next_requirements'].pop()
            prior = next((item for item in result['omissions'] if item['component'] == 'next_requirements'), None)
            if prior:
                prior['count'] += 1
                prior['reason'] = 'byte_limit'
            else:
                result['omissions'].append({'component': 'next_requirements', 'count': 1, 'reason': 'byte_limit'})
        else:
            populated = [name for name in _NAMES if components[name]['records']]
            if not populated:
                failure = _failure('mesh_work_context', 'unavailable', 'source_unavailable', result['snapshot'])
                failure['omissions'] = [{'component': 'work_context', 'count': None, 'reason': 'metadata_too_large'}]
                if _size(failure) > max_bytes:
                    failure['snapshot'] = None
                return failure
            name = max(populated, key=lambda selected: _size(components[selected]['records'][-1]))
            component = components[name]
            component['records'].pop()
            component['omitted'] = None if component['omitted'] is None else component['omitted'] + 1
            component['status'] = 'incomplete'
            reasons[name] = 'byte_limit'
        update()
    return result


def read_work_context(context, request: Any, *, authorize=None):
    """Compose all eight frozen components from one verified canonical prefix."""
    from agent_mesh.core.mcp_context_records import public_record, message_visible

    work_id, paths, limit, max_bytes = _validate(request)
    context.require_active()
    binding = context.binding
    binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(context, domain='work_context', action='read', item_id=work_id) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError('write_not_authorized')
    provenance = _provenance(context, canonical)
    deadline = time.monotonic() + 5.0
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError('authoritative_projection_unavailable')
            apply_record(dict(record), context.config, conn=conn, require_next=True, manage_transaction=False)
        work = public_record(conn, 'backlog', work_id, binding=binding)
        if work is None:
            context.recapture_canonical(require_unchanged=True)
            return _failure('mesh_work_context', 'not_found', 'record_not_found', provenance)
        row = conn.execute('SELECT * FROM backlog_items WHERE id=?', (work_id,)).fetchone()
        components = {name: _component() for name in _NAMES}
        selected = {('backlog', work_id)}
        messages = {}
        raw_refs = list(_json(row['refs_json'], []))
        raw_refs += [{'type': r['ref_type'], 'value': r['ref_value']} for r in conn.execute(
            'SELECT ref_type,ref_value FROM backlog_item_links WHERE item_id=? ORDER BY event_seq,link_event_id', (work_id,))]
        for ref in raw_refs:
            if isinstance(ref, str):
                kind, value = _infer_ref_type(ref), ref
                if kind == 'origin':
                    value = ref.partition(':')[2].strip()
            elif isinstance(ref, dict):
                kind, value = ref.get('type'), ref.get('value')
            else:
                _incomplete(components['links'], 'unresolved_reference')
                continue
            if kind == 'origin':
                if value in {'self-hosting', 'runtime-integration', 'external-input'}:
                    if not any(f['code'] == 'workflow_origin' for f in work['findings']):
                        _finding(work, 'workflow_origin', 'Recorded workflow origin: ' + value)
                else:
                    _incomplete(components['links'], 'unresolved_reference')
                continue
            domain = _DOMAINS.get(kind)
            if domain is None or not isinstance(value, str):
                _incomplete(components['links'], 'unresolved_reference')
                continue
            target = public_record(conn, domain, value, binding=binding)
            if target is None:
                # Do not distinguish absent from hidden private message scope.
                if domain not in {'request', 'response', 'review_assurance', 'human_action', 'handoff'}:
                    _incomplete(components['links'], 'unresolved_reference')
                continue
            _add(components['links'], target)
            identifier = target['reference']['public_id']
            selected.add((domain, identifier))
            if domain in {'request', 'response'}:
                messages[identifier] = target
        # Reverse exact work references and thread responses use the same recipient filter.
        for row in conn.execute('SELECT m.* FROM messages m JOIN message_refs r ON r.message_id=m.id '
                                "WHERE r.ref_type='backlog' AND r.ref_value=? ORDER BY m.event_seq,m.id", (work_id,)):
            if message_visible(conn, row, binding):
                messages[row['id']] = public_record(conn, row['kind'], row['id'], binding=binding)
        requests = {identifier for identifier, record in messages.items()
                    if record and record['reference']['domain'] == 'request'}
        for row in conn.execute("SELECT * FROM messages WHERE kind='response' ORDER BY event_seq,id"):
            if row['request_id'] in requests and message_visible(conn, row, binding):
                messages[row['id']] = public_record(conn, 'response', row['id'], binding=binding)
        for identifier, record in messages.items():
            if record:
                domain = record['reference']['domain']
                selected.add((domain, identifier))
                _add(components['requests' if domain == 'request' else 'responses'], record)
        review_ids = set()
        for row in conn.execute('SELECT * FROM review_assurances ORDER BY event_seq,assurance_id'):
            if (row['request_id'] in messages or row['originating_response_id'] in messages
                    or ('review_assurance', row['assurance_id']) in selected):
                record = public_record(conn, 'review_assurance', row['assurance_id'], binding=binding)
                if record:
                    _add(components['reviews'], record)
                    review_ids.add(row['assurance_id'])
                    selected.add(('review_assurance', row['assurance_id']))
        for row in conn.execute('SELECT DISTINCT assurance_id FROM review_assurance_lifecycle ORDER BY assurance_id'):
            if row['assurance_id'] in review_ids:
                _add(components['corrections'], public_record(conn, 'review_assurance', row['assurance_id'], binding=binding))
        # Linked decisions remain evidence; applicability is never inferred from links.
        for domain, identifier in sorted(selected):
            if domain == 'decision':
                linked = public_record(conn, domain, identifier, binding=binding)
                _finding(linked, 'linked_decision_evidence', 'Explicit link; applicability is evaluated only against supplied paths.')
                _add(components['governing_rules'], linked)
        if not paths:
            _incomplete(components['governing_rules'], 'paths_required')
        else:
            try:
                _, applicable = evaluate_decision_applicability(conn, paths, max_operations=250000,
                    max_result_items=2000, max_estimated_bytes=2*1024*1024)
                rows = []
                for decision in applicable:
                    record = public_record(conn, 'decision', decision['id'], binding=binding)
                    facts = {key: decision[key] for key in ('tier', 'tier_valid', 'applicability_scope',
                        'configured_enforcement', 'effective_enforcement', 'disposition', 'evaluation_status',
                        'would_block', 'matches', 'exclusions', 'required_checks', 'verification_commands', 'warnings')}
                    _finding(record, 'path_applicability', json.dumps(facts, ensure_ascii=False, sort_keys=True))
                    _add(components['governing_rules'], record)
                    selected.add(('decision', decision['id']))
                    rows.append(conn.execute('SELECT * FROM decisions WHERE human_id=?', (decision['id'],)).fetchone())
                    if decision['warnings']:
                        _incomplete(components['governing_rules'], 'source_warning')
            except Exception:
                _incomplete(components['governing_rules'], 'component_unavailable')
        try:
            rule_records = components['governing_rules']['records']
            rows = [conn.execute('SELECT * FROM decisions WHERE human_id=?',
                    (record['reference']['public_id'],)).fetchone() for record in rule_records]
            documents = contract_document_context(conn, rows, project_root=context.config.project_root,
                supported=True, store_id=context.config.store_id,
                read_session=ContractReadSession(context.config.project_root, deadline))
            for record in rule_records:
                bound = [doc for doc in documents['documents'] if doc['decision_id'] == record['reference']['public_id']]
                if bound:
                    _finding(record, 'contract_document_metadata', json.dumps({'delivery': 'metadata_only',
                        'body_delivered': False, 'bindings': [{'sha256': doc['sha256'], 'status': doc['status']}
                                                            for doc in bound]}, sort_keys=True))
            if not documents['complete']:
                _incomplete(components['governing_rules'], 'component_unavailable')
        except Exception:
            _incomplete(components['governing_rules'], 'component_unavailable')
        next_requirements = []
        artifact_session = ContractReadSession(context.config.project_root, deadline)
        from agent_mesh.core.mcp_context_records import human_action_visible
        for row in conn.execute('SELECT * FROM human_actions ORDER BY event_seq,action_id'):
            if not human_action_visible(conn, row, binding):
                continue
            source = _json(row['source_ref_json'], {})
            assumptions = _json(row['assumption_refs_json'], [])
            evidence = _json(row['evidence_refs_json'], [])
            refs = _refs(source) | _refs(assumptions) | _refs(evidence)
            if refs & selected or ('human_action', row['action_id']) in selected:
                record = public_record(conn, 'human_action', row['action_id'], binding=binding)
                if record:
                    _add(components['human_gates'], record)
                    current = _references_current(conn, _reference_values(source) + _reference_values(assumptions) + _reference_values(evidence),
                                                  binding, artifact_session)
                    if not current:
                        _incomplete(components['human_gates'], 'stale_reference')
                    if current and row['state'] == 'pending':
                        next_requirements.append({'source': record['reference'], 'kind': 'human_action',
                                                  'summary': record['title'] or 'Recorded human action.'})
        for row in conn.execute('SELECT * FROM handoffs ORDER BY event_seq,handoff_id'):
            refs = set()
            bound_refs = []
            for item in conn.execute('SELECT ref_json FROM handoff_references WHERE handoff_id=?', (row['handoff_id'],)):
                value = _json(item['ref_json'], {})
                refs |= _refs(value)
                bound_refs += _reference_values(value)
            if refs & selected or ('handoff', row['handoff_id']) in selected:
                record = public_record(conn, 'handoff', row['handoff_id'], binding=binding)
                if record:
                    _add(components['handoffs'], record)
                    current = _references_current(conn, bound_refs, binding, artifact_session)
                    if row['git_snapshot_sha256']:
                        from agent_mesh.core.git_changes import capture_git_snapshot_identity
                        try:
                            current = current and capture_git_snapshot_identity(
                                context.config.project_root, deadline_monotonic=deadline) == row['git_snapshot_sha256']
                        except Exception:
                            current = False
                    if not current:
                        _incomplete(components['handoffs'], 'stale_reference')
                    successor = conn.execute('SELECT 1 FROM handoffs WHERE supersedes=?', (row['handoff_id'],)).fetchone()
                    if current and not successor and row['next_safe_action']:
                        from agent_mesh.core.mcp_context_records import _bounded_summary
                        text = str(row['next_safe_action'])
                        private_tokens = re.findall(r'(?:REQ|RES)-[A-Za-z0-9_-]+', text)
                        if any(public_record(conn, 'request' if token.startswith('REQ-') else 'response',
                                             token, binding=binding) is None for token in private_tokens):
                            _incomplete(components['handoffs'], 'source_warning')
                            continue
                        markers = []
                        safe = _bounded_summary(text, markers)
                        if markers or len(safe) > 1024:
                            _incomplete(components['handoffs'], 'source_warning')
                        # Exact authored next work is evidence, never execution permission.
                        next_requirements.append({'source': record['reference'], 'kind': 'recorded_next_work',
                                                  'summary': safe[:1024]})
        result = _envelope('mesh_work_context')
        result['snapshot'] = provenance
        result['result'] = {'work': work, 'components': components, 'next_requirements': next_requirements}
        from agent_mesh.core.mcp_context_records import _private_message_text
        all_records = [work, *(record for component in components.values() for record in component['records'])]
        for record in all_records:
            changed = False
            for finding in record['findings']:
                safe = _private_message_text(conn, binding, finding['summary'])
                changed = changed or safe != finding['summary'] or len(safe) > 2048
                finding['summary'] = safe[:2048]
            if changed:
                marker = {'code': 'private_metadata_omitted', 'severity': 'info',
                    'summary': 'Private message text was omitted from this summary.', 'evidence_refs': []}
                if len(record['findings']) >= 32:
                    record['findings'][-1] = marker
                elif marker not in record['findings']:
                    record['findings'].append(marker)
        for component in components.values():
            if any(f['code'] in _LIMITATIONS for record in component['records'] for f in record['findings']):
                _incomplete(component, 'source_warning')
        if any(f['code'] in _LIMITATIONS for f in work['findings']):
            result['omissions'].append({'component': 'work', 'count': None, 'reason': 'unavailable'})
        finished = _finish(result, limit, max_bytes)
        context.recapture_canonical(require_unchanged=True)
        return finished
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError('authoritative_projection_unavailable') from None
    finally:
        conn.close()
