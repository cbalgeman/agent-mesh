"""Exact public detail from a caller-owned canonical replay, never a store opener.

The caller authorizes the selector before calling and retains its source lock.
Native reference revisions and the digest of this public content are distinct.
Private fields are never serialized; loss of authored detail is explicit.
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from agent_mesh.core.backlog_service import backlog_payload_from_row
from agent_mesh.core.agent_instances import instance_full_record_revision
from agent_mesh.core.agent_rulings import AGENT_RULING_EVENT_KINDS
from agent_mesh.core.decision_invariants import normalize_decision_invariants
from agent_mesh.core.decision_projection import decision_contract_documents_from_projection
from agent_mesh.core.decision_schema import (
    DECISION_FILE_EVIDENCE_KINDS,
    decision_review_progress, decision_verification_from_projection,
    normalize_decision_review_policy, read_verified_decision_body,
)
from agent_mesh.core.dispatch_schema import INDEPENDENCE_CLASSES
from agent_mesh.core.external_native_attribution import DISPATCH_REVISION_DOMAIN, canonical_record_revision
from agent_mesh.core.human_actions import (
    HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3, HumanActionSchemaError,
    human_action_reference_freshness, normalize_human_action_questions,
)
from agent_mesh.core.mcp_context_records import (
    _HIDDEN, _PATH, _MESSAGE_TOKEN, human_action_visible, maintenance_read_authority,
    maintenance_source_authorized, message_visible,
)
from agent_mesh.store.sqlite import body_from_message_row, resolve_agent_instance, resolve_decision


class RecordContentError(ValueError):
    def __init__(self, code, *, current_reference=None):
        super().__init__(code)
        self.code = code
        self.current_reference = current_reference


_SPECS = {
    'instance': ('agent_instances', 'label'),
    'backlog': ('backlog_items', 'id'),
    'request': ('messages', 'id'), 'response': ('messages', 'id'),
    'decision': ('decisions', 'human_id'),
    'review_assurance': ('review_assurances', 'assurance_id'),
    'agent_ruling': ('agent_rulings', 'ruling_id'),
    'human_action': ('human_actions', 'action_id'),
    'handoff': ('handoffs', 'handoff_id'),
    'dispatch': ('dispatch_runs', 'run_id'),
}
# Public detail fields, not an unrestricted SQLite or canonical-payload dump.
_FIELDS = {
    'backlog': 'id title item_type summary root_cause_summary architectural_category status priority launch_scope release_phase production_state disposition owner_hint lane notes workflow_origin refs_json',
    'request': 'id title summary body_authority body_fidelity workflow_origin',
    'response': 'id title summary body_authority body_fidelity workflow_origin',
    'decision': 'human_id title tier tier_valid status contract_version applicability_scope enforcement_mode owner superseded_by supersedes proposed_utc accepted_utc in_force_utc retired_utc drift_risk',
    'agent_ruling': 'ruling_id question ruling targets_json reversibility disposition assumptions_json assumptions_none revisit_condition alternatives_json rationale expected_consequence verification evidence_refs_json revision_number lifecycle_state requires_attention acknowledged_utc challenged_utc created_utc updated_utc',
    'human_action': 'action_id recipient kind reason ask recommendation choice_options_json recommended_choice_id consequence source_ref_json assumption_refs_json local_assumptions_json evidence_refs_json blockers_json urgency_json revision_sha256 curation_revision_sha256 configuration_revision revision_number state resolution_ref_json response_origin response_text response_ref_json selected_choice_id selected_choice_json attention_code attention_reason attention_origin human_pinned',
    'handoff': 'handoff_id contract_version lane objective verified_completed_summary verified_completed_json stop_line open_questions_json next_safe_action refs_json assumptions_json risks_json unverified_notes_json context_json supersedes git_snapshot_sha256',
    'review_assurance': 'assurance_id request_id bound policy_id policy_digest policy_revision disposition finding_counts_json management_level recorded_utc valid_until_utc authoritative',
    'dispatch': 'run_id run_mode input_message_id target_agent classification gate gate_reason_code grounding_complete grounding_digest response_mode status planned block_reason_codes_json missing_count error_class planned_utc started_utc completed_utc failed_utc attempt_number management_level terminal_code',
}
# Keys permitted inside authored structured detail. Unknown nested metadata is
# omitted rather than exposed merely because it occurred under an allowed field.
_NESTED = frozenset('kind domain public_id revision_sha256 type value schema id title text summary action status state reason description evidence_refs refs reference source_ref assumption_refs local_assumptions blockers choices choice_id label consequence recommendation selected_choice_id path sha256 binding media_type size_bytes role relation severity attack why_it_lands corrective_wording residual_weakness fatal material minor stable_id digest requirement acceptance_criteria constraints steering decisions verified_evidence uncertainty next_work completed outcome expected observed code priority likelihood impact mitigation question answer rationale verification event_id lifecycle_version reason_code note replacement_assurance_id occurred_utc lifecycle_event_id required recipient'.split())
_GROUPED_NESTED = _NESTED | {'selected_option', 'question_id', 'prompt', 'options', 'recommended_choice_id'}
_SHA = re.compile(r'[0-9a-f]{64}')
_MAX = 64 * 1024 * 1024


def _check(deadline):
    if time.monotonic() >= deadline:
        raise RecordContentError('record_read_deadline')


def _visible(conn, domain, row, binding):
    if domain == 'instance':
        return row['id'] == binding.instance_id
    if domain in {'request', 'response'}:
        return row['kind'] == domain and message_visible(conn, row, binding)
    if domain == 'human_action':
        return human_action_visible(conn, row, binding)
    if domain in {'agent_ruling', 'review_assurance', 'dispatch'}:
        key = 'input_message_id' if domain == 'dispatch' else 'request_id'
        request = conn.execute('SELECT * FROM messages WHERE id=?', (row[key],)).fetchone()
        return request is not None and request['kind'] == 'request' and message_visible(conn, request, binding)
    return True


def _message_text(text, conn, binding, deadline):
    def substitute(match):
        _check(deadline)
        row = conn.execute('SELECT * FROM messages WHERE id=?', (match.group(0),)).fetchone()
        return match.group(0) if message_visible(conn, row, binding) else '[message omitted]'
    return _MESSAGE_TOKEN.sub(substitute, text)


def _clean(value, conn, binding, limitations, deadline, depth=0, allowed_nested=_NESTED):
    _check(deadline)
    if depth > 24:
        raise RecordContentError('record_content_limit')
    if isinstance(value, str):
        safe = _message_text(_PATH.sub('[path omitted]', _HIDDEN.sub('[instance omitted]', value)), conn, binding, deadline)
        # Provider/session URLs and credential-shaped prose are not public detail.
        safe = re.sub(r'\b(?:https?|file|plugin)://\S+', '[locator omitted]', safe)
        if safe != value:
            limitations.add('private_content_omitted')
        return safe
    if isinstance(value, list):
        return [_clean(v, conn, binding, limitations, deadline, depth + 1, allowed_nested) for v in value]
    if isinstance(value, dict):
        typed = value.get('kind') == 'canonical_reference'
        simple = 'type' in value and 'value' in value
        if typed or simple:
            aliases = {'req': 'request', 'res': 'response', 'review_request': 'request',
                       'review_response': 'response', 'proposed_decision': 'decision'}
            domain = value.get('domain') if typed else value.get('type')
            domain = aliases.get(domain, domain)
            identifier = value.get('public_id') if typed else value.get('value')
            if simple and domain == 'origin' and identifier in {'self-hosting', 'runtime-integration', 'external-input'}:
                return {'type': 'origin', 'value': identifier}
            if domain not in _SPECS or type(identifier) is not str:
                limitations.add('references_omitted')
                return None
            row = _row(conn, domain, identifier)
            if row is None or not _visible(conn, domain, row, binding):
                limitations.add('references_omitted')
                return None
        result = {}
        for key, item in value.items():
            if key not in allowed_nested:
                limitations.add('structured_fields_omitted')
                continue
            if key == 'replacement_assurance_id' and item:
                replacement = _row(conn, 'review_assurance', item) if type(item) is str else None
                if replacement is None or not _visible(conn, 'review_assurance', replacement, binding):
                    limitations.add('references_omitted')
                    item = None
            result[key] = _clean(item, conn, binding, limitations, deadline, depth + 1, allowed_nested)
        return result
    if value is None or type(value) in (bool, int, float):
        return value
    raise RecordContentError('record_projection_unavailable')


def _row(conn, domain, identifier):
    if domain == 'instance':
        return resolve_agent_instance(conn, identifier)
    if domain == 'decision':
        internal = resolve_decision(conn, identifier)
        return conn.execute('SELECT * FROM decisions WHERE dec_ulid=?', (internal,)).fetchone() if internal else None
    table, key = _SPECS[domain]
    return conn.execute(f'SELECT * FROM {table} WHERE {key}=?', (identifier,)).fetchone()


def _fields(row, names):
    result = {}
    for key in names.split():
        value = row[key]
        if key.endswith('_json'):
            value = json.loads(value) if value else None
            key = key[:-5]
        result[key] = value
    return result


def _versioned_human_action_detail(row):
    """Read validated grouped fields from the canonical projection, not event text."""

    version = row['contract_version']
    if version == HUMAN_ACTION_SCHEMA:
        return {}
    if version not in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3}:
        raise RecordContentError('unsupported_contract_version')
    try:
        questions = json.loads(row['questions_json'])
        if type(questions) is not list:
            raise ValueError('questions not an array')
        if questions:
            questions = normalize_human_action_questions(questions)
            if row['kind'] != 'choice':
                raise ValueError('questions require choice kind')
        answers = json.loads(row['selected_answers_json']) if row['selected_answers_json'] else []
        if type(answers) is not list or (answers and len(answers) != len(questions)):
            raise ValueError('answers not a complete array')
        for answer, question in zip(answers, questions):
            if (type(answer) is not dict
                    or set(answer) != {'question_id', 'selected_choice_id', 'selected_option'}
                    or answer['question_id'] != question['id']):
                raise ValueError('answer does not match question')
            option = next((option for option in question['options']
                           if option['id'] == answer['selected_choice_id']), None)
            if option is None or answer['selected_option'] != option:
                raise ValueError('answer snapshot does not match option')
    except (KeyError, TypeError, ValueError, HumanActionSchemaError):
        raise RecordContentError('record_projection_unavailable') from None
    detail = {'schema': version, 'questions': questions, 'selected_answers': answers}
    if version == HUMAN_ACTION_SCHEMA_V3:
        # Presence/count metadata only. Paths, labels, digests and producer
        # bytes are outside this exact-read contract and grant no file access.
        from agent_mesh.core.human_action_evidence import (
            normalize_media_refs, normalize_text_diff_assets, validate_text_diff_ref,
        )
        try:
            evidence = json.loads(row['ask_evidence_json'])
            if type(evidence) is not dict or set(evidence) - {'media_refs', 'text_diff_ref', 'text_diff_assets'}:
                raise ValueError('invalid evidence projection')
            media = normalize_media_refs(evidence.get('media_refs'))
            assets = normalize_text_diff_assets(evidence.get('text_diff_assets'))
            if 'text_diff_ref' in evidence:
                validate_text_diff_ref(evidence['text_diff_ref'])
            elif assets:
                raise ValueError('assets without diff')
        except (KeyError, TypeError, ValueError):
            raise RecordContentError('record_projection_unavailable') from None
        detail.update(media_count=len(media), text_diff_present='text_diff_ref' in evidence,
                      text_diff_asset_count=len(assets), evidence_content_omitted=True)
    return detail


def _decision_supporting_detail(conn, row, binding, limitations, deadline):
    """Select established public decision authority, never raw projection metadata."""

    def safe(value):
        _check(deadline)
        if isinstance(value, str):
            return _clean(value, conn, binding, limitations, deadline)
        if isinstance(value, list):
            return [safe(item) for item in value]
        if isinstance(value, dict):
            if value.get('kind') == 'canonical_reference':
                domain, identifier = value.get('domain'), value.get('public_id')
                target = (_row(conn, domain, identifier)
                          if domain in _SPECS and type(identifier) is str else None)
                if target is None or not _visible(conn, domain, target, binding):
                    limitations.add('references_omitted')
                    return None
            result = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise RecordContentError('record_projection_unavailable')
                if _clean(key, conn, binding, limitations, deadline) != key:
                    limitations.add('structured_fields_omitted')
                    continue
                result[key] = safe(item)
            return result
        if value is None or type(value) in (bool, int, float):
            return value
        raise RecordContentError('record_projection_unavailable')

    dec_ulid = row['dec_ulid']
    meta = json.loads(row['meta_json'] or '{}')
    if not isinstance(meta, dict):
        raise RecordContentError('record_projection_unavailable')
    revision = human_action_reference_freshness(conn, {'domain': 'decision',
        'public_id': row['human_id'], 'revision_sha256': '0'*64})['current_revision_sha256']
    policy = normalize_decision_review_policy(meta.get('review_policy', {}), allow_extensions=True)
    assumptions = []
    for item in conn.execute('SELECT assumption_id,status,text,references_json FROM decision_assumptions '
                             'WHERE dec_ulid=? ORDER BY assumption_id', (dec_ulid,)):
        references = json.loads(item['references_json'] or '[]')
        if not isinstance(references, list) or not all(type(ref) is str for ref in references):
            raise RecordContentError('record_projection_unavailable')
        assumptions.append({'id': item['assumption_id'], 'status': item['status'],
                            'text': item['text'], 'references': references})
    evidence = {}
    file_evidence = []
    for item in conn.execute('SELECT evidence_kind,ref_value FROM decision_evidence '
                             'WHERE dec_ulid=? ORDER BY evidence_kind,ref_value', (dec_ulid,)):
        kind, reference = item['evidence_kind'], item['ref_value']
        evidence.setdefault(kind, []).append(reference)
        if kind in DECISION_FILE_EVIDENCE_KINDS:
            file_evidence.append({'kind': kind, 'reference': reference,
                'status': 'unavailable',
                'reason': 'independent_artifact_authorization_required'})
            limitations.add('decision_file_evidence_freshness_not_checked')
    invariants = normalize_decision_invariants([
        json.loads(item['invariant_json']) for item in conn.execute(
            'SELECT invariant_json FROM decision_invariants WHERE dec_ulid=? '
            'ORDER BY ordinal,invariant_id', (dec_ulid,))])
    verification = []
    for item in conn.execute('SELECT * FROM decision_verifications WHERE dec_ulid=? ORDER BY command',
                             (dec_ulid,)):
        definition = decision_verification_from_projection(item)
        verification.append({'definition': definition, 'last_verified_utc': item['last_verified_utc'] or '',
                             'last_outcome': item['last_outcome'] or 'never'})
    contract_documents = decision_contract_documents_from_projection(conn, dec_ulid)
    if contract_documents:
        limitations.add('decision_contract_document_freshness_not_checked')
    return safe({'review_policy': policy, 'review_progress': decision_review_progress(meta, revision),
                 'assumptions': assumptions, 'evidence': evidence, 'file_evidence': file_evidence,
                 'invariants': invariants, 'verification': verification,
                 'contract_documents': contract_documents})


def _ruling_supporting_detail(conn, row, binding, limitations, deadline):
    """Select request-bound ruling basis and lifecycle without raw event payloads."""
    limitations.add('ruling_current_authority_not_evaluated')
    limitations.add('ruling_lifecycle_not_bound_by_native_revision')
    result = {}
    basis = json.loads(row['authority_basis_json'] or 'null')
    if (isinstance(basis, list) and len(basis) == 1 and isinstance(basis[0], dict)
            and set(basis[0]) == {'kind', 'request_id', 'authority_revision_sha256'}
            and basis[0]['kind'] == 'open_request_ruling_scope_v1'
            and basis[0]['request_id'] == row['request_id']
            and type(basis[0]['authority_revision_sha256']) is str
            and _SHA.fullmatch(basis[0]['authority_revision_sha256'])):
        result['authority_basis'] = [{
            'kind': 'open_request_ruling_scope_v1',
            'request_id': _clean(row['request_id'], conn, binding, limitations, deadline),
            'authority_revision_sha256': basis[0]['authority_revision_sha256'],
        }]
        work_ref = json.loads(row['work_ref_json'] or 'null')
        if (isinstance(work_ref, dict)
                and work_ref == {'kind': 'canonical_reference', 'domain': 'request',
                                 'public_id': row['request_id'],
                                 'revision_sha256': basis[0]['authority_revision_sha256']}):
            result['work_ref'] = _clean(work_ref, conn, binding, limitations, deadline)
            limitations.add('ruling_work_reference_freshness_not_checked')
        else:
            limitations.add('ruling_work_reference_unavailable')
    else:
        limitations.add('ruling_authority_basis_unavailable')
    history = []
    for item in conn.execute('SELECT event_kind,target_revision,reason,occurred_utc,event_seq '
                             'FROM agent_ruling_events WHERE ruling_id=? ORDER BY event_seq,event_id',
                             (row['ruling_id'],)):
        _check(deadline)
        if item['event_kind'] not in AGENT_RULING_EVENT_KINDS or not _SHA.fullmatch(item['target_revision']):
            raise RecordContentError('record_projection_unavailable')
        revision = conn.execute(
            'SELECT payload_json FROM agent_ruling_revisions '
            'WHERE ruling_id=? AND revision_sha256=? AND event_seq<=? '
            'ORDER BY event_seq DESC LIMIT 1',
            (row['ruling_id'], item['target_revision'], item['event_seq']),
        ).fetchone()
        payload = json.loads(revision['payload_json']) if revision is not None else None
        event_basis = payload.get('authority_basis') if isinstance(payload, dict) else None
        event_request_id = (event_basis[0].get('request_id')
                            if isinstance(event_basis, list) and len(event_basis) == 1
                            and isinstance(event_basis[0], dict) else None)
        event_request = (_row(conn, 'request', event_request_id)
                         if type(event_request_id) is str else None)
        if (event_request is None or event_request['kind'] != 'request'
                or not _visible(conn, 'request', event_request, binding)):
            limitations.add('ruling_history_omitted')
            continue
        history.append({'event': item['event_kind'],
                        'revision_sha256': item['target_revision'],
                        'reason': _clean(item['reason'] or '', conn, binding, limitations, deadline),
                        'occurred_utc': _clean(item['occurred_utc'], conn, binding, limitations, deadline)})
    result['history'] = history
    return result


def _assurance_supporting_detail(conn, row, binding, limitations, deadline):
    """Select public evidence metadata, never raw reviewer or artifact envelopes."""
    limitations.add('assurance_current_gate_not_evaluated')
    limitations.add('assurance_lifecycle_not_bound_by_native_revision')
    result = {}
    reviewer = json.loads(row['reviewer_json'] or 'null')
    if (isinstance(reviewer, dict)
            and all(type(reviewer.get(key)) is str for key in ('participant', 'role', 'independence_class'))
            and reviewer['independence_class'] in INDEPENDENCE_CLASSES):
        result['reviewer'] = {key: _clean(reviewer[key], conn, binding, limitations, deadline)
                              for key in ('participant', 'role', 'independence_class')}
    else:
        limitations.add('assurance_reviewer_detail_unavailable')
    subject = json.loads(row['subject_json'] or 'null')
    if (isinstance(subject, dict)
            and all(type(subject.get(key)) is str for key in ('type', 'digest', 'privacy_class'))):
        result['subject_binding'] = {key: _clean(subject[key], conn, binding, limitations, deadline)
                                     for key in ('type', 'digest', 'privacy_class')}
        limitations.add('assurance_subject_detail_not_delivered')
    else:
        limitations.add('assurance_subject_binding_unavailable')
    count = conn.execute('SELECT COUNT(*) FROM assurance_artifact_refs WHERE assurance_id=?',
                         (row['assurance_id'],)).fetchone()[0]
    result['artifact_count'] = count
    if count:
        limitations.add('assurance_artifact_details_not_delivered')
    return result


def _dispatch_supporting_detail(conn, row, binding, limitations, deadline):
    """Report recorded stages separately, without inferring delivery or gate success."""
    _check(deadline)
    limitations.add('dispatch_supporting_records_not_bound_by_native_revision')
    limitations.add('dispatch_assurance_gate_not_evaluated')
    policy = (conn.execute('SELECT policy_id,request_id,policy_digest FROM dispatch_policies '
                           'WHERE policy_id=?', (row['policy_id'],)).fetchone()
              if row['policy_id'] else None)
    policy_bound = (policy is not None and policy['request_id'] == row['input_message_id']
                    and policy['policy_digest'] == row['policy_digest'])
    if row['policy_id'] and not policy_bound:
        limitations.add('dispatch_policy_binding_unavailable')
    response = (conn.execute('SELECT * FROM messages WHERE id=?',
                             (row['output_message_id'],)).fetchone()
                if row['output_message_id'] else None)
    response_visible = (response is not None and response['kind'] == 'response'
                        and response['request_id'] == row['input_message_id']
                        and message_visible(conn, response, binding))
    if row['output_message_id'] and not response_visible:
        limitations.add('dispatch_response_unavailable')
    lease_rows = conn.execute('SELECT status,target_agent FROM dispatch_leases WHERE run_id=? '
                          'AND input_message_id=? ORDER BY event_seq,lease_id',
                          (row['run_id'], row['input_message_id'])).fetchall()
    leases = [item for item in lease_rows if item['target_agent'] == row['target_agent']]
    lease_binding_unavailable = len(leases) != len(lease_rows)
    if lease_binding_unavailable:
        limitations.add('dispatch_lease_binding_unavailable')
    lease_status = ('unavailable' if lease_binding_unavailable else
                    'open' if any(item['status'] == 'open' for item in leases)
                    else 'released' if leases and all(item['status'] == 'released' for item in leases)
                    else 'unavailable' if leases else 'not_recorded')
    if lease_status == 'unavailable':
        limitations.add('dispatch_lease_state_unavailable')
    assurance_count = (conn.execute(
        'SELECT COUNT(*) FROM review_assurances WHERE attempt_id=? AND request_id=? '
        'AND originating_response_id=? AND bound=1 AND authoritative=1',
        (row['run_id'], row['input_message_id'], response['id']),
    ).fetchone()[0] if response_visible else 0)
    terminal_status = (row['status'] if row['status'] in
                       {'completed', 'failed', 'cancelled', 'timed_out', 'parent_lost'}
                       else 'not_recorded')
    return {'stages': {
        'policy': ({'status': 'recorded', 'policy_id': policy['policy_id'],
                    'policy_digest': policy['policy_digest']} if policy_bound else
                   {'status': 'unavailable' if row['policy_id'] else 'not_recorded'}),
        'plan': {'status': 'recorded' if row['planned'] else 'not_recorded'},
        'launch': {'status': 'recorded' if row['started_utc'] else 'not_recorded'},
        'response': {'status': 'committed', 'response_id': response['id']} if response_visible else
                    {'status': 'unavailable' if row['output_message_id'] else 'not_recorded'},
        'terminal': {'status': terminal_status},
        'lease': {'status': lease_status, 'count': len(leases)},
        'assurance': {'status': 'recorded_unverified' if assurance_count else 'not_recorded',
                      'count': assurance_count},
    }}


def record_content(conn, domain, public_id, revision, *, binding, config, records, deadline,
                   context=None, authorize=None):
    """Return exact public bytes, or None for missing/inaccessible records.

    Raises a closed code; stale errors carry only an authorized current reference.
    Instance detail uses its own full-record projection revision. The separate
    address-authority digest is never substituted for it.
    """
    _check(deadline)
    if (type(public_id) is not str or not 1 <= len(public_id) <= 160
            or _HIDDEN.search(public_id) or '/' in public_id or '\\' in public_id
            or type(revision) is not str or not _SHA.fullmatch(revision)):
        raise RecordContentError('invalid_record_reference')
    if domain not in _SPECS:
        raise RecordContentError('unsupported_record_domain')
    try:
        return _content(conn, domain, public_id, revision, binding, config, records, deadline,
                        context, authorize)
    except RecordContentError:
        raise
    except Exception:
        raise RecordContentError('record_content_unavailable') from None


def _content(conn, domain, public_id, revision, binding, config, records, deadline,
             context, authorize):
    row = _row(conn, domain, public_id)
    ordinary_visible = row is not None and _visible(conn, domain, row, binding)
    maintenance_scope = (domain == 'human_action' and row is not None
                         and getattr(config, 'store_id', None) == getattr(binding, 'store_id', None)
                         and maintenance_read_authority(
                             conn, row, binding, source_authorized=True) is not None)
    # The host authorizes the top-level instance selector. Embedded instance
    # references have no such independent grant and remain self-only.
    if row is None or (domain != 'instance' and not ordinary_visible
                       and not maintenance_scope):
        return None
    source_authorized = (maintenance_scope and maintenance_source_authorized(
        context, conn, row, authorize))
    if maintenance_scope and maintenance_read_authority(
            conn, row, binding, source_authorized=source_authorized) is None:
        return None
    reference = {'kind': 'canonical_reference', 'domain': domain,
                 'public_id': str(row[_SPECS[domain][1]]), 'revision_sha256': revision}
    current = (instance_full_record_revision(conn, row) if domain == 'instance'
               else canonical_record_revision(DISPATCH_REVISION_DOMAIN, row) if domain == 'dispatch'
               else human_action_reference_freshness(conn, reference)['current_revision_sha256'])
    if not _SHA.fullmatch(current):
        raise RecordContentError('record_revision_unavailable')
    reference['revision_sha256'] = current
    if current != revision:
        raise RecordContentError('stale_reference', current_reference=reference)
    limitations = set()
    detail = ({'handle': row['label'], 'status': row['status'],
               'provider': row['provider'], 'workstream': row['workstream'] or '',
               'runtime_profile': row['runtime_profile'] or '',
               'resumable': bool(row['resumable']), 'adapter_trust': row['adapter_trust'],
               'binding_source': row['last_binding_source'] or '',
               'terminal_outcome': row['terminal_outcome'] or ''}
              if domain == 'instance' else _fields(row, _FIELDS[domain]))
    maintenance = None
    if domain == 'human_action':
        detail.update(_versioned_human_action_detail(row))
        if row['contract_version'] == HUMAN_ACTION_SCHEMA_V3:
            limitations.add('private_evidence_metadata_only')
        maintenance = (maintenance_read_authority(
            conn, row, binding, source_authorized=source_authorized)
            if maintenance_scope else None)
        if maintenance is not None:
            nested = ('assumption_refs', 'local_assumptions', 'evidence_refs',
                      'blockers', 'urgency', 'resolution_ref', 'response_ref')
            if any(detail.get(key) for key in nested):
                limitations.add('maintenance_nested_refs_omitted')
            for key in ('assumption_refs', 'local_assumptions', 'evidence_refs', 'blockers'):
                detail[key] = []
            detail['urgency'] = {}
            detail['resolution_ref'] = None
            detail['response_ref'] = None
            detail.update(maintenance)
    if domain in {'review_assurance', 'agent_ruling', 'dispatch'}:
        # Public detail deliberately excludes raw author/runtime/authority
        # envelopes. Substantive narrative is not complete authority delivery.
        limitations.add('supporting_evidence_not_delivered')
    if domain == 'backlog':
        payload = backlog_payload_from_row(row)
        if 'human_attention' in payload:
            detail['human_attention'] = payload['human_attention']
        owner = conn.execute('SELECT label FROM agent_instances WHERE id=?', (row['owner_instance_id'],)).fetchone()
        detail['owner_instance_handle'] = owner['label'] if owner else None
        detail['links'] = [{'type': r['ref_type'], 'value': r['ref_value']} for r in conn.execute(
            'SELECT ref_type,ref_value FROM backlog_item_links WHERE item_id=? ORDER BY event_seq,link_event_id', (public_id,))]
    if domain in {'request', 'response'}:
        body = body_from_message_row(row)
        raw = body.encode('utf-8')
        if len(raw) > _MAX or len(raw) != row['body_bytes'] or hashlib.sha256(raw).hexdigest() != row['body_sha']:
            raise RecordContentError('record_body_unavailable')
        expected_kind = 'req_created' if domain == 'request' else 'res_posted'
        evidence = None
        for record in records:
            _check(deadline)
            if record.get('kind') == expected_kind and record.get('entity_id') == public_id:
                evidence = record.get('payload', {}).get('body')
        if evidence != body:
            raise RecordContentError('record_body_unavailable')
        detail['body'] = body
        detail['body_sha256'] = row['body_sha']
        # This native reference binds body, not lifecycle. Keep body detail stable.
    if domain == 'decision':
        detail['body'] = read_verified_decision_body(config.agent_dir, body_path=row['body_path'],
            body_sha=row['body_sha'], body_bytes=row['body_bytes'], max_bytes=_MAX).decode('utf-8')
        detail['body_sha256'] = row['body_sha']
        detail['affected_paths'] = [r['pattern'] for r in conn.execute("SELECT pattern FROM decision_globs WHERE dec_ulid=? AND kind='affected' ORDER BY pattern", (row['dec_ulid'],))]
        detail['exempt_paths'] = [r['pattern'] for r in conn.execute("SELECT pattern FROM decision_globs WHERE dec_ulid=? AND kind='exempt' ORDER BY pattern", (row['dec_ulid'],))]
        detail['required_checks'] = [r['check_name'] for r in conn.execute('SELECT check_name FROM decision_checks WHERE dec_ulid=? ORDER BY check_name', (row['dec_ulid'],))]
        # Additional native authority is not implied by delivering this body.
        limitations.add('decision_supporting_records_not_delivered')
        decision_support = _decision_supporting_detail(conn, row, binding, limitations, deadline)
    if domain == 'agent_ruling':
        ruling_support = _ruling_supporting_detail(conn, row, binding, limitations, deadline)
    if domain == 'dispatch':
        dispatch_support = _dispatch_supporting_detail(conn, row, binding, limitations, deadline)
    if domain == 'review_assurance':
        assurance_support = _assurance_supporting_detail(conn, row, binding, limitations, deadline)
        response = conn.execute('SELECT * FROM messages WHERE id=?', (row['originating_response_id'],)).fetchone()
        response_visible = (response is not None and response['kind'] == 'response'
                            and response['request_id'] == row['request_id']
                            and message_visible(conn, response, binding))
        detail['originating_response_id'] = response['id'] if response_visible else None
        if not response_visible or not response['review_envelope_json']:
            limitations.add('review_response_unavailable')
        envelope = json.loads(response['review_envelope_json']) if response_visible and response['review_envelope_json'] else {}
        detail['inline_findings'] = envelope.get('inline_findings', [])
        counts = detail['finding_counts'] or {}
        if sum(counts.get(k, 0) for k in ('fatal', 'material', 'minor')) != len(detail['inline_findings']):
            limitations.add('review_finding_details_not_delivered')
        # Full correction history is separate from the finding's native revision.
        detail['corrections'] = [_fields(r, 'lifecycle_event_id lifecycle_version state reason_code note occurred_utc replacement_assurance_id') for r in conn.execute('SELECT * FROM review_assurance_lifecycle WHERE assurance_id=? ORDER BY lifecycle_version', (public_id,))]
    # Top-level allowlist is separate from structured authored-field key policy.
    maintenance_authored = ({key: detail[key] for key in (
        'reason', 'ask', 'recommendation', 'consequence', 'choice_options')}
        if maintenance is not None else {})
    detail = {
        key: _clean(value, conn, binding, limitations, deadline,
                    allowed_nested=_GROUPED_NESTED if domain == 'human_action'
                    and key in {'questions', 'selected_answers'} else _NESTED)
        for key, value in detail.items()
    }
    if maintenance is not None:
        if any(detail[key] != value for key, value in maintenance_authored.items()):
            raise RecordContentError('record_body_unavailable')
        # Only an independently visible canonical source may retain its ID.
        # The target grant never provides its referenced body or other refs.
        source = json.loads(str(row['source_ref_json']))
        if (source_authorized
                and type(source) is dict and source.get('kind') == 'canonical_reference'
                and set(source) == {'kind', 'domain', 'public_id', 'revision_sha256'}
                and isinstance(source.get('domain'), str)
                and isinstance(source.get('public_id'), str)
                and _SHA.fullmatch(str(source.get('revision_sha256') or ''))):
            detail['source_ref'] = source
            detail['maintenance_clarification_suffix'] = maintenance['maintenance_clarification_suffix']
        else:
            detail['source_ref'] = None
            detail['maintenance_clarification_suffix'] = ''
            limitations.add('maintenance_source_ref_unavailable')
    if domain == 'decision':
        detail.update(decision_support)
    if domain == 'agent_ruling':
        detail.update(ruling_support)
    if domain == 'review_assurance':
        detail.update(assurance_support)
    if domain == 'dispatch':
        detail.update(dispatch_support)
    document = {'schema': 'agent-mesh.mcp-public-detail.v1', 'domain': domain,
                'reference': reference, 'detail': detail, 'limitations': sorted(limitations)}
    content = json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
    if len(content) > _MAX:
        raise RecordContentError('record_content_limit')
    _check(deadline)
    return {'reference': reference, 'format': 'canonical_json', 'content': content,
            'content_revision_sha256': hashlib.sha256(content).hexdigest(),
            'limitations': sorted(limitations)}
