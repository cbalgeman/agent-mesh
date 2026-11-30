"""Closed public records from one caller-owned verified SQLite snapshot.

The host supplies its authenticated binding and continuously held snapshot.
These helpers never open a store, authenticate arguments or fetch referenced
files. Unsupported/unavailable projections raise; missing or inaccessible rows
return None without exposing private recipient or instance details.
"""
from __future__ import annotations

import json
import re
from typing import Any

from agent_mesh.core.human_actions import (
    HumanActionSchemaError,
    human_action_reference_freshness, maintenance_clarification_suffix,
    maintenance_role_eligibility,
)
from agent_mesh.store.sqlite import resolve_decision


class ContextRecordError(ValueError):
    """Closed diagnostic code, without IDs, paths or source metadata."""


_SPECS = {
    "backlog": ("backlog_items", "id", "title", "status"),
    "request": ("messages", "id", "title", "status"),
    "response": ("messages", "id", "title", "status"),
    "decision": ("decisions", "human_id", "title", "status"),
    "review_assurance": ("review_assurances", "assurance_id", "disposition", "disposition"),
    "agent_ruling": ("agent_rulings", "ruling_id", "question", "lifecycle_state"),
    "human_action": ("human_actions", "action_id", "ask", "state"),
    "handoff": ("handoffs", "handoff_id", "objective", "contract_version"),
}
_SHA = re.compile(r"[0-9a-f]{64}")
_HIDDEN = re.compile(r"AI-\d{8}-\d{2,}")
_MESSAGE_TOKEN = re.compile(r"(?:REQ|RES)-[A-Za-z0-9_-]+")
_PATH = re.compile(r"(?<!\w)/(?:[^\s]+)")


def _json(value, expected):
    try:
        result = json.loads(value) if isinstance(value, str) else value
    except (ValueError, TypeError):
        raise ContextRecordError("record_projection_unavailable") from None
    if not isinstance(result, expected):
        raise ContextRecordError("record_projection_unavailable")
    return result


def message_visible(conn, row, binding) -> bool:
    """Exact instance addressing overrides broad participant matching.

    Responses inherit the request's scope, preventing a reply from broadening a
    private request. Legacy participant-only messages use their recipient route.
    """
    if row is None:
        return False
    sender_instance = str(row["sender_instance_id"] or "")
    if sender_instance and sender_instance == binding.instance_id:
        return True
    if row["kind"] == "response":
        parent = conn.execute("SELECT * FROM messages WHERE id=? AND kind='request'",
                              (row["request_id"],)).fetchone()
        return message_visible(conn, parent, binding) if parent is not None else False
    targets = _json(row["recipient_instance_ids_json"] or "[]", list)
    recipients = _json(row["recipients_json"] or "[]", list)
    if not all(type(v) is str for v in [*targets, *recipients]):
        raise ContextRecordError("record_projection_unavailable")
    if targets:
        return binding.instance_id in targets
    return binding.participant in recipients or (not sender_instance and row["sender"] == binding.participant)


def human_action_visible(conn, row, binding):
    if row["author_instance_id"] == binding.instance_id or row["recipient"] == binding.participant:
        return True
    configuration = conn.execute("SELECT * FROM human_action_configuration WHERE singleton_id=1").fetchone()
    if configuration is None or not configuration["enabled"]:
        return False
    recipients = _json(configuration["recipients_json"], list)
    curators = _json(configuration["curators_json"], list)
    for curator in curators:
        if not isinstance(curator, dict) or not isinstance(curator.get("recipients"), list):
            raise ContextRecordError("record_projection_unavailable")
        if (curator.get("instance_handle") == binding.public_instance_handle
                and row["recipient"] in recipients and row["recipient"] in curator["recipients"]):
            return True
    return False


def maintenance_source_visible(conn, row, binding):
    """Whether the source identity is independently readable, without opening it."""
    try:
        source = _json(row["source_ref_json"], dict)
        if (source.get("kind") != "canonical_reference"
                or set(source) != {"kind", "domain", "public_id", "revision_sha256"}):
            return False
        domain, public_id = source["domain"], source["public_id"]
        if domain not in _SPECS or type(public_id) is not str:
            return False
        table, key = _SPECS[domain][:2]
        target = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (public_id,)).fetchone()
        if target is None:
            return False
        if domain in {"request", "response"}:
            return target["kind"] == domain and message_visible(conn, target, binding)
        if domain == "human_action":
            return human_action_visible(conn, target, binding)
        if domain in {"agent_ruling", "review_assurance"}:
            request = conn.execute("SELECT * FROM messages WHERE id=? AND kind='request'",
                                   (target["request_id"],)).fetchone()
            return message_visible(conn, request, binding)
        return True
    except (ContextRecordError, KeyError, TypeError, ValueError):
        return False


def maintenance_source_authorized(context, conn, row, authorize):
    """Require native and host exact-read authority before naming the source."""
    if context is None or not maintenance_source_visible(conn, row, context.binding):
        return False
    try:
        source = _json(row["source_ref_json"], dict)
        from agent_mesh.store.rebuild import _canonical_reference_revision
        revision = _canonical_reference_revision(conn, source["domain"], source["public_id"])
        if not isinstance(revision, str) or _SHA.fullmatch(revision) is None:
            return False
        selector = {"domain": source["domain"], "id": source["public_id"],
                    "revision_sha256": revision}
        allowed = callable(authorize) and authorize(
            context, domain="exact_read", action="read", reference=selector) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    return allowed


def maintenance_read_authority(conn, row, binding, *, source_authorized=False):
    """Current default curator role for an eligible ask, not nested read authority."""
    if row is None or row["state"] != "pending" or bool(row["human_pinned"]):
        return None
    instance_id = str(getattr(binding, "instance_id", "") or "")
    handle = str(getattr(binding, "public_instance_handle", "") or "")
    participant = str(getattr(binding, "participant", "") or "")
    if (not instance_id or not handle or not participant
            or not getattr(binding, "store_id", None)
            or row["author_instance_id"] == instance_id
            or not str(row["author_instance_id"] or "").startswith("AI-")
            or str(row["author"] or "") == str(row["recipient"] or "")):
        return None
    original = conn.execute(
        "SELECT event_kind, actor, actor_instance_id FROM human_action_events "
        "WHERE action_id=? ORDER BY event_seq LIMIT 1", (row["action_id"],),
    ).fetchone()
    author_instance = conn.execute(
        "SELECT participant FROM agent_instances WHERE id=?",
        (row["author_instance_id"],),
    ).fetchone()
    if (original is None or original["event_kind"] != "human_action_created"
            or str(original["actor_instance_id"] or "") != str(row["author_instance_id"])
            or author_instance is None
            or str(author_instance["participant"] or "") != str(row["author"] or "")
            or str(original["actor"] or "") != str(row["author"] or "")):
        return None
    instance = conn.execute(
        "SELECT id,label,participant,status FROM agent_instances WHERE id=?", (instance_id,),
    ).fetchone()
    if (instance is None or instance["status"] != "active"
            or instance["label"] != handle or instance["participant"] != participant):
        return None
    config = conn.execute(
        "SELECT * FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    if (config is None or not bool(config["enabled"])
            or _SHA.fullmatch(str(config["revision_sha256"] or "")) is None):
        return None
    try:
        eligible = maintenance_role_eligibility(
            conn, actor_instance_id=instance_id, recipient=str(row["recipient"]))
    except (KeyError, TypeError, ValueError):
        return None
    if not eligible:
        return None
    operations = {"maintain_withdraw"}
    suffix = ""
    source_visible = source_authorized and maintenance_source_visible(conn, row, binding)
    try:
        revisable = (row["kind"] in {"information", "action", "review"}
                     and not _json(row["choice_options_json"], list)
                     and not _json(row["questions_json"], list)
                     and not row["recommended_choice_id"] and source_visible
                     and human_action_reference_freshness(
                         conn, _json(row["source_ref_json"], dict))["status"] == "current")
        if revisable:
            suffix = maintenance_clarification_suffix(
                _json(row["source_ref_json"], dict),
                action_schema=str(row["contract_version"]))
            operations.add("maintain_revise")
    except (ContextRecordError, HumanActionSchemaError, KeyError, TypeError, ValueError):
        pass
    return {"current_configuration_revision_sha256": str(config["revision_sha256"]),
            "permitted_maintenance_operations": sorted(operations),
            "maintenance_clarification_suffix": suffix}


def _finding(code, summary):
    return {"code": code, "severity": "info", "summary": summary, "evidence_refs": []}


def _private_message_text(conn, binding, text):
    def replace(match):
        row = conn.execute("SELECT * FROM messages WHERE id=?", (match.group(0),)).fetchone()
        return match.group(0) if message_visible(conn, row, binding) else "[message omitted]"
    return _MESSAGE_TOKEN.sub(replace, text)


def _safe_title(value, findings, conn, binding):
    text = str(value or "")
    safe = _private_message_text(conn, binding, _PATH.sub("[path omitted]", _HIDDEN.sub("[instance omitted]", text)))
    if safe != text:
        findings.append(_finding("private_metadata_omitted", "Private identifier or path text was omitted."))
    if len(safe) > 256:
        safe = safe[:256]
        findings.append(_finding("title_truncated", "The title exceeds the public record length bound."))
    return safe


def public_record(conn, domain: str, public_id: str, *, binding, _include_evidence=True) -> dict[str, Any] | None:
    """Map a visible canonical row to the frozen record schema.

    Revisions use the native typed-reference resolver, never event/approximate
    hashes. Nested evidence is visibility filtered and limited to 24 references.
    Private or unresolved evidence is named through fixed bounded findings.
    """
    if domain not in _SPECS:
        raise ContextRecordError("unsupported_record_domain")
    if (type(public_id) is not str or not 1 <= len(public_id) <= 160
            or _HIDDEN.search(public_id) or "/" in public_id or "\\" in public_id):
        raise ContextRecordError("invalid_record_reference")
    try:
        return _public_record(conn, domain, public_id, binding, _include_evidence)
    except ContextRecordError:
        raise
    except Exception:
        raise ContextRecordError("record_projection_unavailable") from None


def _public_record(conn, domain, public_id, binding, include_evidence):
    table, key, title_key, state_key = _SPECS[domain]
    if domain == "decision":
        internal = resolve_decision(conn, public_id)
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (internal,)).fetchone() if internal else None
    else:
        row = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (public_id,)).fetchone()
    if row is None or (domain in {"request", "response"} and row["kind"] != domain):
        return None
    public_id = str(row[key])
    if domain in {"request", "response"} and not message_visible(conn, row, binding):
        return None
    if domain == "human_action" and not human_action_visible(conn, row, binding):
        return None
    if domain in {"review_assurance", "agent_ruling"}:
        request = conn.execute("SELECT * FROM messages WHERE id=? AND kind='request'", (row["request_id"],)).fetchone()
        if not message_visible(conn, request, binding):
            return None
    reference = {"kind": "canonical_reference", "domain": domain, "public_id": public_id,
                 "revision_sha256": "0" * 64}
    revision = human_action_reference_freshness(conn, reference)["current_revision_sha256"]
    if not _SHA.fullmatch(revision):
        raise ContextRecordError("record_revision_unavailable")
    reference["revision_sha256"] = revision
    findings = []
    state = str(row[state_key] or "unknown")
    if domain in {"request", "response", "review_assurance"}:
        findings.append(_finding("native_revision_excludes_lifecycle",
            "The native reference revision binds content; current lifecycle state comes from this snapshot."))
    if domain == "request":
        lifecycle = conn.execute("SELECT lifecycle_state FROM request_lifecycle WHERE request_id=?", (public_id,)).fetchone()
        if lifecycle is not None:
            state = str(lifecycle["lifecycle_state"])
    if domain == "review_assurance":
        lifecycle = conn.execute("SELECT state,reason_code,note,lifecycle_version,lifecycle_event_id,replacement_assurance_id FROM review_assurance_lifecycle WHERE assurance_id=? ORDER BY lifecycle_version DESC LIMIT 1", (public_id,)).fetchone()
        state = str(lifecycle["state"]) if lifecycle is not None else "active"
        findings.append(_finding("review_evidence_only", "Review assurance is evidence, not human approval or an execution grant."))
        history = conn.execute("SELECT * FROM review_assurance_lifecycle WHERE assurance_id=? ORDER BY lifecycle_version DESC LIMIT 8", (public_id,)).fetchall()
        for correction in reversed(history):
            text = (f"Event {correction['lifecycle_event_id']}, lifecycle version {correction['lifecycle_version']}: "
                    f"{correction['state']}; {correction['reason_code'] or ''}. {correction['note'] or ''}")
            evidence = []
            replacement = correction["replacement_assurance_id"]
            if replacement:
                target = conn.execute("SELECT request_id FROM review_assurances WHERE assurance_id=?", (replacement,)).fetchone()
                request = conn.execute("SELECT * FROM messages WHERE id=? AND kind='request'", (target['request_id'],)).fetchone() if target else None
                if message_visible(conn, request, binding):
                    ref = {"kind": "canonical_reference", "domain": "review_assurance", "public_id": replacement,
                           "revision_sha256": "0" * 64}
                    ref["revision_sha256"] = human_action_reference_freshness(conn, ref)["current_revision_sha256"]
                    if not _SHA.fullmatch(ref["revision_sha256"]):
                        raise ContextRecordError("record_revision_unavailable")
                    evidence.append(ref)
                    text += " Replacement assurance is referenced."
                else:
                    text += " Replacement assurance is not delivered."
                    marker = _finding("evidence_refs_omitted", "Some correction replacement evidence is private or unresolved.")
                    if marker not in findings:
                        findings.append(marker)
            findings.append({"code": "review_lifecycle", "severity": "info",
                "summary": _bounded_summary(text, findings), "evidence_refs": evidence})
        count = conn.execute("SELECT COUNT(*) FROM review_assurance_lifecycle WHERE assurance_id=?", (public_id,)).fetchone()[0]
        if count > len(history):
            findings.append(_finding("correction_history_omitted", f"{count - len(history)} earlier lifecycle events exceed this record's history bound."))
        _review_findings(conn, row, binding, findings)
    if domain == "handoff":
        successor = conn.execute("SELECT 1 FROM handoffs WHERE supersedes=?", (public_id,)).fetchone()
        state = "superseded" if successor else "current_lane_tip"
    if domain == "agent_ruling":
        findings.append(_finding("ruling_evidence_only", "An agent ruling is evidence, not human approval or an execution grant."))
    if len(state) > 64 or _HIDDEN.search(state) or "/" in state or "\\" in state:
        raise ContextRecordError("record_state_unavailable")
    record = {"reference": reference, "schema": f"agent-mesh.mcp-{domain.replace('_', '-')}-record.v1",
              "state": state, "title": _safe_title(row[title_key], findings, conn, binding),
              "revision_sha256": revision, "evidence_refs": [], "findings": findings}
    if include_evidence:
        _evidence(conn, domain, row, binding, record)
    redacted = False
    for finding in record["findings"]:
        safe = _private_message_text(conn, binding, finding["summary"])
        redacted = redacted or safe != finding["summary"]
        finding["summary"] = safe[:2048]
    if redacted:
        record["findings"].append(_finding("private_metadata_omitted", "Private message reference text was omitted."))
    record["findings"] = _limit_findings(record["findings"])
    return record


def _limit_findings(findings):
    """Reserve bounded control facts and an explicit marker before narratives."""
    if len(findings) <= 32:
        return findings
    narrative_codes = {"review_finding", "review_lifecycle"}
    controls = [item for item in findings if item["code"] not in narrative_codes]
    narratives = [item for item in findings if item["code"] in narrative_codes]
    # Controls are finite helper-owned codes; cap defensively if future mappings
    # add more. Correction evidence precedes ordinary finding narratives.
    narratives.sort(key=lambda item: item["code"] != "review_lifecycle")
    kept = controls[:31] + narratives[:max(0, 31 - len(controls))]
    kept.append(_finding("findings_omitted", f"{len(findings) - len(kept)} findings exceed the total public record bound; control facts take precedence over narratives."))
    return kept


def _bounded_summary(text, findings):
    safe = _PATH.sub("[path omitted]", _HIDDEN.sub("[instance omitted]", text))
    if safe != text or len(safe) > 2048:
        marker = _finding("finding_text_bounded", "Finding text was redacted or truncated; the complete source remains outside this bounded record.")
        if marker not in findings:
            findings.append(marker)
    return safe[:2048] or "No text supplied."


def _review_findings(conn, row, binding, findings):
    findings.append({"code": "review_binding", "severity": "info",
        "summary": _bounded_summary(
            f"Disposition: {row['disposition']}; bound: {bool(row['bound'])}; authoritative: {bool(row['authoritative'])}; "
            f"policy: {row['policy_id'] or 'unavailable'}; policy digest: {row['policy_digest'] or 'unavailable'}; "
            f"policy revision: {row['policy_revision']}; recorded: {row['recorded_utc']}; valid until: {row['valid_until_utc']}.", findings),
        "evidence_refs": []})
    counts = _json(row["finding_counts_json"], dict)
    for severity in ("fatal", "material", "minor"):
        count = counts.get(severity)
        if type(count) is not int or count < 0:
            raise ContextRecordError("record_projection_unavailable")
        if count:
            findings.append({"code": f"review_{severity}_count", "severity": severity,
                             "summary": f"The assurance records {count} {severity} findings.", "evidence_refs": []})
    response = conn.execute("SELECT * FROM messages WHERE id=? AND kind='response'", (row["originating_response_id"],)).fetchone()
    inline = []
    if response is not None and message_visible(conn, response, binding) and response["review_envelope_json"]:
        envelope = _json(response["review_envelope_json"], dict)
        inline = envelope.get("inline_findings", [])
        if not isinstance(inline, list):
            raise ContextRecordError("record_projection_unavailable")
    fields = ("title", "attack", "why_it_lands", "corrective_wording", "residual_weakness")
    for item in inline[:8]:
        if (not isinstance(item, dict) or item.get("severity") not in {"fatal", "material", "minor"}
                or any(not isinstance(item.get(field), str) for field in fields)):
            raise ContextRecordError("record_projection_unavailable")
        summary = "\n".join(f"{field}: {item[field]}" for field in fields)
        findings.append({"code": "review_finding", "severity": item["severity"],
                         "summary": _bounded_summary(summary, findings), "evidence_refs": []})
    if len(inline) > 8 or (sum(counts.get(k, 0) for k in ("fatal", "material", "minor")) and not inline):
        findings.append(_finding("review_details_omitted", "Some finding details are unavailable, private, or exceed this record's bound; the counts are not a complete finding narrative."))


def _evidence(conn, domain, row, binding, record):
    candidates = []
    if domain == "backlog":
        candidates = _json(row["refs_json"], list)
    elif domain in {"agent_ruling", "human_action"}:
        candidates = _json(row["evidence_refs_json"], list)
        if domain == "human_action":
            candidates = [_json(row["source_ref_json"], dict), *candidates]
    elif domain == "handoff":
        candidates = _json(row["refs_json"], list)
    elif domain == "review_assurance":
        if row["originating_response_id"]:
            candidates.append({"type": "response", "value": row["originating_response_id"]})
        lifecycle = conn.execute("SELECT replacement_assurance_id FROM review_assurance_lifecycle WHERE assurance_id=? ORDER BY lifecycle_version DESC LIMIT 1", (row["assurance_id"],)).fetchone()
        if lifecycle is not None and lifecycle["replacement_assurance_id"]:
            candidates.append({"domain": "review_assurance", "public_id": lifecycle["replacement_assurance_id"]})
        subject = _json(row["subject_json"], dict)
        if subject.get("type") == "decision_revision":
            candidates.append({"domain": "decision", "public_id": subject.get("stable_id"),
                               "revision_sha256": subject.get("digest")})
        else:
            record["findings"].append(_finding("review_subject_unsupported",
                "The review subject has no supported canonical public reference in this record."))
    elif domain in {"request", "response"}:
        candidates = [dict(r) for r in conn.execute("SELECT ref_type AS type,ref_value AS value FROM message_refs WHERE message_id=? ORDER BY ref_type,ref_value", (row["id"],))]
    omitted = False
    from agent_mesh.store.rebuild import _infer_ref_type

    aliases = {"req": "request", "res": "response", "review_request": "request",
               "review_response": "response", "proposed_decision": "decision"}
    seen = set()
    for candidate in candidates[:256]:
        if isinstance(candidate, str):
            kind = _infer_ref_type(candidate)
            candidate = {"type": kind, "value": candidate.partition(":")[2].strip() if kind == "origin" else candidate}
        if not isinstance(candidate, dict):
            omitted = True
            continue
        raw_domain = candidate.get("domain") or candidate.get("type")
        domain = aliases.get(raw_domain, raw_domain)
        if domain == "origin" and candidate.get("value") in {"self-hosting", "runtime-integration", "external-input"}:
            marker = _finding("workflow_origin", f"Workflow origin: {candidate['value']}.")
            if marker not in record["findings"]:
                record["findings"].append(marker)
            continue
        identifier = candidate.get("public_id") or candidate.get("value")
        if domain not in _SPECS or not isinstance(identifier, str):
            omitted = True
            continue
        target = public_record(conn, domain, identifier, binding=binding, _include_evidence=False)
        expected = candidate.get("revision_sha256")
        if target is None or (expected is not None and expected != target["revision_sha256"]):
            omitted = True
            continue
        reference = target["reference"]
        identity = tuple(reference.values())
        if identity not in seen:
            if len(record["evidence_refs"]) >= 24:
                omitted = True
                break
            seen.add(identity)
            record["evidence_refs"].append(reference)
    if omitted or len(candidates) > 256:
        record["findings"].append(_finding("evidence_refs_omitted",
            "Some references are private, unsupported, unresolved, stale, or exceed the public record bound."))
