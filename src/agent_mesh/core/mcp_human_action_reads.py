"""Bounded, recipient-scoped Human Action context from a locked canonical prefix."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from types import SimpleNamespace
from typing import Any

from agent_mesh.core.human_actions import (
    HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3,
    HumanActionSchemaError, build_human_action_cursor,
    compare_human_action_cursors,
)
from agent_mesh.core.human_action_writer import human_action_writer_status, writer_contract_manifest_sha256
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_artifact_read import ArtifactReadError, verify_artifact_digest
from agent_mesh.core.mcp_context_records import (
    _HIDDEN, _PATH, _private_message_text, human_action_visible,
    maintenance_read_authority, maintenance_source_authorized,
)
from agent_mesh.core.mcp_record_content import (
    _row, _visible, _versioned_human_action_detail,
)
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema


_HANDLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_FIELDS = frozenset({"recipient", "work_ids", "lanes", "source_ids", "action_ids", "state", "kind",
                     "attention", "changed_since", "bounds", "reader_version"})
_URL = re.compile(r"\b(?:https?|file|plugin)://\S+")


def _encoded_size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8"))


def _validate(request: Any):
    if type(request) is not dict or set(request) - _FIELDS:
        raise BacklogAdapterError("invalid_input")
    reader_version = request.get("reader_version")
    if "reader_version" in request and reader_version != "v3":
        raise BacklogAdapterError("invalid_input")
    recipient = request.get("recipient")
    if type(recipient) is not str or _HANDLE.fullmatch(recipient) is None:
        raise BacklogAdapterError("invalid_input")
    selectors = {}
    for name in ("work_ids", "lanes", "source_ids", "action_ids"):
        values = request.get(name, [])
        maximum = 128 if name == "lanes" else 160
        if (type(values) is not list or len(values) > 12 or len(set(values)) != len(values)
                or any(type(value) is not str or not 1 <= len(value) <= maximum
                       for value in values)):
            raise BacklogAdapterError("invalid_input")
        selectors[name] = values
    if not any(selectors.values()):
        raise BacklogAdapterError("invalid_input")
    state = request.get("state", "pending")
    kind = request.get("kind")
    attention = request.get("attention")
    if (state not in {"pending", "resolved", "withdrawn"}
            or kind not in {None, "information", "choice", "review", "action", "approval"}
            or attention not in {None, "triage", "A0", "A1", "A2", "A3", "A4"}):
        raise BacklogAdapterError("invalid_input")
    bounds = request.get("bounds", {})
    if type(bounds) is not dict or set(bounds) - {"limit", "max_bytes"}:
        raise BacklogAdapterError("invalid_input")
    limit, max_bytes = bounds.get("limit", 20), bounds.get("max_bytes", 32768)
    if (type(limit) is not int or not 1 <= limit <= 20
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 32768):
        raise BacklogAdapterError("invalid_input")
    prior = request.get("changed_since")
    if prior is not None and type(prior) is not dict:
        raise BacklogAdapterError("invalid_input")
    return recipient, selectors, state, kind, attention, prior, limit, max_bytes, reader_version


def _unavailable(provenance, reason):
    result = _failure("mesh_human_action_context", "unavailable", "source_unavailable",
                      provenance)
    result["omissions"] = [{"component": "human_actions", "count": None, "reason": reason}]
    return result


def _references(value: Any):
    """Extract every nested reference before native detail/freshness expansion."""
    if isinstance(value, list):
        for item in value:
            yield from _references(item)
    elif isinstance(value, dict):
        kind = value.get("kind")
        if kind in {"canonical_reference", "project_artifact", "external_reference"}:
            yield value
        elif {"decision_id", "revision_sha256", "assumption_id"} <= set(value):
            yield {"kind": "canonical_reference", "domain": "decision",
                   "public_id": value["decision_id"],
                   "revision_sha256": value["revision_sha256"]}
        else:
            for item in value.values():
                yield from _references(item)


def _safe_text(conn, binding, value: Any) -> bool:
    if isinstance(value, str):
        return (_HIDDEN.search(value) is None and _PATH.search(value) is None
                and _URL.search(value) is None
                and _private_message_text(conn, binding, value) == value)
    if isinstance(value, list):
        return all(_safe_text(conn, binding, item) for item in value)
    if isinstance(value, dict):
        return all(_safe_text(conn, binding, item) for item in value.values())
    return value is None or type(value) in {bool, int, float}


def _authorize_nested(context, conn, row, authorize, deadline: float, *,
                      allow_artifact_reads: bool = True) -> bool:
    raw_fields = ("source_ref_json", "assumption_refs_json", "evidence_refs_json",
                  "blockers_json", "resolution_ref_json", "response_ref_json")
    for field in raw_fields:
        raw = row[field]
        if not raw:
            continue
        value = json.loads(str(raw))
        for reference in _references(value):
            kind = reference.get("kind")
            if kind == "canonical_reference":
                domain, identifier = reference.get("domain"), reference.get("public_id")
                if type(domain) is not str or type(identifier) is not str:
                    return False
                target = _row(conn, domain, identifier)
                if target is None or not _visible(conn, domain, target, context.binding):
                    return False
                from agent_mesh.store.rebuild import _canonical_reference_revision
                revision = _canonical_reference_revision(conn, domain, identifier)
                if not revision or type(reference.get("revision_sha256")) is not str:
                    return False
                selector = {"domain": domain, "id": identifier,
                            "revision_sha256": revision}
            elif kind == "project_artifact":
                # The v3 context reader is metadata-only and never opens files.
                if not allow_artifact_reads:
                    return False
                path, digest = reference.get("path"), reference.get("revision_sha256")
                if type(path) is not str or type(digest) is not str:
                    return False
                selector = {"path": path, "sha256": digest}
            else:
                return False
            try:
                allowed = callable(authorize) and authorize(context,
                    domain="exact_read", action="read", reference=selector) is True
            except Exception:
                allowed = False
            context.recapture_canonical(require_unchanged=True)
            if not allowed:
                return False
            if kind == "project_artifact":
                try:
                    verify_artifact_digest(context.config.project_root, path, digest,
                                           deadline=deadline)
                except ArtifactReadError:
                    return False
    text_fields = ("reason", "ask", "recommendation", "consequence", "response_text",
                   "attention_reason", "resolved_by", "response_origin",
                   "attention_origin", "attention_actor", "author")
    if not all(_safe_text(conn, context.binding, str(row[field] or ""))
               for field in text_fields):
        return False
    for field in ("choice_options_json", "questions_json", "local_assumptions_json", "urgency_json",
                  "selected_choice_json", "selected_answers_json"):
        if not row[field]:
            continue
        if not _safe_text(conn, context.binding, json.loads(str(row[field]))):
            return False
    for blocker in json.loads(str(row["blockers_json"])):
        if not isinstance(blocker, dict) or not _safe_text(
                conn, context.binding, blocker.get("reason")):
            return False
    for assumption in json.loads(str(row["assumption_refs_json"])):
        if not isinstance(assumption, dict):
            return False
        decision_id, assumption_id = assumption.get("decision_id"), assumption.get("assumption_id")
        if type(decision_id) is not str or type(assumption_id) is not str:
            return False
        from agent_mesh.store.sqlite import resolve_decision
        decision = resolve_decision(conn, decision_id)
        if decision is None:
            return False
        projected = conn.execute(
            "SELECT text FROM decision_assumptions WHERE dec_ulid=? AND assumption_id=?",
            (decision, assumption_id),
        ).fetchone()
        if projected is not None and not _safe_text(conn, context.binding,
                                                     str(projected["text"])):
            return False
    return True


def _writer_projection(config, conn):
    """Expose project facts and this MCP surface's narrower authoring support."""
    status = human_action_writer_status(config, conn=conn)
    reasons = [reason for reason in status["reason_codes"]
               if reason != "mcp_v2_authoring_not_supported"][:15]
    reasons.append("mcp_v2_authoring_not_supported")
    return {
        "store_id": config.store_id,
        "canonical_state": status["canonical_state"],
        "generation": status["generation"],
        "capability_revision_sha256": status["capability_revision_sha256"],
        "read_schemas": {**status["read_schemas"], "action": [schema for schema in
            status["read_schemas"].get("action", []) if schema in {HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2}]},
        "write_schemas": {"action": [HUMAN_ACTION_SCHEMA], "response": []},
        "writer_enabled": False,
        "reason_codes": reasons,
        "contract_manifest_sha256": writer_contract_manifest_sha256(),
    }


def _maintenance_action_projection(conn, row, binding, item, *, source_authorized=False):
    """Add only current exact maintenance authority to an already visible row."""
    authority = maintenance_read_authority(conn, row, binding,
                                           source_authorized=source_authorized)
    if authority is not None:
        source_visible = source_authorized
        omitted = any(item.get(key) for key in (
            "assumption_refs", "local_assumptions", "evidence_refs", "blockers",
            "urgency", "resolution_ref", "response_ref"))
        for key in ("assumption_refs", "local_assumptions", "evidence_refs", "blockers"):
            item[key] = []
        item["urgency"] = {}
        item["resolution_ref"] = None
        item["response_ref"] = None
        item["maintenance_omissions"] = (
            ([] if source_visible else ["source_reference_unavailable"])
            + (["unrelated_nested_references_omitted"] if omitted else []))
        if not source_visible:
            item["source_ref"] = None
            item["source_freshness"] = {
                "status": "unavailable", "current_revision_sha256": ""}
        item.update(authority)
    return item


def _render(recipient, freshness, cursor, visible, limit, max_bytes, provenance, writer, *,
            evidence_omitted=False):
    result = _envelope("mesh_human_action_context")
    result["snapshot"] = provenance
    result["result"] = {"recipient": recipient, "freshness": "current",
                        "cursor": cursor, "actions": visible[:limit], "writer": writer}
    evidence_omissions = ([{"component": "human_action_evidence", "count": None,
                            "reason": "private_evidence_metadata_only"}]
                          if evidence_omitted else [])
    if evidence_omissions:
        result["omissions"] = list(evidence_omissions)
        result["status"] = "incomplete"
    omitted = max(0, len(visible) - limit)
    if omitted:
        result["omissions"] = evidence_omissions + [
            {"component": "human_actions", "count": omitted, "reason": "row_limit"}]
        result["status"] = "incomplete"
    while _encoded_size(result) > max_bytes and result["result"]["actions"]:
        result["result"]["actions"].pop()
        omitted += 1
        result["omissions"] = evidence_omissions + [
            {"component": "human_actions", "count": omitted, "reason": "byte_limit"}]
        result["status"] = "incomplete"
    if _encoded_size(result) > max_bytes:
        return _unavailable(provenance, "metadata_too_large")
    result["result"]["freshness"] = freshness
    if freshness == "unchanged":
        result["result"]["actions"] = []
    if _encoded_size(result) > max_bytes:
        return _unavailable(provenance, "metadata_too_large")
    return result


def read_human_action_context(context, request: Any, *, authorize=None) -> dict[str, Any]:
    """Filter visibility before projecting, counting, cursor hashing, or rendering."""
    (recipient, selectors, state, kind, attention, prior, limit, max_bytes,
     reader_version) = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    provenance = _provenance(context, canonical)
    try:
        permitted = callable(authorize) and authorize(
            context, domain="human_action_context", action="read", recipient=recipient,
            selectors={key: list(value) for key, value in selectors.items()}) is True
    except Exception:
        permitted = False
    context.recapture_canonical(require_unchanged=True)
    if not permitted:
        raise BacklogAdapterError("write_not_authorized")

    # Reuse the native queue projection/selector and cursor semantics, but only
    # after the bound instance's row visibility has been enforced.
    from agent_mesh.cli.q import _human_action_matches_selectors, _public_human_action_row

    deadline = time.monotonic() + 5.0
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                return _unavailable(provenance, "unavailable")
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)
        args = SimpleNamespace(work=selectors["work_ids"], lane=selectors["lanes"],
                               source=selectors["source_ids"])
        rows = conn.execute(
            "SELECT h.*, author.label AS author_handle, curator.label AS attention_actor_handle "
            "FROM human_actions h "
            "LEFT JOIN agent_instances author ON author.id=h.author_instance_id "
            "LEFT JOIN agent_instances curator ON curator.id=h.attention_actor_instance_id "
            "WHERE h.recipient=? AND h.state=? "
            "ORDER BY h.human_pinned DESC, "
            "CASE h.attention_code WHEN 'A0' THEN 0 WHEN 'A1' THEN 2 "
            "WHEN 'A2' THEN 3 WHEN 'A3' THEN 4 WHEN 'A4' THEN 5 ELSE 1 END, "
            "h.relative_order, h.created_utc, h.action_id",
            (recipient, state),
        )
        visible = []
        evidence_omitted = False
        for row in rows:
            ordinary = human_action_visible(conn, row, context.binding)
            # Exact action IDs opt into the narrow maintenance projection.
            # The ordinary ranked selector path remains unchanged.
            maintenance = (maintenance_read_authority(conn, row, context.binding)
                           if selectors["action_ids"] else None)
            if not ordinary and maintenance is None:
                continue
            if kind and row["kind"] != kind:
                continue
            if attention == "triage" and row["attention_code"] is not None:
                continue
            if attention not in {None, "triage"} and row["attention_code"] != attention:
                continue
            if selectors["action_ids"] and row["action_id"] not in selectors["action_ids"]:
                continue
            if selectors["action_ids"] and any(selectors[key] for key in (
                    "work_ids", "lanes", "source_ids")):
                # An exact target selector never probes linked private IDs,
                # including when maintenance eligibility has since lapsed.
                continue
            is_v3 = row["contract_version"] == HUMAN_ACTION_SCHEMA_V3
            if is_v3:
                if not (selectors["action_ids"] or _human_action_matches_selectors(conn, row, args)):
                    continue
                # Opt-in never broadens maintenance authority into evidence
                # presence/count access, including overlapping ordinary access.
                if reader_version != "v3" or maintenance is not None:
                    return _failure("mesh_human_action_context", "unsupported",
                                    "unsupported_operation", provenance)
            if maintenance is not None:
                if (not all(_safe_text(conn, context.binding, str(row[field] or ""))
                            for field in ("reason", "ask", "recommendation", "consequence",
                                          "attention_reason", "author", "response_text",
                                          "response_origin", "attention_origin", "attention_actor"))
                        or not all(_safe_text(conn, context.binding, json.loads(str(row[field])))
                                   for field in ("choice_options_json", "questions_json",
                                                 "selected_answers_json") if row[field])):
                    return _unavailable(provenance, "unavailable")
                source_authorized = maintenance_source_authorized(
                    context, conn, row, authorize)
                item = _maintenance_action_projection(
                    conn, row, context.binding, _public_human_action_row(conn, row),
                    source_authorized=source_authorized)
            elif ordinary:
                if not _human_action_matches_selectors(conn, row, args):
                    continue
                if not _authorize_nested(context, conn, row, authorize, deadline,
                                         allow_artifact_reads=not is_v3):
                    return _unavailable(provenance, "unavailable")
                if is_v3:
                    # Native CLI evidence metadata includes private labels, paths
                    # and pins. Bypass that expansion entirely on this surface.
                    item = _public_human_action_row(conn, row, include_ask_evidence=False)
                    item.update(_versioned_human_action_detail(row))
                    evidence_omitted = True
                else:
                    item = _public_human_action_row(conn, row)
            else:
                continue
            visible.append(item)
            if len(visible) > 500:
                return _unavailable(provenance, "scan_limit")
        selector = {"recipient": recipient, "state": state, "kind": kind or "",
                    "attention": attention or "", "work": sorted(selectors["work_ids"]),
                    "lane": sorted(selectors["lanes"]),
                    "source": sorted(selectors["source_ids"]),
                    "instance": context.binding.public_instance_handle,
                    "limit": limit, "max_bytes": max_bytes}
        if reader_version == "v3":
            selector["reader_version"] = "v3"
        if selectors["action_ids"]:
            selector.update({
                "action_ids": sorted(selectors["action_ids"]),
                "instance_id": context.binding.instance_id,
                "identity_authority_sha256": context.binding.identity_authority_sha256,
                "current_configuration_revision_sha256": str((conn.execute(
                    "SELECT revision_sha256 FROM human_action_configuration "
                    "WHERE singleton_id=1").fetchone() or [""])[0]),
            })
        cursor = build_human_action_cursor(
            store_id=context.binding.store_id, event_seq=canonical.event_seq,
            source_log_sha256=canonical.source_log_sha256,
            tail_event_sha256=canonical.tail_event_sha256,
            selector=selector, items=visible,
        )
        freshness = "current"
        if prior is not None:
            sequence = prior.get("event_seq")
            successor = (canonical.records[sequence] if type(sequence) is int
                         and 0 < sequence < len(canonical.records) else None)
            try:
                freshness = compare_human_action_cursors(
                    prior, cursor,
                    successor_prev_event_hash=(str(successor.get("prev_event_hash") or "")
                                               if successor else None),
                    has_records=bool(canonical.records),
                )
            except HumanActionSchemaError:
                return _failure("mesh_human_action_context", "invalid", "invalid_cursor",
                                provenance)
            if freshness not in {"unchanged", "advanced"}:
                return _failure("mesh_human_action_context", "invalid", "invalid_cursor",
                                provenance)
        writer = _writer_projection(context.config, conn)
        result = _render(recipient, freshness, cursor, visible, limit, max_bytes,
                         provenance, writer, evidence_omitted=evidence_omitted)
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError("authoritative_projection_unavailable") from None
    finally:
        conn.close()
