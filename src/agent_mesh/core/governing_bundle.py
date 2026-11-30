"""Read-only contract composition. A bundle is evidence at a check point, not a grant."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import time
from typing import Any, Iterable, NotRequired, TypedDict

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.contract_documents import (
    ContractReadSession, contract_document_context, contract_text_request,
    resolve_packet_decisions, retrieve_contract_text,
)
from agent_mesh.core.decision_applicability import normalize_candidate_paths
from agent_mesh.core.decision_context import build_decision_context
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.governing_selection import _revalidation_projection
from agent_mesh.message_packet import build_message_packet
from agent_mesh.store.read_model import ReadModelSnapshot

SCHEMA = "agent-mesh.governing-bundle.v1"


class _Limits(TypedDict):
    bindings: int
    unique_reads: int
    selected_decisions: int
    text_file_bytes: int
    text_aggregate_bytes: int
    metadata_bytes: int
    output_bytes: int
    input_bytes: int
    file_seconds: float


class _InputResult(TypedDict):
    complete: bool
    reason: NotRequired[str]
    unresolved_references: NotRequired[list[object]]
    omitted_references: NotRequired[int]


LIMITS: _Limits = {
    "bindings": 64, "unique_reads": 64, "selected_decisions": 512,
    "text_file_bytes": 64 * 1024, "text_aggregate_bytes": 64 * 1024,
    "metadata_bytes": 1024 * 1024, "output_bytes": 512 * 1024,
    "input_bytes": 64 * 1024, "file_seconds": 2.0,
}


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def _semantic(bundle: dict[str, Any]) -> dict[str, Any]:
    return {key: bundle[key] for key in (
        "schema", "inputs", "selected_decisions", "entries", "input_results", "limits",
        "complete", "state",
    )}


def _seal(bundle: dict[str, Any]) -> dict[str, Any]:
    material = _semantic(bundle)
    material["entries"] = [{k: v for k, v in entry.items() if k != "text"}
                           for entry in material["entries"]]
    material["snapshot"] = bundle["snapshot"]
    bundle["bundle_sha256"] = _digest(material)
    return bundle


def unavailable_bundle(reason: str, *, state: str = "incomplete") -> dict[str, Any]:
    return _seal({
        "schema": SCHEMA, "privacy_class": "project_private", "complete": False,
        "context_status": "incomplete", "state": state,
        "inputs": {}, "snapshot": {}, "check_point": {},
        "input_results": {}, "selected_decisions": [], "entries": [],
        "diagnostics": [reason], "limits": dict(LIMITS), "budgets_used": {},
    })


def render_governing_bundle(bundle: dict[str, Any]) -> tuple[str, bool]:
    rendered = _json(bundle)
    if len(rendered.encode("utf-8")) > LIMITS["output_bytes"]:
        # Do not echo unbounded input or partial text in the refusal envelope.
        bundle = unavailable_bundle("serialized_output_limit", state="over_limit")
        rendered = _json(bundle)
    return rendered, bundle["complete"] is True


def compose_governing_bundle(
    config: AgentMeshConfig, snapshot: ReadModelSnapshot, paths: Iterable[str] = (), *,
    message_ref: str | None = None, review_subject: tuple[str, str] | None = None,
    include_text: bool = False,
) -> dict[str, Any]:
    """Compose against exactly the caller's verified snapshot, without any writes.

    Each invocation owns its read session. Revalidation must call this again with
    a newly acquired snapshot; neither this function nor a bundle implies freshness
    after its final verification.
    """
    normalized_paths = list(normalize_candidate_paths(paths))
    if message_ref is not None and (
        not isinstance(message_ref, str) or not message_ref or len(message_ref.encode()) > 128
        or message_ref != message_ref.strip()
    ):
        raise ValueError("message-ref must be one exact message ID")
    if review_subject is not None:
        if not isinstance(review_subject, tuple) or len(review_subject) != 2:
            raise ValueError("review subject requires decision ID and exact revision")
        contract_text_request(decision_id=review_subject[0],
                              decision_revision_sha256=review_subject[1],
                              path="selector-only", sha256="0" * 64)
    inputs = {"task_paths": normalized_paths, "message_ref": message_ref,
              "review_subject": list(review_subject) if review_subject is not None else None}
    if len(_json(inputs).encode()) > LIMITS["input_bytes"]:
        return unavailable_bundle("input_byte_limit", state="over_limit")
    repository = {"root": str(config.project_root), "store_id": config.store_id,
                  "event_seq": snapshot.event_seq,
                  "source_log_sha256": snapshot.source_log_sha256}
    session = ContractReadSession(config.project_root, time.monotonic() + LIMITS["file_seconds"])
    input_results: dict[str, _InputResult] = {}
    diagnostics: list[str] = []
    bundle = {
        "schema": SCHEMA, "privacy_class": "project_private", "complete": True,
        "context_status": "complete", "state": "ready", "inputs": inputs,
        "snapshot": repository, "check_point": {}, "input_results": input_results,
        "selected_decisions": [], "entries": [], "diagnostics": diagnostics,
        "limits": dict(LIMITS), "budgets_used": {},
    }
    selections: list[tuple[str, Any]] = []
    contexts: list[tuple[str, dict[str, Any]]] = []
    preflight = build_decision_context(
        config, snapshot, normalized_paths, boundary="task", contract_documents_v1=True,
        read_session=session,
    )
    input_results["preflight"] = {"complete": preflight["complete"]}
    if not preflight["complete"]:
        diagnostics.extend(preflight.get("diagnostics", []))
    for decision in preflight.get("decisions", []):
        row = snapshot.conn.execute("SELECT * FROM decisions WHERE human_id=? LIMIT 2",
                                    (decision["id"],)).fetchall()
        if len(row) == 1:
            selections.append(("preflight", row[0]))
        else:
            input_results["preflight"]["complete"] = False
            diagnostics.append("preflight_decision_unresolved")
    contexts.append(("preflight", preflight.get("contract_documents", {})))
    if message_ref is not None:
        rows = snapshot.conn.execute("SELECT * FROM messages WHERE id=? LIMIT 2",
                                     (message_ref,)).fetchall()
        if len(rows) != 1:
            input_results["message"] = {"complete": False, "reason": "message_unresolved"}
        else:
            packet = build_message_packet(
                snapshot.conn, rows[0], max_body_chars=0, max_thread_body_chars=0,
                max_thread_messages=1, project_root=config.project_root,
                contract_documents_v1=True, store_id=config.store_id, read_session=session,
            )
            input_results["message"] = {"complete": packet["complete"]}
            contract_context = packet["contract_documents"]
            input_results["message"].update({
                "unresolved_references": contract_context.get("unresolved_references", []),
                "omitted_references": contract_context.get("omitted_references", 0),
            })
            rows, _, _ = resolve_packet_decisions(snapshot.conn, packet["message"]["refs"])
            selections.extend(("message", row) for row in rows)
            contexts.append(("message", contract_context))
    if review_subject is not None:
        rows = snapshot.conn.execute("SELECT * FROM decisions WHERE human_id=? LIMIT 2",
                                     (review_subject[0],)).fetchall()
        matched = len(rows) == 1 and decision_revision_sha_from_projection(
            snapshot.conn, rows[0]) == review_subject[1]
        input_results["review_subject"] = {
            "complete": matched, "reason": "matching" if matched else "review_revision_unresolved",
        }
        if matched:
            selections.append(("review_subject", rows[0]))
            context = contract_document_context(
                snapshot.conn, rows, project_root=config.project_root, supported=True,
                store_id=config.store_id, read_session=session,
            )
            contexts.append(("review_subject", context))
            input_results["review_subject"]["complete"] = context["complete"]

    over_limit = len(selections) > LIMITS["selected_decisions"]
    decisions = {}
    entries = {}
    bindings = set()
    row_map = {}
    for source, row in selections[:LIMITS["selected_decisions"]]:
        revision = decision_revision_sha_from_projection(snapshot.conn, row)
        normative = row["status"] in {"accepted", "in_force"}
        role = "under_review" if source == "review_subject" else (
            "governing" if normative else "not_governing")
        identity = (source, row["human_id"], revision)
        decisions[identity] = {
            "source": source, "role": role, "decision_id": row["human_id"],
            "revision_sha256": revision, "lifecycle": row["status"],
            "normative": normative, "applicability_evaluated": source == "preflight",
            "owner": str(row["owner"] or ""),
        }
        row_map[(source, row["human_id"])] = decisions[identity]
    selected_decisions = sorted(decisions.values(), key=_json)
    bundle["selected_decisions"] = selected_decisions
    for source, context in contexts:
        if not context.get("complete", False):
            input_results[source]["complete"] = False
        if context.get("omitted", 0):
            over_limit = True
            diagnostics.append("omitted_bindings")
        for document in context.get("documents", []):
            selected = row_map.get((source, document["decision_id"]))
            if selected is None:
                continue
            binding = (document["decision_id"], document["decision_revision_sha256"],
                       document["path"], document["sha256"])
            bindings.add(binding)
            if len(bindings) > LIMITS["bindings"]:
                over_limit = True
                continue
            key = (selected["role"], *binding)
            if key not in entries:
                entries[key] = {
                    **{k: v for k, v in selected.items() if k not in {"source", "owner"}},
                    "path": document["path"], "sha256": document["sha256"],
                    "read_status": document["status"], "sources": [],
                    "owners": [{"decision_id": selected["decision_id"],
                                "revision_sha256": selected["revision_sha256"],
                                "owner": selected["owner"]}],
                }
            entry = entries[key]
            entry["sources"] = sorted(set([*entry["sources"], source]))
            entry["applicability_evaluated"] = "preflight" in entry["sources"]
    bundle_entries = sorted(entries.values(), key=_json)
    bundle["entries"] = bundle_entries
    owners_by_file: dict[tuple[str, str], dict[str, dict[str, str]]] = {}
    for entry in bundle_entries:
        owners = owners_by_file.setdefault((entry["path"], entry["sha256"]), {})
        for owner in entry["owners"]:
            owners[_json(owner)] = owner
    for entry in bundle_entries:
        entry["owners"] = sorted(owners_by_file[(entry["path"], entry["sha256"])].values(), key=_json)
    text_buffers: dict[tuple[str, str], str] = {}
    for entry in bundle_entries:
        if entry["role"] == "not_governing" or entry["read_status"] != "matching":
            continue
        result = retrieve_contract_text(
            snapshot.conn, project_root=config.project_root, repository=repository,
            request=contract_text_request(
                decision_id=entry["decision_id"], decision_revision_sha256=entry["revision_sha256"],
                path=entry["path"], sha256=entry["sha256"],
            ), read_session=session,
        )
        entry["read_status"] = result["document"]["status"]
        if result["complete"]:
            text = result["document"]["text"]
            text_buffers[(entry["path"], entry["sha256"])] = text
            entry["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
            entry["text_bytes"] = len(text.encode("utf-8"))
            if include_text:
                entry["text"] = text
        elif result["document"]["status"] == "omitted":
            over_limit = True
    text_bytes = sum(len(text.encode("utf-8")) for text in text_buffers.values())
    over_limit |= text_bytes > LIMITS["text_aggregate_bytes"]
    statuses = {entry["read_status"] for entry in bundle_entries}
    inputs_complete = all(value["complete"] for value in input_results.values())
    reason = session.exhausted_reason
    if reason:
        diagnostics.append(reason)
    if reason == "deadline":
        state = "incomplete"
    elif over_limit or (reason and reason != "deadline"):
        state = "over_limit"
    elif statuses & {"changed", "missing", "unsafe", "unreadable"}:
        state = "unavailable" if any(e["role"] != "not_governing" and e["read_status"] != "matching"
                                      for e in bundle_entries) else "incomplete"
    elif not inputs_complete or "omitted" in statuses:
        state = "incomplete"
    elif text_buffers:
        state = "ready"
    elif selected_decisions:
        state = "ready_no_documents"
    else:
        state = "ready_none_apply"
    bundle["state"] = state
    bundle["complete"] = state in {"ready", "ready_no_documents", "ready_none_apply"}
    bundle["context_status"] = "complete" if bundle["complete"] else "incomplete"
    if not bundle["complete"]:
        for entry in bundle_entries:
            entry.pop("text", None)
    bundle["budgets_used"] = {"bindings": len(bindings), "unique_reads": session.read_count,
                              "metadata_bytes": session.used_bytes, "text_bytes": text_bytes}
    bundle["check_point"] = {"completed_utc": datetime.now(timezone.utc).isoformat(),
                              "last_file_verified_utc": session.last_verified_utc,
                              "freshness": "at_verification_only"}
    _seal(bundle)
    # Enforce the same bounded output for library and CLI consumers.
    rendered, _ = render_governing_bundle(bundle)
    return json.loads(rendered)


def revalidate_governing_bundle(
    config: AgentMeshConfig, fresh_snapshot: ReadModelSnapshot, previous: dict[str, Any], *,
    include_text: bool = False,
) -> dict[str, Any]:
    """Recompose from a new snapshot; previous output is not authority or a read cache."""
    try:
        valid = (
            previous.get("schema") == SCHEMA and previous.get("complete") is True
            and len(_json(previous).encode("utf-8")) <= LIMITS["output_bytes"]
            and previous["bundle_sha256"] == _seal(dict(previous))["bundle_sha256"]
        )
    except (AttributeError, KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        return unavailable_bundle("previous_bundle_incomplete_or_unsupported")
    inputs = previous["inputs"]
    fresh = compose_governing_bundle(
        config, fresh_snapshot, inputs["task_paths"], message_ref=inputs["message_ref"],
        review_subject=tuple(inputs["review_subject"]) if inputs["review_subject"] else None,
        include_text=include_text,
    )
    old_semantic = _revalidation_projection(previous)
    new_semantic = _revalidation_projection(fresh)
    changed = old_semantic != new_semantic or previous["snapshot"].get("store_id") != config.store_id
    fresh["revalidation"] = {
        "previous_bundle_sha256": previous["bundle_sha256"], "changed": changed,
        "previous_check_point": previous["check_point"], "previous_snapshot": previous["snapshot"],
        "current_check_point": fresh["check_point"],
        "inputs_changed": old_semantic["inputs"] != new_semantic["inputs"],
        "changes": {
            key: {
                "removed": [json.loads(v) for v in sorted(
                    {_json(x) for x in old_semantic[key]} - {_json(x) for x in new_semantic[key]})],
                "added": [json.loads(v) for v in sorted(
                    {_json(x) for x in new_semantic[key]} - {_json(x) for x in old_semantic[key]})],
            } for key in ("selected_decisions", "entries")
        },
    }
    if changed and fresh["complete"]:
        fresh["state"] = "stale"
        fresh["complete"] = False
        fresh["context_status"] = "incomplete"
    if not fresh["complete"]:
        for entry in fresh["entries"]:
            entry.pop("text", None)
    _seal(fresh)
    rendered, _ = render_governing_bundle(fresh)
    return json.loads(rendered)
