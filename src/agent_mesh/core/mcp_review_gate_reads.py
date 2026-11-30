"""Protected, exact-subject review gate read over one canonical prefix.

The host supplies the session, lock, snapshot, and per-call authorizer. This
service does not turn an assurance into a human approval or a flag grant.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from typing import Any, Callable

from agent_mesh.core.assurance import (
    AssuranceResolutionError, assurance_lifecycle_for_id,
    evaluate_transition_assurance, resolve_artifact_subject,
    resolve_current_change_set_subject, resolve_decision_subject,
)
from agent_mesh.core.decision_glob import DecisionGlobError, compile_meshglob
from agent_mesh.core.human_actions import human_action_reference_freshness
from agent_mesh.core.mcp_artifact_read import ArtifactReadError, verify_artifact_digest
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_context_records import message_visible
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema, json_loads

_HASH = re.compile(r"[0-9a-f]{64}")
_DRIVE = re.compile(r"[A-Za-z]:")
_KINDS = frozenset({"decision", "path", "backlog_transition", "release"})


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8"))


def _validate(request: Any) -> tuple[dict[str, Any], str, str, int, int]:
    if type(request) is not dict or set(request) - {
            "subject", "coverage_kind", "coverage_key", "bounds"}:
        raise BacklogAdapterError("invalid_input")
    subject = request.get("subject")
    if (type(subject) is not dict or type(subject.get("kind")) is not str
            or subject["kind"] not in {"decision", "artifact", "change_set"}):
        raise BacklogAdapterError("invalid_input")
    kind = subject["kind"]
    fields = {"decision": {"kind", "reference"},
              "artifact": {"kind", "artifact"},
              "change_set": {"kind", "mode", "digest", "base"}}[kind]
    if set(subject) - fields or not (fields - {"base"}) <= set(subject):
        raise BacklogAdapterError("invalid_input")
    if kind == "decision":
        ref = subject["reference"]
        if (type(ref) is not dict or set(ref) != {"domain", "id", "revision_sha256"}
                or ref["domain"] != "decision" or type(ref["id"]) is not str
                or not 1 <= len(ref["id"]) <= 128
                or type(ref["revision_sha256"]) is not str
                or _HASH.fullmatch(ref["revision_sha256"]) is None):
            raise BacklogAdapterError("invalid_input")
    elif kind == "artifact":
        artifact = subject["artifact"]
        if (type(artifact) is not dict or set(artifact) != {"path", "sha256"}
                or type(artifact["path"]) is not str
                or not 1 <= len(artifact["path"]) <= 4096
                or artifact["path"].startswith("/") or _DRIVE.match(artifact["path"])
                or "\\" in artifact["path"] or "\x00" in artifact["path"]
                or any(ord(char) < 32 for char in artifact["path"])
                or any(part in {"", ".", ".."} for part in artifact["path"].split("/"))
                or type(artifact["sha256"]) is not str
                or _HASH.fullmatch(artifact["sha256"]) is None):
            raise BacklogAdapterError("invalid_input")
    else:
        if (type(subject["mode"]) is not str
                or subject["mode"] not in {"pr", "staged", "worktree", "full"}
                or type(subject["digest"]) is not str
                or _HASH.fullmatch(subject["digest"]) is None
                or ("base" in subject and (type(subject["base"]) is not str
                    or not 1 <= len(subject["base"]) <= 128))):
            raise BacklogAdapterError("invalid_input")
    coverage_kind, coverage_key = request.get("coverage_kind"), request.get("coverage_key")
    if (type(coverage_kind) is not str or coverage_kind not in _KINDS
            or type(coverage_key) is not str or not 1 <= len(coverage_key) <= 1024):
        raise BacklogAdapterError("invalid_input")
    bounds = request.get("bounds", {})
    if type(bounds) is not dict or set(bounds) - {"limit", "max_bytes"}:
        raise BacklogAdapterError("invalid_input")
    limit, max_bytes = bounds.get("limit", 24), bounds.get("max_bytes", 16384)
    if (type(limit) is not int or not 1 <= limit <= 200
            or type(max_bytes) is not int or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError("invalid_input")
    return json.loads(json.dumps(subject)), coverage_kind, coverage_key, limit, max_bytes


def _unavailable(snapshot: dict[str, Any], reason: str) -> dict[str, Any]:
    result = _failure("mesh_review_gate", "unavailable", "source_unavailable", snapshot)
    result["omissions"] = [{"component": "review_gate", "count": None, "reason": reason}]
    return result


def _ref(domain: str, public_id: str, revision: str) -> dict[str, str]:
    if not public_id or _HASH.fullmatch(revision) is None:
        raise BacklogAdapterError("authoritative_projection_unavailable")
    return {"kind": "canonical_reference", "domain": domain,
            "public_id": public_id, "revision_sha256": revision}


def _evidence(context, conn: sqlite3.Connection, policy_ids: list[str], *,
              authorize: Callable[..., bool] | None,
              limit: int) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    if not policy_ids:
        return [], {}
    marks = ",".join("?" for _ in policy_ids)
    rows = conn.execute(
        f"SELECT * FROM review_assurances WHERE policy_id IN ({marks}) "
        "ORDER BY event_seq, assurance_id", policy_ids,
    ).fetchall()
    if len(rows) > min(limit, 24):
        raise BacklogAdapterError("authoritative_projection_unavailable")
    evidence = []
    by_id = {}
    for row in rows:
        response_id = str(row["originating_response_id"] or "")
        response = conn.execute(
            "SELECT * FROM messages WHERE id=? AND kind='response'", (response_id,),
        ).fetchone()
        request = conn.execute(
            "SELECT * FROM messages WHERE id=? AND kind='request'", (row["request_id"],),
        ).fetchone()
        if (response is None or request is None or response["request_id"] != request["id"]
                or not message_visible(conn, request, context.binding)
                or not message_visible(conn, response, context.binding)):
            raise BacklogAdapterError("write_not_authorized")
        for artifact in conn.execute(
                "SELECT location_type, location, sha256 FROM assurance_artifact_refs "
                "WHERE assurance_id=? ORDER BY ref_index", (row["assurance_id"],)):
            if artifact["location_type"] != "repository_path":
                raise BacklogAdapterError("source_unavailable")
            reference = {"path": str(artifact["location"]),
                         "sha256": str(artifact["sha256"])}
            try:
                permitted = callable(authorize) and authorize(context,
                    domain="exact_read", action="read", reference=reference) is True
            except Exception:
                permitted = False
            context.recapture_canonical(require_unchanged=True)
            if not permitted:
                raise BacklogAdapterError("source_unavailable")
        lifecycle = assurance_lifecycle_for_id(conn, str(row["assurance_id"]))
        if lifecycle is None or lifecycle["state"] not in {"active", "flagged", "retired"}:
            raise BacklogAdapterError("authoritative_projection_unavailable")
        assurance_id = str(row["assurance_id"])
        revision = human_action_reference_freshness(conn, {
            "kind": "canonical_reference", "domain": "review_assurance",
            "public_id": assurance_id, "revision_sha256": "",
        })["current_revision_sha256"]
        response_rev = str(response["body_sha"] or "")
        state = "current" if lifecycle["state"] == "active" else lifecycle["state"]
        item = {
            "response": _ref("response", response_id, response_rev),
            "response_revision_sha256": response_rev,
            "assurance": _ref("review_assurance", assurance_id, revision),
            "lifecycle_version": lifecycle["version"], "lifecycle_state": state,
            # Read authority is not a write/flag grant.
            "flag_authorization": "unavailable",
        }
        evidence.append(item)
        by_id[assurance_id] = item
    return evidence, by_id


def read_review_gate(context, request: Any, *,
                     authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Resolve an authorized exact subject before evaluating its native gate."""
    subject, coverage_kind, coverage_key, limit, max_bytes = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain="review_gate", action="read",
            subject=json.loads(json.dumps(subject)),
            coverage_kind=coverage_kind, coverage_key=coverage_key) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError("write_not_authorized")
    provenance = _provenance(context, canonical)
    if not ((subject["kind"] == "decision" and coverage_kind == "decision")
            or (subject["kind"] in {"artifact", "change_set"}
                and coverage_kind in {"backlog_transition", "release"})
            or (subject["kind"] == "change_set" and coverage_kind == "path")):
        return _failure("mesh_review_gate", "unsupported", "unsupported_operation", provenance)
    deadline = time.monotonic() + 5
    if subject["kind"] == "decision":
        requested = subject["reference"]
        if coverage_key != requested["id"]:
            raise BacklogAdapterError("invalid_input")
        artifact_binding = None
    elif subject["kind"] == "artifact":
        artifact = subject["artifact"]
        try:
            readable = callable(authorize) and authorize(context, domain="exact_read",
                action="read", reference=dict(artifact)) is True
        except Exception:
            readable = False
        context.recapture_canonical(require_unchanged=True)
        if not readable:
            raise BacklogAdapterError("write_not_authorized")
        try:
            verify_artifact_digest(context.config.project_root, artifact["path"],
                                   artifact["sha256"], deadline=deadline)
            artifact_binding = resolve_artifact_subject(context.config, artifact["path"])
        except (ArtifactReadError, AssuranceResolutionError):
            return _failure("mesh_review_gate", "invalid", "stale_artifact", provenance)
        if artifact_binding["digest"] != artifact["sha256"]:
            return _failure("mesh_review_gate", "invalid", "stale_artifact", provenance)
    else:
        try:
            change_binding = resolve_current_change_set_subject(
                context.config.project_root, mode=subject["mode"], base=subject.get("base"))
        except Exception:
            return _unavailable(provenance, "unavailable")
        if change_binding["digest"] != subject["digest"]:
            return _failure("mesh_review_gate", "invalid", "stale_subject", provenance)
        if coverage_kind == "path":
            entries = change_binding.get("resolution", {}).get("entries", [])
            if coverage_key not in {entry.get("path") for entry in entries
                                    if type(entry) is dict}:
                return _failure("mesh_review_gate", "invalid", "stale_subject", provenance)
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError("authoritative_projection_unavailable")
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)
        if subject["kind"] == "decision":
            try:
                current = resolve_decision_subject(conn, requested["id"])
            except AssuranceResolutionError:
                return _failure("mesh_review_gate", "not_found", "record_not_found", provenance)
            if current["revision"] != requested["revision_sha256"]:
                return _failure("mesh_review_gate", "invalid", "stale_subject", provenance)
        elif subject["kind"] == "artifact":
            current = artifact_binding
        else:
            current = change_binding
        cohorts: dict[tuple[str, str, str], list[str]] = {}
        nonexact_coverage = False
        for row in conn.execute(
                "SELECT policy_id, request_id, subject_json, assurance_policy_json "
                "FROM dispatch_policies ORDER BY event_seq"):
            policy_subject = json_loads(row["subject_json"], None)
            policy = json_loads(row["assurance_policy_json"], None)
            if type(policy) is not dict or type(policy.get("coverage")) is not dict:
                continue
            policy_coverage = policy["coverage"]
            if policy_coverage.get("kind") != coverage_kind:
                continue
            if coverage_kind == "path":
                try:
                    if not compile_meshglob(str(policy_coverage.get("key") or "")).matches(coverage_key):
                        continue
                except DecisionGlobError:
                    continue
            elif policy_coverage.get("key") != coverage_key:
                continue
            if policy_subject != current:
                nonexact_coverage = True
                continue
            request_row = conn.execute(
                "SELECT * FROM messages WHERE id=? AND kind='request'", (row["request_id"],),
            ).fetchone()
            if request_row is None or not message_visible(conn, request_row, context.binding):
                raise BacklogAdapterError("write_not_authorized")
            key = (str(row["request_id"]), str(row["subject_json"]),
                   str(row["assurance_policy_json"]))
            cohorts.setdefault(key, []).append(str(row["policy_id"]))
        if len(cohorts) > 1:
            return _unavailable(provenance, "unavailable")
        policy_ids = next(iter(cohorts.values()), [])
        if not policy_ids and nonexact_coverage:
            return _unavailable(provenance, "unavailable")
        candidates, by_id = _evidence(context, conn, policy_ids,
                                      authorize=authorize, limit=limit)
        if policy_ids:
            gate = evaluate_transition_assurance(context.config, conn,
                boundary_kind=coverage_kind, boundary_key=coverage_key,
                policy_id=policy_ids[0])
            if gate.policy_id != policy_ids[0]:
                return _unavailable(provenance, "unavailable")
        else:
            gate = evaluate_transition_assurance(context.config, conn,
                boundary_kind=coverage_kind, boundary_key=coverage_key)
            # A covered transition with a non-exact or inaccessible policy
            # cannot be reported as the gate for this exact subject.
            if gate.policy_id or gate.satisfied and gate.configured:
                return _unavailable(provenance, "unavailable")
        if any(assurance_id not in by_id or by_id[assurance_id]["lifecycle_state"] != "current"
               for assurance_id in gate.qualifying_assurance_ids):
            return _unavailable(provenance, "unavailable")
        result = _envelope("mesh_review_gate")
        result["snapshot"] = provenance
        result["result"] = {
            "policy_id": gate.policy_id, "configured": gate.configured,
            "enforcement": gate.enforcement, "satisfied": gate.satisfied,
            "allows_transition": gate.allows_transition,
            "current_attempt_id": gate.current_attempt_id,
            "subject": (_ref("decision", requested["id"], current["revision"])
                        if subject["kind"] == "decision" else None),
            "subject_revision_sha256": current["digest"],
            "flag_authorization": "unavailable" if candidates else "not_applicable",
            "qualifying_assurances": [by_id[item] for item in gate.qualifying_assurance_ids],
            "candidate_assurances": candidates,
            "reason_codes": list(gate.reason_codes),
        }
        if _size(result) > max_bytes:
            return _unavailable(provenance, "metadata_too_large")
        if subject["kind"] == "artifact":
            try:
                verify_artifact_digest(context.config.project_root, artifact["path"],
                                       artifact["sha256"], deadline=deadline)
            except ArtifactReadError:
                return _failure("mesh_review_gate", "invalid", "stale_artifact", provenance)
        elif subject["kind"] == "change_set":
            try:
                if resolve_current_change_set_subject(
                        context.config.project_root, mode=subject["mode"],
                        base=subject.get("base")) != current:
                    return _failure("mesh_review_gate", "invalid", "stale_subject", provenance)
            except Exception:
                return _unavailable(provenance, "unavailable")
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError("authoritative_projection_unavailable") from None
    finally:
        conn.close()
