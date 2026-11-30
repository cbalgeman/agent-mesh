"""Read-only, snapshot-bound work outcome export.

The export deliberately follows canonical identifiers and typed references only.
It does not infer contribution membership from text, time overlap, actors, or
configured providers.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any

from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.external_native_attribution import (
    DISPATCH_REVISION_DOMAIN,
    MESSAGE_REVISION_DOMAIN,
    WORK_REVISION_DOMAIN,
    canonical_record_revision,
)
from agent_mesh.core.native_attribution import (
    NativeAttributionError,
    validate_native_attribution,
)
from agent_mesh.store.sqlite import json_loads, resolve_decision

WORK_OUTCOME_SCHEMA = "agent-mesh.work-outcome.v1"
DEFAULT_WORK_OUTCOME_LIMIT = 200
MAX_WORK_OUTCOME_LIMIT = 1_000

_REQUEST_REF_TYPES = frozenset({"request", "req", "review_request"})
_RESPONSE_REF_TYPES = frozenset({"response", "res", "review_response"})
_DECISION_REF_TYPES = frozenset({"decision", "proposed_decision"})


class WorkOutcomeQueryError(ValueError):
    """The requested export cannot be constructed safely."""


def build_work_outcome_export(
    conn: sqlite3.Connection,
    *,
    work_id: str,
    repository: Mapping[str, Any],
    limit: int = DEFAULT_WORK_OUTCOME_LIMIT,
) -> dict[str, Any]:
    """Build one bounded outcome export from an already verified snapshot.

    ``repository`` is the caller's snapshot envelope. Required keys bind every
    result to the exact replay used by the caller; this function never opens a
    second database or reads mutable files.
    """

    normalized_id = str(work_id or "").strip()
    if not normalized_id:
        raise WorkOutcomeQueryError("work_id must not be empty")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_WORK_OUTCOME_LIMIT:
        raise WorkOutcomeQueryError(
            f"limit must be from 1 to {MAX_WORK_OUTCOME_LIMIT}"
        )
    repo = _repository_envelope(repository)
    row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (normalized_id,)).fetchone()
    if row is None:
        return _base_export(repo, normalized_id, limit, found=False)

    diagnostics: list[str] = []
    omitted: dict[str, int] = {
        "links": 0,
        "contributions": 0,
        "reviews": 0,
        "corrections": 0,
        "decisions": 0,
        "native_attribution_bindings": 0,
    }

    links, link_omitted, all_links = _work_links(conn, row, limit=limit)
    omitted["links"] = link_omitted
    if link_omitted:
        diagnostics.append(f"{link_omitted} typed work link(s) omitted by row limit")

    messages, message_omitted, all_messages = _linked_messages(
        conn, normalized_id, all_links, limit=limit
    )
    dispatches, dispatch_omitted = _linked_dispatches(
        conn, all_messages, all_links, limit=limit
    )
    contributions = [*_project_messages(messages), *_project_dispatches(dispatches)]
    contributions.sort(key=lambda item: (int(item["event_seq"]), str(item["contribution_id"])))
    if len(contributions) > limit:
        contribution_limit_omitted = len(contributions) - limit
        contributions = contributions[:limit]
    else:
        contribution_limit_omitted = 0
    omitted["contributions"] = (
        message_omitted + dispatch_omitted + contribution_limit_omitted
    )
    if omitted["contributions"]:
        diagnostics.append(
            f"{omitted['contributions']} contribution record(s) omitted by row limit"
        )

    request_ids = _request_ids(all_messages, all_links)
    response_ids = _response_ids(all_messages, all_links)
    reviews, review_omitted, all_assurance_ids = _linked_reviews(
        conn, request_ids=request_ids, response_ids=response_ids, limit=limit
    )
    omitted["reviews"] = review_omitted
    if review_omitted:
        diagnostics.append(f"{review_omitted} review assurance(s) omitted by row limit")

    corrections, correction_omitted = _linked_corrections(
        conn, assurance_ids=all_assurance_ids, limit=limit
    )
    omitted["corrections"] = correction_omitted
    if correction_omitted:
        diagnostics.append(
            f"{correction_omitted} review correction(s) omitted by row limit"
        )

    decisions, decision_omitted = _linked_decisions(conn, all_links, limit=limit)
    omitted["decisions"] = decision_omitted
    if decision_omitted:
        diagnostics.append(f"{decision_omitted} linked decision(s) omitted by row limit")

    work = _project_work(row, links)
    external_bindings, binding_omitted = _external_native_attribution_bindings(
        conn,
        work_id=normalized_id,
        work_revision_sha256=work["revision_sha256"],
        contributions=contributions,
        limit=limit,
    )
    omitted["native_attribution_bindings"] = binding_omitted
    if binding_omitted:
        diagnostics.append(
            f"{binding_omitted} native attribution binding record(s) omitted by row limit"
        )

    complete = not any(omitted.values())
    material_response_ids = [
        item["canonical_message_id"]
        for item in contributions
        if item["kind"] == "material_response"
    ]
    return {
        "schema": WORK_OUTCOME_SCHEMA,
        "privacy_class": "project_private",
        "complete": complete,
        "context_status": "complete" if complete else "incomplete",
        "diagnostics": diagnostics,
        "omitted": omitted,
        "repository": repo,
        "request": {"work_id": normalized_id, "limit": limit},
        "found": True,
        "work": work,
        "contributions": contributions,
        "native_attribution_bindings": external_bindings,
        "reviews": reviews,
        "corrections": corrections,
        "decisions": decisions,
        "acceptance": {
            "work_outcome_accepted": None,
            "coverage": "not_represented_by_agent_mesh",
            "linked_accepted_decision_ids": [
                item["decision_id"]
                for item in decisions
                if item["status"] in {"accepted", "in_force"}
            ],
            "linked_decision_status_does_not_accept_work_outcome": True,
        },
        "outcome": {
            "work_status": str(row["status"]),
            "material_response_ids": material_response_ids,
            "material_response_count": len(material_response_ids),
        },
        "coverage": {
            "membership": "exact_typed_references_and_canonical_relations_only",
            "executed_model": "unknown_not_proven_by_membership_evidence",
            "cost": "not_recorded_by_agent_mesh",
            "semantic_inference": False,
        },
    }


def _base_export(
    repository: dict[str, Any], work_id: str, limit: int, *, found: bool
) -> dict[str, Any]:
    return {
        "schema": WORK_OUTCOME_SCHEMA,
        "privacy_class": "project_private",
        "complete": True,
        "context_status": "complete",
        "diagnostics": [],
        "omitted": {
            "links": 0,
            "contributions": 0,
            "reviews": 0,
            "corrections": 0,
            "decisions": 0,
            "native_attribution_bindings": 0,
        },
        "repository": repository,
        "request": {"work_id": work_id, "limit": limit},
        "found": found,
        "work": None,
        "contributions": [],
        "native_attribution_bindings": {
            "active": [],
            "history": [],
            "conflicted": [],
            "unknown": [],
            "conflict_coverage": "rejected_write_receipts_are_not_canonicalized",
        },
        "reviews": [],
        "corrections": [],
        "decisions": [],
        "acceptance": None,
        "outcome": None,
        "coverage": {
            "membership": "exact_typed_references_and_canonical_relations_only",
            "executed_model": "unknown_not_proven_by_membership_evidence",
            "cost": "not_recorded_by_agent_mesh",
            "semantic_inference": False,
        },
    }


def _repository_envelope(repository: Mapping[str, Any]) -> dict[str, Any]:
    required = (
        "project_key",
        "store_id",
        "projection_version",
        "source_log_sha256",
        "event_seq",
        "read_model",
    )
    missing = [key for key in required if repository.get(key) in {None, ""}]
    if missing:
        raise WorkOutcomeQueryError(
            "repository snapshot is missing: " + ", ".join(missing)
        )
    return {key: repository[key] for key in required}


def _bounded(rows: list[Any], limit: int) -> tuple[list[Any], int]:
    return rows[:limit], max(0, len(rows) - limit)


def _work_links(
    conn: sqlite3.Connection, row: sqlite3.Row, *, limit: int
) -> tuple[list[dict[str, str]], int, list[dict[str, str]]]:
    links: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    raw_refs = json_loads(row["refs_json"], [])
    if isinstance(raw_refs, list):
        for value in raw_refs:
            if not isinstance(value, dict):
                continue
            ref_type = str(value.get("type") or "").strip()
            ref_value = str(value.get("value") or "").strip()
            if ref_type and ref_value and (ref_type, ref_value) not in seen:
                seen.add((ref_type, ref_value))
                links.append({"type": ref_type, "value": ref_value, "source": "item_ref"})
    for item in conn.execute(
        "SELECT ref_type, ref_value FROM backlog_item_links WHERE item_id=? "
        "ORDER BY event_seq, link_event_id",
        (str(row["id"]),),
    ):
        key = (str(item["ref_type"]), str(item["ref_value"]))
        if key not in seen:
            seen.add(key)
            links.append({"type": key[0], "value": key[1], "source": "backlog_link"})
    links.sort(key=lambda item: (item["type"], item["value"], item["source"]))
    selected, omitted = _bounded(links, limit)
    return selected, omitted, links


def _linked_messages(
    conn: sqlite3.Connection,
    work_id: str,
    links: list[dict[str, str]],
    *,
    limit: int,
) -> tuple[list[sqlite3.Row], int, list[sqlite3.Row]]:
    explicit_ids = {
        link["value"]
        for link in links
        if link["type"] in _REQUEST_REF_TYPES | _RESPONSE_REF_TYPES
    }
    direct_ids = {
        str(item["message_id"])
        for item in conn.execute(
            "SELECT message_id FROM message_refs WHERE ref_type='backlog' AND ref_value=?",
            (work_id,),
        )
    }
    seed_ids = sorted(explicit_ids | direct_ids)
    rows_by_id: dict[str, sqlite3.Row] = {}
    if seed_ids:
        placeholders = ",".join("?" for _ in seed_ids)
        for item in conn.execute(
            f"SELECT * FROM messages WHERE id IN ({placeholders})", seed_ids
        ):
            rows_by_id[str(item["id"])] = item
    request_ids = {
        message_id
        for message_id, item in rows_by_id.items()
        if str(item["kind"]) == "request"
    } | {
        link["value"] for link in links if link["type"] in _REQUEST_REF_TYPES
    }
    if request_ids:
        ordered = sorted(request_ids)
        placeholders = ",".join("?" for _ in ordered)
        for item in conn.execute(
            f"SELECT * FROM messages WHERE request_id IN ({placeholders})", ordered
        ):
            rows_by_id[str(item["id"])] = item
    rows = sorted(rows_by_id.values(), key=lambda item: (int(item["event_seq"]), str(item["id"])))
    selected, omitted = _bounded(rows, limit)
    return selected, omitted, rows


def _linked_dispatches(
    conn: sqlite3.Connection,
    messages: list[sqlite3.Row],
    links: list[dict[str, str]],
    *,
    limit: int,
) -> tuple[list[sqlite3.Row], int]:
    ids = {str(item["id"]) for item in messages}
    ids.update(
        link["value"]
        for link in links
        if link["type"] in _REQUEST_REF_TYPES | _RESPONSE_REF_TYPES
    )
    if not ids:
        return [], 0
    ordered = sorted(ids)
    placeholders = ",".join("?" for _ in ordered)
    rows = list(
        conn.execute(
            "SELECT r.*, p.role AS policy_role, p.request_id AS policy_request_id "
            "FROM dispatch_runs r LEFT JOIN dispatch_policies p ON p.policy_id=r.policy_id "
            f"WHERE r.input_message_id IN ({placeholders}) "
            f"OR r.output_message_id IN ({placeholders}) "
            "ORDER BY r.event_seq, r.run_id",
            [*ordered, *ordered],
        )
    )
    return _bounded(rows, limit)


def _project_messages(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for row in rows:
        kind = str(row["kind"])
        contribution_kind = {
            "request": "coordination_request",
            "response": "material_response",
        }.get(kind, "canonical_message")
        result.append(
            {
                "contribution_id": f"message:{row['id']}",
                "kind": contribution_kind,
                "canonical_message_id": str(row["id"]),
                "canonical_message_kind": kind,
                "request_id": str(row["request_id"]) if row["request_id"] else None,
                "parent_id": str(row["parent_id"]) if row["parent_id"] else None,
                "parent_contribution_id": (
                    f"message:{row['parent_id']}" if row["parent_id"] else None
                ),
                "sender": str(row["sender"]),
                "sender_instance_id": (
                    str(row["sender_instance_id"]) if row["sender_instance_id"] else None
                ),
                "status": str(row["status"]),
                "resolution": row["resolution"],
                "resolved_utc": row["resolved_utc"],
                "body_sha256": str(row["body_sha"]),
                "contribution_revision_sha256": canonical_record_revision(
                    MESSAGE_REVISION_DOMAIN, row
                ),
                "event_seq": int(row["event_seq"]),
                "native_membership": {
                    "thread_id": None,
                    "turn_id": None,
                    "response_id": None,
                    "coverage": "unknown",
                },
                "executed_model": None,
                "cost": None,
                "external_native_membership": {
                    "state": "unknown",
                    "bindings": [],
                    "unknown_reason": "no_active_binding",
                },
            }
        )
    return result


def _project_dispatches(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for row in rows:
        native_membership = _native_membership(row["native_attribution_json"])
        token_fields = {
            "input_tokens": row["input_tokens"],
            "cache_read_input_tokens": row["cache_read_input_tokens"],
            "cache_creation_input_tokens": row["cache_creation_input_tokens"],
            "total_input_tokens": row["total_input_tokens"],
            "output_tokens": None,
        }
        reported = sum(value is not None for value in token_fields.values())
        usage_coverage = "unknown" if reported == 0 else "partial"
        result.append(
            {
                "contribution_id": f"dispatch:{row['run_id']}",
                "kind": "dispatch_attempt",
                "run_id": str(row["run_id"]),
                "target_agent": str(row["target_agent"]),
                "attempt_number": row["attempt_number"],
                "previous_attempt_id": row["previous_attempt_id"],
                "parent_contribution_id": (
                    f"dispatch:{row['previous_attempt_id']}"
                    if row["previous_attempt_id"]
                    else None
                ),
                "input_message_id": str(row["input_message_id"]),
                "output_message_id": row["output_message_id"],
                "status": str(row["status"]),
                "role": row["policy_role"],
                "policy_id": row["policy_id"],
                "management_level": row["management_level"],
                "requested_selection": {
                    "provider": row["gen_ai_system"],
                    "model": row["model"],
                    "runtime_profile": row["runtime_profile"],
                },
                "executed_selection": {"provider": None, "model": None},
                "runtime_locator": {
                    "session_key": row["session_key"],
                    "session_key_source": row["session_key_source"],
                    "session_uuid": row["session_uuid"],
                    "recorded_thread_id": row["thread_id"],
                },
                "native_membership": native_membership,
                "usage": {"coverage": usage_coverage, **token_fields},
                "cost": None,
                "contribution_revision_sha256": canonical_record_revision(
                    DISPATCH_REVISION_DOMAIN, row
                ),
                "external_native_membership": {
                    "state": "unknown",
                    "bindings": [],
                    "unknown_reason": "no_active_binding",
                },
                "event_seq": int(row["event_seq"]),
            }
        )
    return result


def _native_membership(value: object) -> dict[str, Any]:
    unknown = {
        "evidence_class": None,
        "identity_basis": None,
        "thread_ref_digest": None,
        "turn_ref_digest": None,
        "response_ref_digests": [],
        "coverage": "unknown",
    }
    if value in {None, ""}:
        return unknown
    parsed = json_loads(str(value), None)
    try:
        envelope = validate_native_attribution(parsed)
    except NativeAttributionError as exc:
        raise WorkOutcomeQueryError(
            "dispatch projection contains invalid native attribution"
        ) from exc
    return {
        "evidence_class": envelope["evidence_class"],
        "identity_basis": envelope["identity_basis"],
        "thread_ref_digest": envelope["thread_ref_digest"],
        "turn_ref_digest": envelope["turn_ref_digest"],
        "response_ref_digests": envelope["response_ref_digests"],
        "coverage": "exact_project_scoped_digests",
    }


def _external_native_attribution_bindings(
    conn: sqlite3.Connection,
    *,
    work_id: str,
    work_revision_sha256: str,
    contributions: list[dict[str, Any]],
    limit: int,
) -> tuple[dict[str, Any], int]:
    history_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM external_native_attribution_events WHERE work_id=?",
            (work_id,),
        ).fetchone()[0]
    )
    active_total = int(
        conn.execute(
            "SELECT COUNT(*) FROM external_native_attribution_active WHERE work_id=?",
            (work_id,),
        ).fetchone()[0]
    )
    selected_history = list(
        conn.execute(
            "SELECT * FROM external_native_attribution_events WHERE work_id=? "
            "ORDER BY event_seq,event_id LIMIT ?",
            (work_id, limit),
        )
    )
    selected_active = list(
        conn.execute(
            "SELECT * FROM external_native_attribution_active WHERE work_id=? "
            "ORDER BY event_seq,binding_id LIMIT ?",
            (work_id, limit),
        )
    )
    history_omitted = max(0, history_total - len(selected_history))
    active_omitted = max(0, active_total - len(selected_active))
    active_revisions = {
        str(row["binding_id"]): str(row["binding_revision_sha256"])
        for row in selected_active
    }
    latest_binding: dict[str, dict[str, Any]] = {}
    history: list[dict[str, Any]] = []
    for row in selected_history:
        payload = json_loads(row["payload_json"], {})
        if not isinstance(payload, dict):
            raise WorkOutcomeQueryError(
                "external native attribution history contains invalid payload"
            )
        binding = payload.get("binding")
        binding_id = str(row["binding_id"])
        if isinstance(binding, dict):
            latest_binding[binding_id] = binding
        else:
            binding = latest_binding.get(binding_id)
        history.append(
            {
                "binding_id": binding_id,
                "binding_revision_sha256": str(row["binding_revision_sha256"]),
                "state": str(row["state"]),
                "active": active_revisions.get(binding_id)
                == str(row["binding_revision_sha256"]),
                "source_kind": binding.get("source_kind") if binding else None,
                "work_revision_sha256": (
                    binding.get("work_revision_sha256") if binding else None
                ),
                "contribution_id": str(row["contribution_id"]),
                "contribution_revision_sha256": (
                    binding.get("contribution_revision_sha256") if binding else None
                ),
                "provider_namespace": (
                    binding.get("provider_namespace") if binding else None
                ),
                "native_attribution": (
                    binding.get("native_attribution") if binding else None
                ),
                "authority_evidence": payload.get("authority_evidence"),
                "supersedes_revision_sha256": payload.get(
                    "supersedes_revision_sha256",
                    payload.get("expected_revision_sha256"),
                ),
                "reason_code": payload.get("reason_code"),
                "event_id": str(row["event_id"]),
                "event_seq": int(row["event_seq"]),
            }
        )

    contribution_by_id = {
        str(item["contribution_id"]): item for item in contributions
    }
    active: list[dict[str, Any]] = []
    stale_reasons: dict[str, set[str]] = {}
    stale_bindings: dict[str, list[str]] = {}
    for row in selected_active:
        record = json_loads(row["record_json"], {})
        binding = record.get("binding") if isinstance(record, dict) else None
        authority = record.get("authority_evidence") if isinstance(record, dict) else None
        if not isinstance(binding, dict) or not isinstance(authority, dict):
            raise WorkOutcomeQueryError(
                "external native attribution active projection is invalid"
            )
        contribution_id = str(binding.get("contribution_id") or "")
        contribution = contribution_by_id.get(contribution_id)
        reason = ""
        if binding.get("work_revision_sha256") != work_revision_sha256:
            reason = "work_revision_mismatch"
        elif contribution is None:
            reason = "contribution_not_in_bounded_work_outcome"
        elif binding.get("contribution_revision_sha256") != contribution.get(
            "contribution_revision_sha256"
        ):
            reason = "contribution_revision_mismatch"
        if reason:
            stale_reasons.setdefault(contribution_id, set()).add(reason)
            stale_bindings.setdefault(contribution_id, []).append(str(row["binding_id"]))
            continue
        item = {
            "binding_id": str(row["binding_id"]),
            "binding_revision_sha256": str(row["binding_revision_sha256"]),
            "state": str(record.get("state") or "active"),
            "source_kind": str(binding["source_kind"]),
            "provider_namespace": str(binding["provider_namespace"]),
            "work_revision_sha256": str(binding["work_revision_sha256"]),
            "contribution_id": contribution_id,
            "contribution_revision_sha256": str(
                binding["contribution_revision_sha256"]
            ),
            "dimensions": binding["dimensions"],
            "native_attribution": binding["native_attribution"],
            "authority_evidence": authority,
            "event_seq": int(row["event_seq"]),
        }
        active.append(item)
        membership = contribution["external_native_membership"]
        membership["bindings"].append(item)
        membership["state"] = (
            "corrected" if item["state"] == "corrected" else "active"
        )
        membership["unknown_reason"] = None

    unknown: list[dict[str, Any]] = []
    for contribution in contributions:
        membership = contribution["external_native_membership"]
        if membership["bindings"]:
            continue
        contribution_id = str(contribution["contribution_id"])
        default_reason = (
            "active_binding_may_be_omitted"
            if active_omitted
            else membership["unknown_reason"]
        )
        reasons = sorted(stale_reasons.get(contribution_id, {default_reason}))
        membership["unknown_reason"] = reasons[0] if len(reasons) == 1 else "multiple"
        unknown.append(
            {
                "contribution_id": contribution_id,
                "state": "unknown",
                "reason_codes": reasons,
                "stale_binding_ids": sorted(stale_bindings.get(contribution_id, [])),
            }
        )
    for contribution_id in sorted(set(stale_reasons) - set(contribution_by_id)):
        unknown.append(
            {
                "contribution_id": contribution_id,
                "state": "unknown",
                "reason_codes": sorted(stale_reasons[contribution_id]),
                "stale_binding_ids": sorted(stale_bindings[contribution_id]),
            }
        )
    return {
        "active": active,
        "history": history,
        "conflicted": [],
        "unknown": unknown,
        "conflict_coverage": "rejected_write_receipts_are_not_canonicalized",
    }, history_omitted + active_omitted


def _request_ids(
    messages: list[sqlite3.Row], links: list[dict[str, str]]
) -> set[str]:
    return {
        str(item["id"]) for item in messages if str(item["kind"]) == "request"
    } | {link["value"] for link in links if link["type"] in _REQUEST_REF_TYPES}


def _response_ids(
    messages: list[sqlite3.Row], links: list[dict[str, str]]
) -> set[str]:
    return {
        str(item["id"]) for item in messages if str(item["kind"]) == "response"
    } | {link["value"] for link in links if link["type"] in _RESPONSE_REF_TYPES}


def _linked_reviews(
    conn: sqlite3.Connection,
    *,
    request_ids: set[str],
    response_ids: set[str],
    limit: int,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    clauses: list[str] = []
    params: list[str] = []
    if request_ids:
        values = sorted(request_ids)
        clauses.append("request_id IN (" + ",".join("?" for _ in values) + ")")
        params.extend(values)
    if response_ids:
        values = sorted(response_ids)
        clauses.append(
            "originating_response_id IN (" + ",".join("?" for _ in values) + ")"
        )
        params.extend(values)
    if not clauses:
        return [], 0, []
    rows = list(
        conn.execute(
            "SELECT * FROM review_assurances WHERE "
            + " OR ".join(f"({clause})" for clause in clauses)
            + " ORDER BY event_seq, assurance_id",
            params,
        )
    )
    all_assurance_ids = [str(row["assurance_id"]) for row in rows]
    rows, omitted = _bounded(rows, limit)
    projected = [
        {
            "assurance_id": str(row["assurance_id"]),
            "request_id": str(row["request_id"]),
            "attempt_id": str(row["attempt_id"]),
            "originating_response_id": row["originating_response_id"],
            "disposition": str(row["disposition"]),
            "authoritative": bool(row["authoritative"]),
            "bound": bool(row["bound"]),
            "policy_id": row["policy_id"],
            "reviewer": _reviewer_fields(row["reviewer_json"]),
            "finding_counts": _finding_counts(row["finding_counts_json"]),
            "recorded_utc": str(row["recorded_utc"]),
            "event_seq": int(row["event_seq"]),
        }
        for row in rows
    ]
    return projected, omitted, all_assurance_ids


def _linked_corrections(
    conn: sqlite3.Connection, *, assurance_ids: list[str], limit: int
) -> tuple[list[dict[str, Any]], int]:
    if not assurance_ids:
        return [], 0
    placeholders = ",".join("?" for _ in assurance_ids)
    rows = list(
        conn.execute(
            f"SELECT * FROM review_assurance_lifecycle WHERE assurance_id IN ({placeholders}) "
            "ORDER BY event_seq, lifecycle_event_id",
            assurance_ids,
        )
    )
    rows, omitted = _bounded(rows, limit)
    return [
        {
            "correction_id": str(row["lifecycle_event_id"]),
            "assurance_id": str(row["assurance_id"]),
            "version": int(row["lifecycle_version"]),
            "state": str(row["state"]),
            "reason_code": row["reason_code"],
            "actor": str(row["actor"]),
            "replacement_assurance_id": row["replacement_assurance_id"],
            "occurred_utc": str(row["occurred_utc"]),
            "event_seq": int(row["event_seq"]),
        }
        for row in rows
    ], omitted


def _reviewer_fields(raw: object) -> dict[str, Any]:
    value = json_loads(raw, {})
    if not isinstance(value, dict):
        return {}
    allowed = ("instance_id", "participant", "role", "independence_class", "context_digest")
    return {key: value[key] for key in allowed if key in value}


def _finding_counts(raw: object) -> dict[str, int]:
    value = json_loads(raw, {})
    if not isinstance(value, dict):
        return {}
    result: dict[str, int] = {}
    for key in ("fatal", "material", "minor"):
        count = value.get(key)
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            result[key] = count
    return result


def _linked_decisions(
    conn: sqlite3.Connection, links: list[dict[str, str]], *, limit: int
) -> tuple[list[dict[str, Any]], int]:
    values = sorted(
        {link["value"] for link in links if link["type"] in _DECISION_REF_TYPES}
    )
    rows_by_id: dict[str, sqlite3.Row] = {}
    for value in values:
        dec_ulid = resolve_decision(conn, value)
        if dec_ulid is None:
            exact = conn.execute(
                "SELECT dec_ulid FROM decisions WHERE human_id=? OR dec_ulid=?",
                (value, value),
            ).fetchone()
            dec_ulid = str(exact["dec_ulid"]) if exact is not None else None
        if dec_ulid is None:
            continue
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
        if row is not None:
            rows_by_id[str(row["dec_ulid"])] = row
    rows = sorted(rows_by_id.values(), key=lambda row: (int(row["event_seq"]), str(row["human_id"])))
    rows, omitted = _bounded(rows, limit)
    return [
        {
            "decision_id": str(row["human_id"]),
            "decision_ulid": str(row["dec_ulid"]),
            "revision_sha256": decision_revision_sha_from_projection(conn, row),
            "title": str(row["title"]),
            "status": str(row["status"]),
            "accepted_utc": row["accepted_utc"],
            "in_force_utc": row["in_force_utc"],
            "event_seq": int(row["event_seq"]),
        }
        for row in rows
    ], omitted


def _project_work(row: sqlite3.Row, links: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "revision_sha256": canonical_record_revision(WORK_REVISION_DOMAIN, row),
        "title": str(row["title"]),
        "status": str(row["status"]),
        "priority": row["priority"],
        "lane": row["lane"],
        "owner": row["owner_hint"],
        "owner_instance_id": row["owner_instance_id"],
        "workflow_origin": row["workflow_origin"],
        "links": links,
        "state_event_seq": int(row["event_seq"]),
    }
