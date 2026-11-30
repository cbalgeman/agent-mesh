"""Persist and re-read bounded D034 governing-delivery replay evidence."""

from __future__ import annotations

from copy import deepcopy
import json
from typing import Any, Mapping

from agent_mesh.core.dispatch_schema import DispatchSchemaError
from agent_mesh.core.governing_delivery_schema import (
    FIELDS,
    GoverningDeliveryError,
    read_governing_delivery,
    validate_governing_delivery_payload,
)
from agent_mesh.core.hashing import canonical_json


EVIDENCE_KINDS = frozenset(
    {
        "dispatch_policy_frozen",
        "dispatch_run_planned",
        "dispatch_lease_acquired",
        "dispatch_lease_released",
        "dispatch_run_started",
        "dispatch_run_completed",
        "dispatch_run_failed",
        "dispatch_run_terminated",
        "agent_instance_launch_bound",
        "agent_instance_launch_released",
    }
)


class GoverningDeliveryReplayError(ValueError):
    """Canonical replay cannot establish one governing-delivery evidence chain."""


def _fail(reason: str) -> None:
    raise GoverningDeliveryReplayError(reason)


def _normalized_record(record: Mapping[str, Any]) -> dict[str, Any]:
    payload = record.get("payload")
    if type(payload) is not dict:
        _fail("governing delivery payload must be an object")
    try:
        event_seq = int(record["event_seq"])
    except (KeyError, TypeError, ValueError) as exc:
        raise GoverningDeliveryReplayError("governing delivery event_seq is invalid") from exc
    return {
        "event_seq": event_seq,
        "kind": str(record.get("kind") or ""),
        "entity_id": str(record.get("entity_id") or ""),
        "payload": deepcopy(payload),
    }


def _governing_fields(payload: Mapping[str, Any]) -> set[str]:
    return {str(key) for key in payload if str(key).startswith("governing_")}


def _stored_records(
    conn,
    *,
    policy_id: str | None,
    run_id: str | None,
) -> list[dict[str, Any]]:
    clauses = []
    values: list[str] = []
    if policy_id:
        clauses.append("(kind='dispatch_policy_frozen' AND policy_id=?)")
        values.append(policy_id)
    if run_id:
        clauses.append("run_id=?")
        values.append(run_id)
    if not clauses:
        return []
    rows = conn.execute(
        "SELECT record_json FROM governing_delivery_evidence WHERE "
        + " OR ".join(clauses)
        + " ORDER BY event_seq",
        tuple(values),
    ).fetchall()
    try:
        return [json.loads(str(row["record_json"])) for row in rows]
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise GoverningDeliveryReplayError("stored governing delivery evidence is invalid") from exc


def _policy_for_run(conn, run_id: str) -> str | None:
    rows = conn.execute(
        "SELECT DISTINCT policy_id FROM governing_delivery_evidence "
        "WHERE run_id=? AND kind='dispatch_run_planned'",
        (run_id,),
    ).fetchall()
    if len(rows) > 1:
        _fail(f"multiple governing delivery plans for run {run_id}")
    if not rows:
        return None
    return str(rows[0]["policy_id"] or "") or None


def _known_v2_without_evidence(conn, run_id: str) -> bool:
    row = conn.execute(
        "SELECT p.contract_version FROM dispatch_runs r "
        "JOIN dispatch_policies p ON p.policy_id=r.policy_id WHERE r.run_id=?",
        (run_id,),
    ).fetchone()
    return row is not None and str(row["contract_version"]) == "dispatch.v2"


def _v2_request_thread(
    conn, *, kind: str, payload: Mapping[str, Any], policy_id: str | None
) -> str | None:
    if kind == "dispatch_policy_frozen":
        request_id = str(payload.get("request_id") or "")
    elif policy_id:
        row = conn.execute(
            "SELECT request_id FROM dispatch_policies WHERE policy_id=?", (policy_id,)
        ).fetchone()
        request_id = str(row["request_id"]) if row is not None else ""
    else:
        request_id = ""
    row = conn.execute(
        "SELECT thread_id FROM messages WHERE id=? AND kind='request'", (request_id,)
    ).fetchone()
    return str(row["thread_id"]) if row is not None else None


def _require_active_binding(conn, run_id: str, *, phase: str, current_event_seq: int) -> str:
    row = conn.execute(
        "SELECT l.instance_id, l.status, l.bound_event_seq, l.released_event_seq, "
        "i.status AS child_status FROM agent_instance_launch_runs l "
        "JOIN agent_instances i ON i.id=l.instance_id WHERE l.run_id=?",
        (run_id,),
    ).fetchone()
    if (
        row is None
        or str(row["status"]) != "active"
        or str(row["child_status"]) != "active"
        or row["released_event_seq"] is not None
        or int(row["bound_event_seq"]) >= current_event_seq
    ):
        _fail(f"v2 {phase} requires an exact active child binding")
    return str(row["instance_id"])


def _validate_bound_child(
    conn,
    *,
    record: Mapping[str, Any],
    run_id: str,
    prior: list[dict[str, Any]],
) -> None:
    policy = next(
        (item["payload"] for item in prior if item["kind"] == "dispatch_policy_frozen"), None
    )
    plan = next((item["payload"] for item in prior if item["kind"] == "dispatch_run_planned"), None)
    child_id = str(record.get("entity_id") or "")
    child = conn.execute(
        "SELECT participant, provider, durable_role, role, runtime_profile, capabilities_json, "
        "permission_mode, authentication_mode, billing_mode, adapter_trust, "
        "session_identity_mode, resumable, concurrent_attachment, terminal_observation, "
        "registration_origin FROM agent_instances WHERE id=?",
        (child_id,),
    ).fetchone()
    if policy is None or plan is None or child is None:
        _fail("v2 child binding authority is incomplete")
    target = policy["target"]
    profile = policy["runtime_profile_revision"]
    if str(child["participant"]) != str(target["participant"]):
        _fail("v2 child participant differs from the frozen target")
    if str(child["registration_origin"]) != "dispatch":
        _fail("v2 child must have dispatch registration authority")
    expected_text = {
        "durable_role": profile["durable_role"],
        "runtime_profile": profile["name"],
        "provider": profile["provider"],
        "role": profile["role"],
        "permission_mode": profile["permission_mode"],
        "authentication_mode": profile["authentication_mode"],
        "billing_mode": profile["billing_mode"],
        "adapter_trust": profile["adapter_trust"],
        "session_identity_mode": profile["session_identity_mode"],
        "terminal_observation": profile["terminal_observation"],
    }
    for field, expected in expected_text.items():
        if str(child[field] or "") != str(expected):
            _fail(f"v2 child {field} differs from the frozen profile")
    if bool(child["resumable"]) is not bool(profile["resumable"]):
        _fail("v2 child resumable mode differs from the frozen profile")
    if bool(child["concurrent_attachment"]) is not bool(profile["concurrent_attachment"]):
        _fail("v2 child attachment mode differs from the frozen profile")
    try:
        child_capabilities = json.loads(str(child["capabilities_json"] or "[]"))
    except json.JSONDecodeError as exc:
        raise GoverningDeliveryReplayError("v2 child capabilities are invalid") from exc
    if child_capabilities != profile["required_capabilities"]:
        _fail("v2 child capabilities differ from the frozen profile")
    if str(plan["target_agent"]) != str(child["participant"]):
        _fail("v2 planned target differs from the bound child")
    target_instance = str(target.get("instance_id") or "")
    if target_instance and target_instance != child_id:
        _fail("v2 bound child differs from the frozen target instance")


def _contract_version(conn, kind: str, payload: Mapping[str, Any]) -> str | None:
    if kind == "dispatch_policy_frozen":
        return str(payload.get("contract_version") or "") or None
    if kind == "dispatch_run_planned":
        policy_id = str(payload.get("policy_id") or "")
        if not policy_id:
            return None
        row = conn.execute(
            "SELECT contract_version FROM dispatch_policies WHERE policy_id=?", (policy_id,)
        ).fetchone()
    else:
        run_id = str(payload.get("run_id") or "")
        if not run_id:
            return None
        row = conn.execute(
            "SELECT p.contract_version FROM dispatch_runs r "
            "JOIN dispatch_policies p ON p.policy_id=r.policy_id WHERE r.run_id=?",
            (run_id,),
        ).fetchone()
    return str(row["contract_version"]) if row is not None else None


def project_governing_delivery_evidence(
    conn,
    record: Mapping[str, Any],
    *,
    store_id: str,
) -> None:
    """Validate and stage one evidence row inside the caller's transaction."""

    current = _normalized_record(record)
    kind = current["kind"]
    payload = current["payload"]
    fields = _governing_fields(payload)
    allowed = (
        {FIELDS[kind]}
        if kind in FIELDS
        else ({"governing_scope"} if kind == "dispatch_policy_frozen" else set())
    )
    if fields - allowed:
        _fail(f"unexpected governing field on {kind}")
    if kind in {"dispatch_run_planned", "dispatch_run_blocked"} and _known_v2_without_evidence(
        conn, str(payload.get("run_id") or "")
    ):
        _fail("v2 run cannot be overwritten by another plan or blocked event")
    if kind not in EVIDENCE_KINDS:
        if fields:
            _fail(f"governing evidence is unsupported on {kind}")
        return

    contract_version = _contract_version(conn, kind, payload)
    if contract_version != "dispatch.v2":
        if fields:
            _fail(f"{contract_version or 'unbound'} event {kind} may not carry governing evidence")
        return

    if kind in {"agent_instance_launch_bound", "agent_instance_launch_released"}:
        if not current["entity_id"] or current["entity_id"] != payload.get("id"):
            _fail("v2 launch entity differs from its payload identity")

    try:
        validate_governing_delivery_payload(kind, payload)
    except (DispatchSchemaError, GoverningDeliveryError) as exc:
        raise GoverningDeliveryReplayError(str(exc)) from exc

    policy_id: str | None = None
    run_id: str | None = None
    if kind == "dispatch_policy_frozen":
        policy_id = str(payload.get("policy_id") or "") or None
        prior = []
    else:
        run_id = str(payload.get("run_id") or "") or None
        if kind == "dispatch_run_planned":
            policy_id = str(payload.get("policy_id") or "") or None
        elif run_id:
            policy_id = _policy_for_run(conn, run_id)
            if policy_id is None and _known_v2_without_evidence(conn, run_id):
                _fail(f"missing governing delivery evidence for v2 run {run_id}")
        prior = _stored_records(conn, policy_id=policy_id, run_id=run_id)

    scoped = [*prior, current]
    try:
        read_governing_delivery(scoped, store_id=store_id)
    except GoverningDeliveryError as exc:
        raise GoverningDeliveryReplayError(str(exc)) from exc

    canonical_thread = _v2_request_thread(conn, kind=kind, payload=payload, policy_id=policy_id)
    if kind not in {"agent_instance_launch_bound", "agent_instance_launch_released"}:
        if canonical_thread is None or str(record.get("thread_id") or "") != canonical_thread:
            _fail(f"v2 {kind} thread differs from the canonical request thread")
    if kind == "dispatch_run_planned":
        host_thread = payload["governing_host"]["rendering_inputs"]["request"]["thread_id"]
        if host_thread != canonical_thread:
            _fail("v2 host request thread differs from the canonical request thread")
    if kind == "agent_instance_launch_bound" and run_id:
        _validate_bound_child(conn, record=record, run_id=run_id, prior=prior)
    if kind == "dispatch_lease_acquired" and run_id:
        child_id = _require_active_binding(
            conn,
            run_id,
            phase="lease",
            current_event_seq=current["event_seq"],
        )
        _validate_bound_child(
            conn,
            record={"entity_id": child_id},
            run_id=run_id,
            prior=prior,
        )
    if kind == "dispatch_run_started" and run_id:
        child_id = _require_active_binding(
            conn,
            run_id,
            phase="claim",
            current_event_seq=current["event_seq"],
        )
        _validate_bound_child(
            conn,
            record={"entity_id": child_id},
            run_id=run_id,
            prior=prior,
        )

    conn.execute(
        "INSERT INTO governing_delivery_evidence("
        "event_seq, kind, entity_id, policy_id, run_id, record_json"
        ") VALUES (?,?,?,?,?,?)",
        (
            current["event_seq"],
            kind,
            current["entity_id"],
            policy_id,
            run_id,
            canonical_json(current).decode("utf-8"),
        ),
    )


def read_persisted_governing_delivery(
    conn,
    *,
    run_id: str,
    store_id: str,
) -> dict[str, Any] | None:
    """Return scoped v2 evidence without implying provider receipt."""

    policy_id = _policy_for_run(conn, run_id)
    if policy_id is None:
        if _known_v2_without_evidence(conn, run_id):
            _fail(f"missing governing delivery evidence for v2 run {run_id}")
        return None
    records = _stored_records(conn, policy_id=policy_id, run_id=run_id)
    if not records:
        return None
    try:
        result = read_governing_delivery(records, store_id=store_id)
    except GoverningDeliveryError as exc:
        raise GoverningDeliveryReplayError(str(exc)) from exc
    evidence = result["runs"].get(run_id)
    if evidence is None:
        return None
    claim, outcome = evidence["claim"], evidence["outcome"]
    if outcome is not None:
        state = (
            "terminal_after_submission_boundary"
            if outcome["phase"] == "after_boundary"
            else "terminal_before_submission"
        )
    elif claim is not None:
        state = "possibly_submitted_outcome_unknown"
    else:
        state = "not_yet_submitted"
    return {
        "schema": "agent-mesh.governing-delivery-evidence.v1",
        "policy_id": policy_id,
        "run_id": run_id,
        "submission_state": state,
        "provider_receipt_established": False,
        "host": evidence["host"],
        "claim": claim,
        "outcome": outcome,
    }
