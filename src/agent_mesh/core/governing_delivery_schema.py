"""Pure D034 dispatch.v2 validation for replay; append remains v1-only.

These pure checks consume already verified event envelopes. They do not verify a
hash chain, establish actor authority, or grant permission to append or launch.
The production dispatch.v1 validator intentionally continues to reject v2.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime
import hashlib
import json
import re
from typing import Any, Iterable

from agent_mesh.core.dispatch_schema import (
    _runtime_profile_revision, dispatch_policy_digest, validate_dispatch_payload,
    validate_governing_execution_contract,
)
from agent_mesh.core.runtime_authority import (
    RuntimeAuthorityError, validate_adapter_authority, validate_authority_profile,
)
from agent_mesh.core.governing_selection import (
    selection_sha256,
    validate_governing_selection,
    validate_governing_entry,
)
from agent_mesh.core.hashing import canonical_json

RENDERER = "agent-mesh.governing-launch-prompt.v1"
FIELDS = {
    "dispatch_run_planned": "governing_host",
    "dispatch_run_started": "governing_claim",
    "dispatch_run_failed": "governing_outcome",
    "dispatch_run_completed": "governing_outcome",
    "dispatch_run_terminated": "governing_outcome",
}
TERMINALS = frozenset({"dispatch_run_failed", "dispatch_run_completed", "dispatch_run_terminated"})
REFUSALS = frozenset(
    {
        "stale",
        "stale_window",
        "unavailable",
        "incomplete",
        "over_limit",
        "capability_denied",
        "request_changed",
        "reconstruction_mismatch",
        "lease_insufficient",
        "contention",
        "cancelled",
        "owner_lost",
        "interrupted",
    }
)
MAX_PAYLOAD_BYTES = 128 * 1024


class GoverningDeliveryError(ValueError):
    """Malformed or causally inconsistent candidate delivery evidence."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise GoverningDeliveryError(reason)


def _object(value: Any, keys: set[str], optional: set[str] | frozenset[str] = frozenset()) -> None:
    _require(
        type(value) is dict and keys <= value.keys() <= keys | optional, "closed object fields"
    )


def _text(value: object, maximum: int = 128, *, empty: bool = False) -> str:
    if not (
        isinstance(value, str)
        and (empty or bool(value))
        and len(value.encode("utf-8")) <= maximum
        and all(ord(c) >= 32 and c not in "\x7f\x85\u2028\u2029" for c in value)
    ):
        raise GoverningDeliveryError("bounded identifier")
    return value


def _hash(value: Any) -> None:
    _require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "sha256")


def _int(value: object, maximum: int, minimum: int = 0) -> int:
    if not (type(value) is int and minimum <= value <= maximum):
        raise GoverningDeliveryError("bounded integer")
    return value


def _enum(value: Any, choices: Iterable[str]) -> None:
    _require(isinstance(value, str) and value in choices, "closed enum")


def _utc(value: Any) -> datetime:
    _text(value, 40)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise GoverningDeliveryError("UTC timestamp") from exc
    offset = parsed.utcoffset()
    _require(offset is not None and offset.total_seconds() == 0, "UTC timestamp")
    return parsed


def _echo(value: dict) -> None:
    for key in ("policy_digest", "selection_sha256", "host_prompt_sha256"):
        _hash(value[key])


def validate_rendering_inputs(value: Any) -> None:
    """Validate digest-only renderer bindings, never prompt/message bodies."""
    _object(value, {"request", "continuation", "review_instructions", "governing"})
    request = value["request"]
    _object(request, {"id", "thread_id", "title_sha256", "body_sha256"})
    for key in ("id", "thread_id"):
        _text(request[key])
    for key in ("title_sha256", "body_sha256"):
        _hash(request[key])
    continuation = value["continuation"]
    if continuation is not None:
        _object(continuation, {"response_id", "messages", "truncated"})
        _text(continuation["response_id"])
        _require(type(continuation["truncated"]) is bool, "truncated boolean")
        _require(
            type(continuation["messages"]) is list and len(continuation["messages"]) <= 64,
            "continuation bound",
        )
        ids = set()
        for message in continuation["messages"]:
            _object(message, {"id", "kind", "sender", "label_sha256", "body_sha256"})
            _text(message["id"])
            _require(message["id"] not in ids, "duplicate continuation ID")
            ids.add(message["id"])
            _enum(message["kind"], {"request", "response"})
            _text(message["sender"])
            _hash(message["label_sha256"])
            _hash(message["body_sha256"])
    review = value["review_instructions"]
    if review is not None:
        _object(
            review,
            {
                "policy_id",
                "policy_digest",
                "subject_digest",
                "replaces_response_id",
                "artifact_creation_allowed",
            },
        )
        _text(review["policy_id"])
        _text(review["replaces_response_id"], empty=True)
        _hash(review["policy_digest"])
        _hash(review["subject_digest"])
        _require(type(review["artifact_creation_allowed"]) is bool, "artifact boolean")
    # Entries are validated against the policy's closed selection by the chain.
    _require(
        type(value["governing"]) is list and len(value["governing"]) <= 64, "governing entry bound"
    )
    for entry in value["governing"]:
        validate_governing_entry(entry)


def _scope(value: Any) -> None:
    _object(
        value,
        {
            "schema",
            "store_id",
            "selection",
            "selection_sha256",
            "freeze_bundle_sha256",
            "freeze_snapshot",
            "freeze_check_point_utc",
            "adapter_authority",
            "budgets",
            "contract_window_seconds",
            "renderer",
        },
    )
    _enum(value["schema"], {"agent-mesh.governing-scope.v1"})
    _enum(value["renderer"], {RENDERER})
    _text(value["store_id"])
    validate_governing_selection(value["selection"])
    _hash(value["selection_sha256"])
    _require(
        value["selection_sha256"] == selection_sha256(value["selection"]),
        "selection digest mismatch",
    )
    _hash(value["freeze_bundle_sha256"])
    _object(value["freeze_snapshot"], {"event_seq", "source_log_sha256"})
    _int(value["freeze_snapshot"]["event_seq"], 2**63 - 1)
    _hash(value["freeze_snapshot"]["source_log_sha256"])
    _utc(value["freeze_check_point_utc"])
    _int(value["contract_window_seconds"], 300, 1)
    authority = value["adapter_authority"]
    try:
        validate_adapter_authority(authority)
    except RuntimeAuthorityError as error:
        raise GoverningDeliveryError(str(error)) from error
    _object(value["budgets"], {"host_prompt_bytes", "adapter_prompt_bytes", "transport_bytes"})
    for key, maximum in {
        "host_prompt_bytes": 196608,
        "adapter_prompt_bytes": 204800,
        "transport_bytes": 1048576,
    }.items():
        _int(value["budgets"][key], maximum, 1)


def _transport(value: Any) -> None:
    if value == "unknown":
        return
    _object(
        value,
        {
            "attempted_sha256",
            "attempted_bytes",
            "written_bytes",
            "write_calls",
            "closed_ok",
            "failure",
        },
    )
    _hash(value["attempted_sha256"])
    _int(value["attempted_bytes"], 1048576)
    _int(value["written_bytes"], value["attempted_bytes"])
    _int(value["write_calls"], value["attempted_bytes"] + 1)
    _require(type(value["closed_ok"]) is bool, "close boolean")
    _enum(
        value["failure"],
        {
            "none",
            "partial_write",
            "broken_pipe",
            "write_error",
            "child_exited_before_complete",
            "timeout",
            "close_error",
        },
    )
    if value["failure"] == "none":
        _require(
            value["written_bytes"] == value["attempted_bytes"] and value["closed_ok"],
            "inconsistent successful write",
        )
    if value["written_bytes"]:
        _require(value["write_calls"] > 0, "writes without calls")


def input_fully_written(observation: Any) -> bool | None:
    """Unknown is None, never a zero-byte or false observation."""
    _transport(observation)
    if observation == "unknown":
        return None
    return (
        observation["written_bytes"] == observation["attempted_bytes"]
        and observation["closed_ok"]
        and observation["failure"] == "none"
    )


def validate_governing_delivery_payload(kind: str, payload: Any) -> None:
    """Validate v2 replay shapes, preserving the append-only v1 validator."""
    _require(type(payload) is dict, "payload object")
    _require(len(canonical_json(payload)) <= MAX_PAYLOAD_BYTES, "payload byte limit")
    base = deepcopy(payload)
    if kind == "dispatch_policy_frozen" and payload.get("contract_version") == "dispatch.v2":
        _scope(payload.get("governing_scope"))
        profile = payload.get("runtime_profile_revision")
        _runtime_profile_revision(profile, "runtime_profile_revision")
        try:
            validate_authority_profile(payload["governing_scope"]["adapter_authority"], profile)
        except RuntimeAuthorityError as error:
            raise GoverningDeliveryError(str(error)) from error
        _require(payload.get("permission_ceiling") == "read-only", "read-only required")
        _require(
            payload.get("policy_digest") == dispatch_policy_digest(payload),
            "policy digest mismatch",
        )
        base.pop("governing_scope")
        base["contract_version"] = "dispatch.v1"
        # Validate shared legacy fields through a private detached copy. The real
        # v2 revision and digest were checked above; no downgraded object escapes.
        base_profile = base["runtime_profile_revision"]
        base_profile.pop("governing_delivery")
        profile_authority = {key: val for key, val in base_profile.items() if key != "digest"}
        base_profile["digest"] = hashlib.sha256(json.dumps(
            profile_authority, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")).hexdigest()
        base["policy_digest"] = dispatch_policy_digest(base)
    else:
        field = FIELDS.get(kind)
        if field and field in base:
            value = base.pop(field)
            if field == "governing_host":
                _object(
                    value,
                    {
                        "policy_digest",
                        "selection_sha256",
                        "renderer",
                        "rendering_inputs",
                        "host_prompt_sha256",
                        "host_prompt_bytes",
                    },
                    {"execution_contract"},
                )
                _echo(value)
                _enum(value["renderer"], {RENDERER})
                validate_rendering_inputs(value["rendering_inputs"])
                _int(value["host_prompt_bytes"], 196608, 1)
                if "execution_contract" in value:
                    try:
                        validate_governing_execution_contract(value["execution_contract"])
                    except Exception as error:
                        raise GoverningDeliveryError(str(error)) from error
            elif field == "governing_claim":
                _object(
                    value,
                    {
                        "claim_id",
                        "lease_id",
                        "policy_digest",
                        "selection_sha256",
                        "host_prompt_sha256",
                        "claimed_utc",
                        "claim_check",
                        "adapter_prepared",
                    },
                )
                _echo(value)
                _require(
                    isinstance(value["claim_id"], str)
                    and re.fullmatch(r"[0-7][0-9A-HJKMNP-TV-Z]{25}", value["claim_id"]) is not None,
                    "claim ID",
                )
                _text(value["lease_id"])
                _utc(value["claimed_utc"])
                check = value["claim_check"]
                new_check_fields = {
                    "execution_contract_revision",
                    "original_receipt_digest",
                    "fresh_receipt_digest",
                    "fresh_observed_utc",
                    "effective_capability_expires_utc",
                }
                present_new_check_fields = new_check_fields.intersection(check)
                _require(
                    not present_new_check_fields or present_new_check_fields == new_check_fields,
                    "partial execution-contract claim evidence",
                )
                _object(
                    check,
                    {
                        "snapshot_event_seq",
                        "selection_sha256_observed",
                        "contract_age_seconds",
                        "capability_expires_utc",
                        "lease_remaining_seconds",
                    },
                    new_check_fields,
                )
                _hash(check["selection_sha256_observed"])
                _require(
                    check["selection_sha256_observed"] == value["selection_sha256"],
                    "observed selection mismatch",
                )
                _int(check["snapshot_event_seq"], 2**63 - 1)
                _int(check["contract_age_seconds"], 300)
                _int(check["lease_remaining_seconds"], 86400, 1)
                _require(
                    _utc(check["capability_expires_utc"]) > _utc(value["claimed_utc"]),
                    "expired capability",
                )
                if present_new_check_fields:
                    for key in (
                        "execution_contract_revision",
                        "original_receipt_digest",
                        "fresh_receipt_digest",
                    ):
                        _hash(check[key])
                    _utc(check["fresh_observed_utc"])
                    _require(
                        _utc(check["effective_capability_expires_utc"])
                        == _utc(check["capability_expires_utc"]),
                        "effective capability expiry mismatch",
                    )
                prepared = value["adapter_prepared"]
                _object(
                    prepared,
                    {
                        "adapter_prompt_sha256",
                        "adapter_prompt_bytes",
                        "transport_sha256",
                        "transport_bytes",
                    },
                )
                for key in ("adapter_prompt_sha256", "transport_sha256"):
                    _hash(prepared[key])
                _int(prepared["adapter_prompt_bytes"], 204800, 1)
                _int(prepared["transport_bytes"], 1048576, 1)
            else:
                _require(type(value) is dict, "outcome object")
                common = {
                    "policy_digest",
                    "selection_sha256",
                    "host_prompt_sha256",
                    "phase",
                    "closed_by",
                }
                if value.get("phase") == "before_boundary":
                    optional = (
                        {"resource"}
                        if value.get("refusal_code") == "over_limit"
                        else ({"changed_count"} if value.get("refusal_code") == "stale" else set())
                    )
                    _object(value, common | {"refusal_code"} | optional)
                    _enum(value["refusal_code"], REFUSALS)
                    if optional == {"resource"}:
                        _enum(
                            value["resource"],
                            {"host_prompt", "adapter_prompt", "transport", "selection"},
                        )
                    if optional == {"changed_count"}:
                        _int(value["changed_count"], 128)
                    valid = (
                        kind == "dispatch_run_failed"
                        and value["closed_by"] == "refusal"
                        and value["refusal_code"] not in {"cancelled", "owner_lost"}
                    ) or (
                        kind == "dispatch_run_terminated"
                        and (
                            payload.get("terminal_state"),
                            value["closed_by"],
                            value["refusal_code"],
                        )
                        in {
                            ("cancelled", "cancel", "cancelled"),
                            ("parent_lost", "expiry", "owner_lost"),
                        }
                    )
                    _require(valid, "invalid pre-boundary outcome")
                else:
                    _object(value, common | {"claim_id", "input_transport"})
                    _enum(value["phase"], {"after_boundary"})
                    _enum(value["closed_by"], {"claimant", "cancel", "expiry"})
                    _text(value["claim_id"], 26)
                    _transport(value["input_transport"])
                    if value["closed_by"] != "claimant":
                        _require(
                            kind == "dispatch_run_terminated"
                            and value["input_transport"] == "unknown",
                            "recovery outcome",
                        )
                        _require(
                            (payload.get("terminal_state"), value["closed_by"])
                            in {("cancelled", "cancel"), ("parent_lost", "expiry")},
                            "recovery kind",
                        )
                _echo(value)
    validate_dispatch_payload(kind, base)


def read_governing_delivery(
    records: Iterable[dict[str, Any]],
    *,
    store_id: str,
    max_events: int = 50000,
    max_bytes: int = 64 * 1024 * 1024,
) -> dict[str, Any]:
    """Validate a verified stream's v2 evidence without I/O or partial results.

    Legacy lifecycle, actor/instance authority and event hashes
    still require the canonical reader. This function is not a replacement for
    canonical replay. Bounds cover the whole supplied stream including v1 rows.
    """
    _text(store_id)
    policies: dict[str, dict] = {}
    runs: dict[str, dict] = {}
    leases: dict[str, dict] = {}
    bindings: dict[str, bool] = {}
    previous_seq = 0
    count = 0
    used = 0
    for count, record in enumerate(records, 1):
        _require(count <= max_events, "event count limit")
        _require(type(record) is dict, "event envelope")
        used += len(canonical_json(record))
        _require(used <= max_bytes, "stream byte limit")
        seq = _int(record.get("event_seq"), 2**63 - 1, previous_seq + 1)
        previous_seq = seq
        kind, payload = record.get("kind"), record.get("payload")
        kind = _text(kind)
        if type(payload) is not dict:
            raise GoverningDeliveryError("event payload")
        expected_fields = (
            {FIELDS[kind]}
            if kind in FIELDS
            else ({"governing_scope"} if kind == "dispatch_policy_frozen" else set())
        )
        _require(
            {key for key in payload if key.startswith("governing_")} <= expected_fields,
            "unexpected governing field",
        )
        validate_governing_delivery_payload(kind, payload)
        if kind == "dispatch_policy_frozen":
            pid = payload["policy_id"]
            _require(
                record.get("entity_id") == pid and pid not in policies,
                "policy identity or duplicate",
            )
            policies[pid] = deepcopy(payload)
            if payload["contract_version"] == "dispatch.v2":
                scope = payload["governing_scope"]
                _require(scope["store_id"] == store_id, "store mismatch")
                profile = payload["runtime_profile_revision"]
                _require(
                    profile["adapter"] == scope["adapter_authority"]["runtime_adapter_id"]
                    and profile["resumable"] is False
                    and profile["permission_mode"] == "read-only"
                    and profile["repository_scope"] == "project",
                    "ineligible frozen profile",
                )
                _require(
                    _utc(scope["freeze_check_point_utc"]) <= _utc(payload["frozen_utc"]),
                    "freeze time order",
                )
                _require(scope["freeze_snapshot"]["event_seq"] < seq, "future freeze snapshot")
                _require(
                    scope["adapter_authority"]["runtime_profile_digest"]
                    == payload["runtime_profile_revision"]["digest"],
                    "adapter/profile authority mismatch",
                )
            continue
        run_id = payload.get("run_id")
        if kind == "dispatch_run_planned":
            run_id = payload["run_id"]
            _require(
                record.get("entity_id") == run_id and run_id not in runs,
                "run identity or duplicate",
            )
            policy_id = payload.get("policy_id")
            policy = policies.get(policy_id) if policy_id is not None else None
            _require(
                not payload.get("policy_id") or policy is not None, "planned policy unavailable"
            )
            v2 = policy is not None and policy["contract_version"] == "dispatch.v2"
            _require(("governing_host" in payload) == v2, "host version fence")
            runs[run_id] = {
                "planned": deepcopy(payload),
                "policy": policy,
                "v2": v2,
                "claim": None,
                "outcome": None,
            }
            if v2 and policy is not None:
                host = payload["governing_host"]
                execution_contract = host.get("execution_contract")
                _require(
                    (payload.get("mail_schema_version") == 6)
                    if execution_contract is not None
                    else "mail_schema_version" not in payload,
                    "execution-contract reader fence",
                )
                _require(
                    payload["policy_digest"] == policy["policy_digest"] == host["policy_digest"],
                    "planned policy echo",
                )
                scope = policy["governing_scope"]
                _require(
                    host["selection_sha256"] == scope["selection_sha256"], "planned selection echo"
                )
                _require(
                    payload["input_message_id"]
                    == policy["request_id"]
                    == host["rendering_inputs"]["request"]["id"],
                    "request identity",
                )
                _require(
                    host["rendering_inputs"]["governing"] == scope["selection"]["entries"],
                    "rendered selection mismatch",
                )
                _require(
                    host["host_prompt_bytes"] <= scope["budgets"]["host_prompt_bytes"],
                    "host budget",
                )
                _require(host["renderer"] == scope["renderer"], "renderer mismatch")
                if execution_contract is not None:
                    profile_capabilities = policy["runtime_profile_revision"][
                        "required_capabilities"
                    ]
                    receipt = payload["capability_receipt"]
                    _require(
                        execution_contract["required_capabilities"]
                        == sorted(profile_capabilities)
                        == sorted(policy["required_capabilities"]),
                        "execution capability set mismatch",
                    )
                    _require(
                        execution_contract["original_capability_receipt_digest"]
                        == payload["effective_capability_evidence_digest"]
                        == receipt["receipt_digest"],
                        "execution receipt mismatch",
                    )
                    _require(
                        receipt["profile_digest"]
                        == policy["runtime_profile_revision"]["digest"]
                        and "observed_version" in receipt,
                        "execution receipt profile/version mismatch",
                    )
                review = host["rendering_inputs"]["review_instructions"]
                if review is not None:
                    _require(
                        review["policy_id"] == policy["policy_id"]
                        and review["policy_digest"] == policy["policy_digest"],
                        "review policy mismatch",
                    )
            continue
        run = runs.get(run_id) if run_id is not None else None
        if kind in {"agent_instance_launch_bound", "agent_instance_launch_released"}:
            if run_id is not None and run and run["v2"]:
                _require(
                    kind == "agent_instance_launch_bound" or bindings.get(run_id) is True,
                    "binding release without binding",
                )
                bindings[run_id] = kind == "agent_instance_launch_bound"
            continue
        if kind in {"dispatch_lease_acquired", "dispatch_lease_released"}:
            _require(record.get("entity_id") == payload["lease_id"], "lease entity mismatch")
        if kind == "dispatch_lease_acquired":
            _require(payload["lease_id"] not in leases, "duplicate lease")
            leases[payload["lease_id"]] = {
                **deepcopy(payload),
                "open": True,
                "release_reason": None,
            }
            if run and run["v2"]:
                _require(
                    payload["input_message_id"] == run["planned"]["input_message_id"]
                    and payload["target_agent"] == run["planned"]["target_agent"],
                    "lease plan mismatch",
                )
                _require(
                    run["outcome"] is None and run["claim"] is None,
                    "lease after boundary or outcome",
                )
                _require(
                    sum(lease["run_id"] == run_id for lease in leases.values()) == 1,
                    "v2 lease reacquisition",
                )
                contract = run["planned"]["governing_host"].get("execution_contract")
                if contract is not None:
                    age = (
                        _utc(run["planned"]["planned_utc"]) - _utc(payload["created_utc"])
                    ).total_seconds()
                    timeout = contract["effective_timeout_seconds"]
                    budget = contract["preparation_budget_seconds"]
                    margin = contract["lease_margin_seconds"]
                    _require(
                        payload["ttl_seconds"] >= timeout + budget + margin
                        and 0 <= age <= budget
                        and payload["ttl_seconds"] - age >= timeout + margin,
                        "execution lease budget",
                    )
            continue
        if kind == "dispatch_lease_released":
            lease = leases.get(payload["lease_id"])
            if not (lease is not None and lease["run_id"] == run_id and lease["open"]):
                raise GoverningDeliveryError("lease release mismatch")
            if run and run["v2"] and run["claim"] is not None:
                _require(run["outcome"] is not None, "lease release before claimed outcome")
            lease["open"] = False
            lease["release_reason"] = payload["reason"]
            continue
        if kind not in FIELDS or kind == "dispatch_run_planned":
            continue
        field = FIELDS[kind]
        _require((field in payload) == bool(run and run["v2"]), "attempt version fence")
        if run_id is None or not run or not run["v2"]:
            continue
        _require(record.get("entity_id") == run_id, "attempt entity mismatch")
        _require(run["outcome"] is None, "event after terminal")
        value = payload[field]
        host = run["planned"]["governing_host"]
        for key in ("policy_digest", "selection_sha256", "host_prompt_sha256"):
            _require(value[key] == host[key], "attempt echo mismatch")
        scope = run["policy"]["governing_scope"]
        run_leases = [lease for lease in leases.values() if lease["run_id"] == run_id]
        lease = run_leases[0] if len(run_leases) == 1 else None
        if kind == "dispatch_run_started":
            _require(run["claim"] is None, "duplicate submission boundary")
            if not (lease is not None and lease["open"] and value["lease_id"] == lease["lease_id"]):
                raise GoverningDeliveryError("claim lease mismatch")
            _require(bindings.get(run_id) is True, "claim binding unavailable")
            _require(
                payload["session_uuid"] == lease["session_uuid"] == run["planned"]["session_uuid"],
                "claim session mismatch",
            )
            _require(
                _utc(payload["started_utc"]) == _utc(value["claimed_utc"]),
                "claim start time mismatch",
            )
            _require(_utc(value["claimed_utc"]) >= _utc(lease["created_utc"]), "claim before lease")
            check = value["claim_check"]
            contract = host.get("execution_contract")
            if contract is None:
                _require(
                    check["capability_expires_utc"]
                    == run["planned"]["capability_receipt"]["valid_until_utc"],
                    "unbound capability expiry",
                )
            else:
                _require(
                    check["execution_contract_revision"] == contract["revision_sha256"]
                    and check["original_receipt_digest"]
                    == contract["original_capability_receipt_digest"],
                    "claim execution-contract mismatch",
                )
                _require(
                    _utc(check["fresh_observed_utc"]) <= _utc(value["claimed_utc"])
                    < _utc(check["effective_capability_expires_utc"])
                    and _utc(check["effective_capability_expires_utc"])
                    <= _utc(run["planned"]["capability_receipt"]["valid_until_utc"]),
                    "claim capability validity",
                )
            _require(
                scope["freeze_snapshot"]["event_seq"] <= check["snapshot_event_seq"] < seq,
                "claim snapshot order",
            )
            age = (
                _utc(value["claimed_utc"]) - _utc(scope["freeze_check_point_utc"])
            ).total_seconds()
            _require(
                0 <= age <= scope["contract_window_seconds"]
                and int(age) == check["contract_age_seconds"],
                "claim age",
            )
            remaining = (
                lease["ttl_seconds"]
                - (_utc(value["claimed_utc"]) - _utc(lease["created_utc"])).total_seconds()
            )
            _require(
                remaining > 0 and int(remaining) == check["lease_remaining_seconds"],
                "claim lease expiry",
            )
            if contract is not None:
                preparation_age = (
                    _utc(value["claimed_utc"]) - _utc(lease["created_utc"])
                ).total_seconds()
                _require(
                    0 <= preparation_age <= contract["preparation_budget_seconds"]
                    and remaining
                    >= contract["effective_timeout_seconds"] + contract["lease_margin_seconds"],
                    "claim lease margin",
                )
            for key in ("adapter_prompt_bytes", "transport_bytes"):
                _require(
                    value["adapter_prepared"][key] <= scope["budgets"][key], "prepared input budget"
                )
            # Only Codex one-shot is admitted: stdin is the exact wrapped prompt.
            prepared = value["adapter_prepared"]
            _require(
                prepared["adapter_prompt_bytes"] == prepared["transport_bytes"]
                and prepared["adapter_prompt_sha256"] == prepared["transport_sha256"],
                "one-shot transport mismatch",
            )
            run["claim"] = deepcopy(value)
        else:
            claim = run["claim"]
            _require(
                (value["phase"] == "after_boundary") == (claim is not None),
                "outcome phase mismatch",
            )
            _require(bindings.get(run_id) is True, "outcome binding unavailable")
            if claim is not None:
                terminal_time = (
                    payload.get("completed_utc")
                    or payload.get("failed_utc")
                    or payload.get("terminated_utc")
                )
                _require(
                    _utc(terminal_time) >= _utc(claim["claimed_utc"]), "outcome before claim time"
                )
                if not (lease is not None and lease["open"]):
                    raise GoverningDeliveryError("outcome after lease release")
                _require(value["claim_id"] == claim["claim_id"], "outcome claim mismatch")
                transport = value["input_transport"]
                if transport != "unknown":
                    prepared = claim["adapter_prepared"]
                    _require(
                        transport["attempted_sha256"] == prepared["transport_sha256"]
                        and transport["attempted_bytes"] == prepared["transport_bytes"],
                        "observed/prepared transport mismatch",
                    )
            elif value["closed_by"] == "refusal":
                if not (
                    lease is not None and not lease["open"] and lease["release_reason"] == "failed"
                ):
                    raise GoverningDeliveryError("refusal requires released exact lease")
            else:
                if not (lease is not None and lease["open"]):
                    raise GoverningDeliveryError("cancel/expiry lease missing")
            if value["closed_by"] == "expiry":
                _require(
                    (_utc(payload["terminated_utc"]) - _utc(lease["created_utc"])).total_seconds()
                    >= lease["ttl_seconds"],
                    "unexpired owner loss",
                )
            run["outcome"] = deepcopy(value)
    return {
        "schema": "agent-mesh.governing-reader-candidate.v1",
        "store_id": store_id,
        "events_checked": count,
        "last_event_seq": previous_seq,
        "bytes_checked": used,
        "runs": {
            key: {
                "host": value["planned"]["governing_host"],
                "claim": value["claim"],
                "outcome": value["outcome"],
            }
            for key, value in runs.items()
            if value["v2"]
        },
    }
