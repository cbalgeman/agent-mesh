"""Canonical, bounded human actions and Attention curation."""

from __future__ import annotations

import hashlib
import re
import sys
import time
import unicodedata
from dataclasses import dataclass
from typing import Any, Mapping

from agent_mesh.core.hashing import canonical_json

HUMAN_ACTION_CONFIG_SCHEMA = "agent-mesh.human-action-config.v1"
HUMAN_ACTION_MAINTENANCE_SCHEMA = "agent-mesh.human-action-maintenance.v2"
HUMAN_ACTION_SCHEMA = "agent-mesh.human-action.v1"
HUMAN_ACTION_SCHEMA_V2 = "agent-mesh.human-action.v2"
HUMAN_ACTION_SCHEMA_V3 = "agent-mesh.human-action.v3"
HUMAN_ACTION_RESPONSE_SCHEMA_V2 = "agent-mesh.human-action-response.v2"
HUMAN_ACTION_RESPONSE_SCHEMA_V3 = "agent-mesh.human-action-response.v3"
HUMAN_ACTION_DELEGATION_SCHEMA = "agent-mesh.human-action-delegation.v1"
HUMAN_ACTION_CONFIG_ENTITY = "human-action-config"
EMPTY_REVISION_SHA256 = "0" * 64
_EVIDENCE_INTAKE_AUTHORITY = object()


def human_action_event_reason(
    kind: str, payload: Mapping[str, Any], projected_reason: str
) -> str:
    """Read the recorded edit reason without changing historical projections."""
    if kind == "human_action_revised":
        reason = payload.get("revision_reason")
        return reason if isinstance(reason, str) and reason.strip() else ""
    return projected_reason


HUMAN_ACTION_EVENT_KINDS = frozenset(
    {
        "human_action_configuration_revised",
        "human_action_created",
        "human_action_revised",
        "human_action_responded",
        "human_action_resolved",
        "human_action_withdrawn",
        "human_action_reopened",
        "human_action_curated",
        "human_action_human_pin_released",
        "human_action_maintain_revised",
        "human_action_maintain_withdrawn",
    }
)
HUMAN_ACTION_KINDS = frozenset(
    {"information", "choice", "review", "action", "approval"}
)
HUMAN_ACTION_STATES = frozenset({"pending", "resolved", "withdrawn"})
ATTENTION_CODES = ("A0", "A1", "A2", "A3", "A4")
ATTENTION_LABELS = {
    "A0": "Immediate",
    "A1": "Unblock active work",
    "A2": "Next review",
    "A3": "Plan ahead",
    "A4": "Deferred",
}
URGENCY_VALUES = frozenset({"blocking_now", "time_sensitive", "routine", "unknown"})
WAKE_POLICIES = frozenset({"off", "active_session_only", "wake_a0_a1", "wake_all"})
CANONICAL_REFERENCE_DOMAINS = frozenset(
    {
        "decision",
        "backlog",
        "request",
        "response",
        "review_assurance",
        "human_action",
        "agent_ruling",
        "handoff",
    }
)
HUMAN_ACTION_BLOCKER_ITEM_SHAPE = (
    '{"blocked_ref":{"kind":"canonical_reference",'
    '"domain":"<decision|backlog|request|response|review_assurance|human_action|agent_ruling|handoff>",'
    '"public_id":"<id>","revision_sha256":"<64 lowercase hex>"},'
    '"reason":"<why this action blocks that record>"}'
)
HUMAN_ACTION_ID_RE = re.compile(r"^HAC-[0-9A-HJKMNP-TV-Z]{26}$")
INSTANCE_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
CHOICE_OPTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DELEGATION_AUTHORITY_EXPANSION_RE = re.compile(
    r"(?:^|\n)\s*(?:grant|override|bypass|ignore|expand)\b.{0,96}"
    r"\b(?:authority|permission|scope|approval|privacy|policy)\b",
    re.IGNORECASE,
)
DELEGATION_CONTROL_COMMAND_RE = re.compile(
    r"(?:agent-mesh\s+decision\s+accept|--human-approvers|human_authority_mode)",
    re.IGNORECASE,
)

MAX_HUMAN_ACTION_PAYLOAD_BYTES = 16 * 1024
MAX_LOCAL_ASSUMPTIONS = 5
MAX_ASSUMPTION_REFS = 8
MAX_EVIDENCE_REFS = 12
MAX_BLOCKERS = 8
MIN_CHOICE_OPTIONS = 2
MAX_CHOICE_OPTIONS = 8
MAX_LOCAL_ASSUMPTION_BYTES = 512
MAX_DELEGATION_INSTRUCTION_BYTES = 2 * 1024
HUMAN_ACTION_DELEGATION_MANDATES = frozenset(
    {
        "prepare_recommendation",
        "investigate",
        "supporting_work",
        "execute_if_permitted",
        "other",
    }
)
HUMAN_ACTION_CURSOR_FIELDS = frozenset(
    {
        "store_id",
        "event_seq",
        "source_log_sha256",
        "tail_event_sha256",
        "selector_sha256",
        "projection_sha256",
        "cursor_sha256",
    }
)


class HumanActionSchemaError(ValueError):
    """Raised when a human-action payload violates its closed schema."""

    def __init__(
        self,
        code: str,
        detail: str,
        *,
        violations: tuple[tuple[str, str], ...] | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.violations = violations or ((code, detail),)
        super().__init__(f"{code}: {detail}")


def _raise_collected_schema_errors(errors: list[HumanActionSchemaError]) -> None:
    """Raise every independent schema violation in deterministic discovery order."""

    violations: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for error in errors:
        for violation in error.violations:
            if violation not in seen:
                seen.add(violation)
                violations.append(violation)
    if not violations:
        return
    if len(violations) == 1:
        code, detail = violations[0]
        raise HumanActionSchemaError(code, detail)
    detail = f"{len(violations)} validation errors:\n" + "\n".join(
        f"- {code}: {message}" for code, message in violations
    )
    raise HumanActionSchemaError(
        "HUMAN_ACTION_PAYLOAD_INVALID",
        detail,
        violations=tuple(violations),
    )


class HumanActionStopLine(RuntimeError):
    """Raised when canonical state does not authorize a human-action transition."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def human_action_contract_capabilities(config: Any = None, *, conn: Any = None) -> dict[str, Any]:
    """Advertise reader support separately from presently admitted writers."""

    status = None
    if config is not None:
        from agent_mesh.core.human_action_writer import human_action_writer_status
        status = human_action_writer_status(config, conn=conn)
    enabled = bool(status and status["effective_enabled"])
    maintenance_status = None
    if config is not None:
        from agent_mesh.core.human_action_maintenance_writer import maintenance_writer_status
        maintenance_status = maintenance_writer_status(config, conn=conn)
    maintenance_enabled = bool(maintenance_status and maintenance_status["effective_enabled"])
    reasons = status["reason_codes"] if status else ["project_context_unavailable"]
    return {
        "read": {
            "configuration": [HUMAN_ACTION_CONFIG_SCHEMA],
            "action": [HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3],
            "response": [HUMAN_ACTION_SCHEMA, HUMAN_ACTION_RESPONSE_SCHEMA_V2, HUMAN_ACTION_RESPONSE_SCHEMA_V3],
            "maintenance": [HUMAN_ACTION_MAINTENANCE_SCHEMA],
        },
        "write": {
            "configuration": [HUMAN_ACTION_CONFIG_SCHEMA],
            "action": [HUMAN_ACTION_SCHEMA] + ([HUMAN_ACTION_SCHEMA_V2] if enabled else []),
            "response": [HUMAN_ACTION_SCHEMA, HUMAN_ACTION_RESPONSE_SCHEMA_V2] + ([HUMAN_ACTION_RESPONSE_SCHEMA_V3] if enabled else []),
            "maintenance": [HUMAN_ACTION_MAINTENANCE_SCHEMA] if maintenance_enabled else [],
        },
        "writer_enabled": enabled,
        "reason": reasons[0] if reasons else None,
        "reason_codes": reasons,
        "maintenance_writer_enabled": maintenance_enabled,
        "maintenance_reason_codes": maintenance_status["reason_codes"] if maintenance_status else ["project_context_unavailable"],
        "evidence_writer_enabled": False,
        "evidence_reason_codes": ["installed_evidence_reader_proof_required"],
    }


def require_human_action_evidence_write_readiness() -> None:
    """Keep evidence-bearing writes off until their separate reader rollout exists.

    There is deliberately no environment, CLI, or existing v2 capability switch.
    Disposable source tests can replace this guard without activating a store.
    """

    raise HumanActionStopLine(
        "HUMAN_ACTION_EVIDENCE_WRITE_DISABLED", "installed_evidence_reader_proof_required"
    )


def require_human_action_write_readiness(kind: str, payload: Mapping[str, Any], config: Any = None) -> None:
    """Keep new shared-log writers off until independent installed-reader proof."""

    schema = payload.get("schema") if isinstance(payload, Mapping) else None
    if kind in {"human_action_created", "human_action_revised"} and schema == HUMAN_ACTION_SCHEMA_V3:
        require_human_action_evidence_write_readiness()
    if kind in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}:
        if config is None:
            raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_WRITE_DISABLED", "project_context_unavailable")
        from agent_mesh.core.human_action_maintenance_writer import (
            maintenance_writer_status, refresh_maintenance_readiness_if_cold,
        )
        refresh_maintenance_readiness_if_cold(config)
        status = maintenance_writer_status(config)
        if not status["effective_enabled"]:
            raise HumanActionStopLine("HUMAN_ACTION_MAINTENANCE_WRITE_DISABLED", ",".join(status["reason_codes"]))
    if (kind in {"human_action_created", "human_action_revised"} and schema == HUMAN_ACTION_SCHEMA_V2) or (
        kind == "human_action_responded" and schema == HUMAN_ACTION_RESPONSE_SCHEMA_V3
    ):
        if config is None:
            raise HumanActionStopLine("HUMAN_ACTION_CONTRACT_WRITE_DISABLED", "project_context_unavailable")
        from agent_mesh.core.human_action_writer import (
            human_action_writer_status, refresh_writer_readiness_if_cold,
        )
        refresh_writer_readiness_if_cold(config)
        status = human_action_writer_status(config)
        if not status["effective_enabled"]:
            raise HumanActionStopLine(
                "HUMAN_ACTION_CONTRACT_WRITE_DISABLED", ",".join(status["reason_codes"])
            )


@dataclass(frozen=True)
class HumanActionWriteResult:
    """Outcome of one idempotent human-action event append."""

    action_id: str
    revision_sha256: str
    event_id: str
    event_seq: int
    created: bool
    committed: bool = True
    derived_available: bool = True


def new_human_action_id() -> str:
    """Mint one sortable public human-action identifier."""

    from agent_mesh.core.ids import new_ulid

    return "HAC-" + new_ulid("hac").partition("_")[2]


def build_human_action_cursor(
    *,
    store_id: str,
    event_seq: int,
    source_log_sha256: str,
    tail_event_sha256: str,
    selector: Mapping[str, Any],
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build the shared deterministic cursor for one bounded action projection."""

    material: dict[str, Any] = {
        "store_id": store_id,
        "event_seq": event_seq,
        "source_log_sha256": source_log_sha256,
        "tail_event_sha256": tail_event_sha256,
        "selector_sha256": hashlib.sha256(canonical_json(selector)).hexdigest(),
        "projection_sha256": hashlib.sha256(canonical_json(items)).hexdigest(),
    }
    material["cursor_sha256"] = hashlib.sha256(canonical_json(material)).hexdigest()
    return material


def validate_human_action_cursor(value: Any) -> dict[str, Any]:
    """Validate an exact action cursor without accepting extra or missing fields."""

    if not isinstance(value, Mapping) or set(value) != HUMAN_ACTION_CURSOR_FIELDS:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CURSOR_INVALID",
            "changed-since cursor must use the exact current cursor fields",
        )
    result = dict(value)
    event_seq = result.get("event_seq")
    if isinstance(event_seq, bool) or not isinstance(event_seq, int) or event_seq < 0:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CURSOR_INVALID",
            "changed-since cursor event_seq is invalid",
        )
    for field in (
        "source_log_sha256",
        "tail_event_sha256",
        "selector_sha256",
        "projection_sha256",
        "cursor_sha256",
    ):
        _sha256_field(result.get(field), field=field)
    _one_line(result.get("store_id"), field="store_id", max_bytes=128)
    material = {key: item for key, item in result.items() if key != "cursor_sha256"}
    expected = hashlib.sha256(canonical_json(material)).hexdigest()
    if result["cursor_sha256"] != expected:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CURSOR_INVALID", "changed-since cursor self-hash is invalid"
        )
    return result


def compare_human_action_cursors(
    prior_value: Any,
    current: Mapping[str, Any],
    *,
    successor_prev_event_hash: str | None,
    has_records: bool,
) -> str:
    """Classify one validated prior cursor against a verified current store."""

    prior = validate_human_action_cursor(prior_value)
    if prior["store_id"] != current["store_id"]:
        return "store_mismatch"
    if prior["selector_sha256"] != current["selector_sha256"]:
        return "selector_changed"
    prior_seq = int(prior["event_seq"])
    current_seq = int(current["event_seq"])
    if prior_seq > current_seq:
        return "rolled_back"
    if prior_seq == current_seq:
        return (
            "unchanged"
            if prior["source_log_sha256"] == current["source_log_sha256"]
            and prior["tail_event_sha256"] == current["tail_event_sha256"]
            else "history_changed"
        )
    if prior_seq == 0:
        return "advanced" if has_records else "history_changed"
    return (
        "advanced"
        if successor_prev_event_hash == prior["tail_event_sha256"]
        else "history_changed"
    )


def human_action_reference_freshness(
    conn: Any, reference: Any
) -> dict[str, str]:
    """Compare one version-bound action reference with the current local projection."""

    if not isinstance(reference, Mapping):
        return {"status": "invalid", "current_revision_sha256": ""}
    if reference.get("kind") == "external_reference":
        return {"status": "version_bound_not_refetched", "current_revision_sha256": ""}
    from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
    from agent_mesh.store.sqlite import resolve_decision

    domain = str(reference.get("domain") or "")
    public_id = str(reference.get("public_id") or "")
    expected = str(reference.get("revision_sha256") or "")
    actual = ""
    if domain == "decision":
        dec_ulid = resolve_decision(conn, public_id)
        row = (
            conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
            if dec_ulid
            else None
        )
        if row is not None:
            actual = decision_revision_sha_from_projection(conn, row)
    elif domain in {"request", "response"}:
        message_kind = "request" if domain == "request" else "response"
        row = conn.execute(
            "SELECT body_sha FROM messages WHERE id=? AND kind=?",
            (public_id, message_kind),
        ).fetchone()
        actual = str(row["body_sha"]) if row is not None else ""
    elif domain == "agent_ruling":
        row = conn.execute(
            "SELECT revision_sha256 FROM agent_rulings WHERE ruling_id=?", (public_id,)
        ).fetchone()
        actual = str(row["revision_sha256"]) if row is not None else ""
    elif domain == "human_action":
        row = conn.execute(
            "SELECT revision_sha256 FROM human_actions WHERE action_id=?", (public_id,)
        ).fetchone()
        actual = str(row["revision_sha256"]) if row is not None else ""
    elif domain == "handoff":
        row = conn.execute(
            "SELECT revision_sha256 FROM handoffs WHERE handoff_id=?", (public_id,)
        ).fetchone()
        actual = str(row["revision_sha256"]) if row is not None else ""
    elif domain in {"backlog", "review_assurance"}:
        if domain == "backlog":
            row = conn.execute(
                "SELECT * FROM backlog_items WHERE id=?", (public_id,)
            ).fetchone()
            projection_domain = "agent-mesh.backlog-projection-ref.v1"
        else:
            row = conn.execute(
                "SELECT * FROM review_assurances WHERE assurance_id=?", (public_id,)
            ).fetchone()
            projection_domain = "agent-mesh.review-assurance-projection-ref.v1"
        if row is not None:
            material = {
                key: row[key]
                for key in row.keys()
                if key not in {"event_seq", "updated_utc"}
            }
            digest = hashlib.sha256()
            digest.update(projection_domain.encode("utf-8"))
            digest.update(b"\0")
            digest.update(canonical_json(material))
            actual = digest.hexdigest()
    else:
        return {"status": "version_bound_unresolved", "current_revision_sha256": ""}
    return {
        "status": "current" if actual == expected else ("changed" if actual else "missing"),
        "current_revision_sha256": actual,
    }


def normalize_human_action_delegation(value: Any) -> dict[str, Any]:
    """Validate a request-local exact delegation binding."""

    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "delegation must be an object"
        )
    _reject_unknown_keys(
        value,
        {
            "schema",
            "action_id",
            "action_revision_sha256",
            "source_ref",
            "store_generation",
            "target_instance_handle",
            "mandate",
            "instructions",
            "configuration_revision_sha256",
            "operation_key",
            "revision_sha256",
            "human_authority_mode",
            "human_authority_revision",
            "human_source",
        },
        code="HUMAN_ACTION_DELEGATION_INVALID",
    )
    if value.get("schema") != HUMAN_ACTION_DELEGATION_SCHEMA:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID",
            f"schema must be {HUMAN_ACTION_DELEGATION_SCHEMA!r}",
        )
    action_id = _one_line(value.get("action_id"), field="action_id", max_bytes=64)
    if not HUMAN_ACTION_ID_RE.fullmatch(action_id):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "action_id is invalid"
        )
    handle = _one_line(
        value.get("target_instance_handle"),
        field="target_instance_handle",
        max_bytes=128,
    )
    if not INSTANCE_HANDLE_RE.fullmatch(handle):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "target instance handle is invalid"
        )
    mandate = str(value.get("mandate") or "")
    if mandate not in HUMAN_ACTION_DELEGATION_MANDATES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", f"unsupported mandate {mandate!r}"
        )
    raw_instructions = value.get("instructions", "")
    if not isinstance(raw_instructions, str):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "instructions must be UTF-8 text"
        )
    try:
        instruction_bytes = raw_instructions.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "instructions must be valid UTF-8"
        ) from exc
    if len(instruction_bytes) > MAX_DELEGATION_INSTRUCTION_BYTES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_TOO_LARGE",
            f"instructions exceed {MAX_DELEGATION_INSTRUCTION_BYTES} UTF-8 bytes",
        )
    instructions = unicodedata.normalize("NFC", raw_instructions).strip()
    if len(instructions.encode("utf-8")) > MAX_DELEGATION_INSTRUCTION_BYTES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_TOO_LARGE",
            f"instructions exceed {MAX_DELEGATION_INSTRUCTION_BYTES} UTF-8 bytes",
        )
    if mandate == "other" and not instructions:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "other requires instructions"
        )
    if DELEGATION_AUTHORITY_EXPANSION_RE.search(
        instructions
    ) or DELEGATION_CONTROL_COMMAND_RE.search(instructions):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_AUTHORITY_EXPANSION",
            "instructions cannot alter scope, permissions, approval, privacy, or policy",
        )
    raw_generation = value.get("store_generation")
    if not isinstance(raw_generation, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID", "store_generation must be an object"
        )
    _reject_unknown_keys(
        raw_generation,
        {"store_id", "event_seq", "tail_event_sha256"},
        code="HUMAN_ACTION_DELEGATION_INVALID",
    )
    raw_event_seq = raw_generation.get("event_seq")
    if (
        isinstance(raw_event_seq, bool)
        or not isinstance(raw_event_seq, int)
        or raw_event_seq < 0
    ):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_INVALID",
            "store_generation.event_seq must be a non-negative integer",
        )
    result: dict[str, Any] = {
        "schema": HUMAN_ACTION_DELEGATION_SCHEMA,
        "action_id": action_id,
        "action_revision_sha256": _sha256_field(
            value.get("action_revision_sha256"), field="action_revision_sha256"
        ),
        "source_ref": _normalize_versioned_ref(value.get("source_ref"), field="source_ref"),
        "store_generation": {
            "store_id": _one_line(
                raw_generation.get("store_id"), field="store_generation.store_id", max_bytes=128
            ),
            "event_seq": raw_event_seq,
            "tail_event_sha256": _sha256_field(
                raw_generation.get("tail_event_sha256"),
                field="store_generation.tail_event_sha256",
            ),
        },
        "target_instance_handle": handle.lower(),
        "mandate": mandate,
        "instructions": instructions,
        "configuration_revision_sha256": _sha256_field(
            value.get("configuration_revision_sha256"),
            field="configuration_revision_sha256",
        ),
        "operation_key": _operation_key(value.get("operation_key")),
    }
    _copy_human_authority(value, result, optional=False)
    revision_material = {
        key: item
        for key, item in result.items()
        if key
        not in {
            "operation_key",
            "human_authority_mode",
            "human_authority_revision",
            "human_source",
        }
    }
    revision = hashlib.sha256(canonical_json(revision_material)).hexdigest()
    supplied = str(value.get("revision_sha256") or "")
    if supplied and supplied != revision:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_DELEGATION_REVISION_MISMATCH", revision
        )
    result["revision_sha256"] = revision
    _check_json_size(
        result,
        maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES,
        code="HUMAN_ACTION_DELEGATION_TOO_LARGE",
    )
    return result


def maintenance_role_eligibility(
    conn: Any, *, actor_instance_id: str, recipient: str,
) -> bool:
    """Current canonical curator role membership; no reader/source authority."""
    import json

    config = conn.execute(
        "SELECT enabled,recipients_json,curators_json FROM human_action_configuration "
        "WHERE singleton_id=1"
    ).fetchone()
    instance = conn.execute(
        "SELECT label,status FROM agent_instances WHERE id=?", (actor_instance_id,)
    ).fetchone()
    if (config is None or not bool(config["enabled"])
            or recipient not in json.loads(str(config["recipients_json"]))
            or instance is None or str(instance["status"]) != "active"):
        return False
    handle = str(instance["label"])
    return any(
        isinstance(item, dict)
        and item.get("instance_handle") == handle
        and recipient in item.get("recipients", [])
        for item in json.loads(str(config["curators_json"]))
    )


def _maintenance_receipt_actor_matches(
    conn: Any, selected: str, actor: str, receipt: Any,
) -> bool:
    """Check a retry against immutable instance identity, even after retirement."""
    if not selected:
        return False
    from agent_mesh.store.sqlite import resolve_agent_instance
    instance = resolve_agent_instance(conn, selected)
    return bool(
        instance is not None
        and str(instance["id"]) == str(receipt["actor_instance_id"] or "")
        and str(instance["participant"]) == actor
    )


def append_human_action_event(
    config: Any,
    *,
    kind: str,
    actor: str,
    payload: Mapping[str, Any],
    action_id: str | None = None,
    _fixture_admission: object | None = None,
    _evidence_intake_authority: object | None = None,
) -> HumanActionWriteResult:
    """Append one human-action event with lock-scoped idempotency."""

    from agent_mesh.core.events import Event, append_event, generate_event_id
    from agent_mesh.core.lock import acquire
    from agent_mesh.core.human_action_writer import (
        requires_writer_capability, writer_event_append_guard,
        _reserve_disposable_writer_fixture_admission,
        _discard_disposable_writer_fixture_reservation,
    )
    from contextlib import nullcontext
    from agent_mesh.store.rebuild import projection_is_current, rebuild_all
    from agent_mesh.store.sqlite import connect, initialize_schema
    from agent_mesh.core.agent_instances import selected_agent_instance

    if kind not in HUMAN_ACTION_EVENT_KINDS:
        raise HumanActionSchemaError("HUMAN_ACTION_EVENT_INVALID", kind)
    maintenance = kind in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}
    if maintenance and payload.get("expected_store_id") != config.store_id:
        raise HumanActionStopLine("HUMAN_ACTION_STORE_MISMATCH", str(payload.get("expected_store_id") or ""))
    selected_instance = selected_agent_instance() if maintenance else ""
    identifier = (
        HUMAN_ACTION_CONFIG_ENTITY
        if kind == "human_action_configuration_revised"
        else (action_id or "")
    )
    operation_key = str(payload.get("operation_key") or "")
    fixture_reservation = (
        _reserve_disposable_writer_fixture_admission(
            config, _fixture_admission, kind=kind, actor=actor,
            action_id=action_id, payload=payload,
        ) if _fixture_admission is not None else None
    )
    readiness_error: HumanActionStopLine | None = None
    if fixture_reservation is None and not maintenance:
        try:
            require_human_action_write_readiness(kind, payload, config)
        except HumanActionStopLine as exc:
            readiness_error = exc
    new_d047 = maintenance
    evidence_write = kind in {"human_action_created", "human_action_revised"} and payload.get("schema") == HUMAN_ACTION_SCHEMA_V3
    if (readiness_error is not None or new_d047) and (requires_writer_capability(kind, payload) or new_d047 or evidence_write) and operation_key:
        # Immutable exact retries are reads, not newly admitted writes. Resolve
        # them from a verified canonical snapshot even after a later disable.
        from agent_mesh.store.read_model import open_read_model
        with open_read_model(config) as snapshot:
            existing = snapshot.conn.execute(
                "SELECT action_id,event_kind,target_revision,actor,actor_instance_id,event_id,event_seq,payload_json "
                "FROM human_action_events WHERE operation_key=?", (operation_key,),
            ).fetchone()
            if existing is not None:
                existing_identifier = str(existing["action_id"])
                if identifier and identifier != existing_identifier:
                    raise HumanActionStopLine("HUMAN_ACTION_OPERATION_CONFLICT", operation_key)
                import json
                stored_payload = json.loads(str(existing["payload_json"]))
                candidate_payload = (
                    _materialize_grouped_response_from_receipt(
                        payload, stored_payload, operation_key=operation_key,
                    )
                    if kind == "human_action_responded"
                    and payload.get("schema") == HUMAN_ACTION_RESPONSE_SCHEMA_V3
                    else payload
                )
                normalized = validate_human_action_event(
                    kind, candidate_payload, action_id=existing_identifier,
                )
                if (str(existing["event_kind"]) == kind
                        and str(existing["actor"]) == actor
                        and (not maintenance or _maintenance_receipt_actor_matches(
                            snapshot.conn, selected_instance, actor, existing))
                        and stored_payload == normalized):
                    return HumanActionWriteResult(
                        action_id=existing_identifier,
                        revision_sha256=str(existing["target_revision"]),
                        event_id=str(existing["event_id"]),
                        event_seq=int(existing["event_seq"]), created=False,
                    )
                raise HumanActionStopLine("HUMAN_ACTION_OPERATION_CONFLICT", operation_key)
    if fixture_reservation is None and maintenance:
        try:
            require_human_action_write_readiness(kind, payload, config)
        except HumanActionStopLine as exc:
            readiness_error = exc
    if readiness_error is not None:
        raise readiness_error
    trace_response = kind == "human_action_responded"
    started_at = time.monotonic() if trace_response else 0.0
    if new_d047:
        from agent_mesh.core.human_action_maintenance_writer import maintenance_writer_append_guard
    writer_context = (
        nullcontext(fixture_reservation) if fixture_reservation is not None
        else writer_event_append_guard(config, kind, payload)
        if requires_writer_capability(kind, payload)
        else maintenance_writer_append_guard(config, kind=kind, actor=actor,
                                            operation_key=operation_key)
        if new_d047 and readiness_error is None else nullcontext(None)
    )
    writer_receipt = writer_context.__enter__()
    try:
        lock_handle = acquire(config.agent_dir / ".mail-lock")
    except BaseException:
        writer_context.__exit__(*sys.exc_info())
        if fixture_reservation is not None:
            _discard_disposable_writer_fixture_reservation(fixture_reservation)
        raise
    lock_acquired_at = time.monotonic() if trace_response else 0.0
    projection_checked_at = 0.0
    projection_rebuilt = False
    last_event_seq = None
    selected_instance_id = ""
    try:
        if not projection_is_current(config):
            rebuild_all(config)
            projection_rebuilt = True
        if trace_response:
            projection_checked_at = time.monotonic()
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            if maintenance:
                from agent_mesh.store.sqlite import resolve_agent_instance
                selected_row = resolve_agent_instance(conn, selected_instance)
                selected_instance_id = str(selected_row["id"]) if selected_row is not None else ""
            existing = conn.execute(
                "SELECT action_id, event_kind, target_revision, actor, actor_instance_id, event_id, event_seq, "
                "payload_json FROM human_action_events WHERE operation_key=?",
                (operation_key,),
            ).fetchone()
            if existing is not None:
                existing_identifier = str(existing["action_id"])
                if identifier and identifier != existing_identifier:
                    raise HumanActionStopLine(
                        "HUMAN_ACTION_OPERATION_CONFLICT", operation_key
                    )
                import json

                stored_payload = json.loads(str(existing["payload_json"]))
                existing_payload = (
                    _materialize_grouped_response_from_receipt(
                        payload, stored_payload, operation_key=operation_key
                    )
                    if kind == "human_action_responded"
                    and payload.get("schema") == HUMAN_ACTION_RESPONSE_SCHEMA_V3
                    else payload
                )
                normalized = validate_human_action_event(
                    kind,
                    existing_payload,
                    action_id=existing_identifier,
                )
                assert normalized is not None

                if (
                    str(existing["event_kind"]) == kind
                    and str(existing["actor"]) == actor
                    and (not maintenance or _maintenance_receipt_actor_matches(
                        conn, selected_instance, actor, existing))
                    and stored_payload == normalized
                ):
                    return HumanActionWriteResult(
                        action_id=existing_identifier,
                        revision_sha256=str(existing["target_revision"]),
                        event_id=str(existing["event_id"]),
                        event_seq=int(existing["event_seq"]),
                        created=False,
                    )
                raise HumanActionStopLine(
                    "HUMAN_ACTION_OPERATION_CONFLICT", operation_key
                )
            if not identifier:
                identifier = new_human_action_id()
            materialized = (
                _materialize_grouped_response(conn, payload, identifier)
                if kind == "human_action_responded"
                and payload.get("schema") == HUMAN_ACTION_RESPONSE_SCHEMA_V3
                else payload
            )
            normalized = validate_human_action_event(
                kind,
                materialized,
                action_id=identifier,
            )
            assert normalized is not None
            thread_id = _event_thread_id(conn, kind, identifier, normalized)
        finally:
            conn.close()
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            actor_instance_id=selected_instance if maintenance else "",
            kind=kind,
            entity_id=identifier,
            thread_id=thread_id,
            payload=normalized,
        )
        try:
            result = append_event(
                config.events_path, event, lock_acquired=True,
                _lock_handle=lock_handle,
                _evidence_intake_authority=_evidence_intake_authority,
                _workbench_ownership_checked=fixture_reservation is not None,
                _writer_guard_receipt=(writer_receipt if requires_writer_capability(kind, payload)
                                       else None),
                _maintenance_writer_guard_receipt=(writer_receipt if new_d047 and readiness_error is None
                                                   else None),
            )
        except Exception as append_error:
            if not maintenance:
                raise
            from agent_mesh.store.read_model import capture_event_snapshot
            try:
                canonical = capture_event_snapshot(
                    config, max_bytes=64 * 1024 * 1024, max_events=250_000,
                    deadline_monotonic=time.monotonic() + 5,
                )
            except (OSError, RuntimeError, ValueError):
                raise HumanActionStopLine(
                    "HUMAN_ACTION_OPERATION_RECONCILIATION_REQUIRED",
                    "Use the same operation key; do not create a second write",
                ) from append_error
            matching = [record for record in canonical.records
                        if record.get("event_id") == event.event_id]
            if len(matching) == 1:
                committed_record = matching[0]
                if (committed_record.get("kind") == kind
                        and committed_record.get("actor") == actor
                        and committed_record.get("entity_id") == identifier
                        and committed_record.get("thread_id") == thread_id
                        and committed_record.get("payload") == normalized
                        and selected_instance_id
                        and committed_record.get("actor_instance_id") == selected_instance_id):
                    last_event_seq = int(committed_record["event_seq"])
                    return HumanActionWriteResult(
                        action_id=identifier, revision_sha256="",
                        event_id=event.event_id, event_seq=last_event_seq,
                        created=True, committed=True, derived_available=False,
                    )
                raise HumanActionStopLine(
                    "HUMAN_ACTION_OPERATION_RECONCILIATION_REQUIRED",
                    "Use the same operation key; committed event identity changed",
                ) from append_error
            if matching:
                raise HumanActionStopLine(
                    "HUMAN_ACTION_OPERATION_RECONCILIATION_REQUIRED",
                    "Use the same operation key; multiple event identities found",
                ) from append_error
            raise
        last_event_seq = result.event.event_seq
        assert last_event_seq is not None
        return HumanActionWriteResult(
            action_id=identifier,
            revision_sha256=str(
                normalized.get("revision_sha256")
                or normalized.get("curation_revision_sha256")
                or normalized.get("expected_revision_sha256")
                or ""
            ),
            event_id=result.event.event_id,
            event_seq=last_event_seq,
            created=True,
        )
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
        writer_context.__exit__(None, None, None)
        if fixture_reservation is not None:
            _discard_disposable_writer_fixture_reservation(fixture_reservation)
        if trace_response:
            finished_at = time.monotonic()
            print(
                "workbench-human-response-append "
                f"lock_wait_ms={(lock_acquired_at - started_at) * 1000:.1f} "
                f"projection_ms={((projection_checked_at or lock_acquired_at) - lock_acquired_at) * 1000:.1f} "
                f"validation_append_ms={(finished_at - (projection_checked_at or lock_acquired_at)) * 1000:.1f} "
                f"projection_rebuilt={projection_rebuilt} "
                f"event_appended={last_event_seq is not None}",
                file=sys.stderr,
            )


def validate_backlog_sourced_action_readiness(payload: Mapping[str, Any]) -> None:
    """Apply D036 to new append admission only; never reinterpret historical asks."""
    source = payload.get("source_ref")
    if not isinstance(source, Mapping) or source.get("kind") != "canonical_reference" or source.get("domain") != "backlog":
        return
    kind = payload.get("kind")
    if kind == "approval":
        raise HumanActionSchemaError(
            "HUMAN_ACTION_NATIVE_DECISION_APPROVAL_REQUIRED",
            "Use the exact decision's native approval surface; a backlog ask cannot grant approval.",
        )
    if kind == "review":
        reviewable_domains = {"decision", "request", "response", "review_assurance", "handoff", "agent_ruling"}
        if not any(isinstance(ref, Mapping) and ref.get("kind") == "canonical_reference"
                   and ref.get("domain") in reviewable_domains
                   for ref in payload.get("evidence_refs", [])):
            raise HumanActionSchemaError(
                "HUMAN_ACTION_REVIEW_ARTIFACT_REQUIRED",
                "A backlog review ask needs an exact revision-bound prepared decision, request, response, review assurance, handoff, or ruling in evidence_refs. Preparation stays with the agent owner until that artifact exists.",
            )


def normalize_human_action_configuration(value: Any) -> dict[str, Any]:
    """Validate one complete, revision-bound human-action configuration."""

    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "configuration must be an object"
        )
    allowed = {
        "schema",
        "expected_revision_sha256",
        "enabled",
        "recipients",
        "curators",
        "wake",
        "operation_key",
        "revision_sha256",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
    }
    _reject_unknown_keys(value, allowed, code="HUMAN_ACTION_CONFIG_INVALID")
    if value.get("schema") != HUMAN_ACTION_CONFIG_SCHEMA:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID",
            f"schema must be {HUMAN_ACTION_CONFIG_SCHEMA!r}",
        )
    expected = str(value.get("expected_revision_sha256") or "")
    if not SHA256_RE.fullmatch(expected):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID",
            "expected_revision_sha256 must be a lowercase SHA-256 digest",
        )
    enabled = value.get("enabled")
    if not isinstance(enabled, bool):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "enabled must be true or false"
        )
    recipients = _unique_text_array(
        value.get("recipients", []),
        field="recipients",
        maximum=32,
        item_bytes=128,
        allow_empty=not enabled,
    )
    raw_curators = value.get("curators", [])
    if not isinstance(raw_curators, list) or len(raw_curators) > 16:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "curators must contain at most 16 items"
        )
    curators = [_normalize_curator(item, recipients) for item in raw_curators]
    curator_handles = [str(item["instance_handle"]) for item in curators]
    if len(curator_handles) != len(set(curator_handles)):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "curator instance handles must be unique"
        )
    curators.sort(key=lambda item: str(item["instance_handle"]).encode("utf-8"))
    wake = _normalize_wake(value.get("wake", {}), curator_count=len(curators))
    operation_key = _operation_key(value.get("operation_key"))
    result: dict[str, Any] = {
        "schema": HUMAN_ACTION_CONFIG_SCHEMA,
        "expected_revision_sha256": expected,
        "enabled": enabled,
        "recipients": sorted(recipients, key=lambda item: item.encode("utf-8")),
        "curators": curators,
        "wake": wake,
        "operation_key": operation_key,
    }
    _copy_human_authority(value, result, optional=False)
    revision = human_action_configuration_revision_sha256(result)
    supplied = str(value.get("revision_sha256") or "")
    if supplied and supplied != revision:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_REVISION_MISMATCH", revision
        )
    result["revision_sha256"] = revision
    _check_json_size(
        result,
        maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES,
        code="HUMAN_ACTION_CONFIG_TOO_LARGE",
    )
    return result


def normalize_human_action_payload(
    value: Any,
    *,
    action_id: str,
    expected_kind: str = "human_action_created",
) -> dict[str, Any]:
    """Validate one complete authored human-action revision."""

    if expected_kind not in {"human_action_created", "human_action_revised"}:
        raise HumanActionSchemaError("HUMAN_ACTION_EVENT_INVALID", expected_kind)
    if isinstance(value, Mapping) and value.get("schema") == HUMAN_ACTION_SCHEMA_V3:
        return _normalize_human_action_payload_v3(value, action_id=action_id, expected_kind=expected_kind)
    if isinstance(value, Mapping) and value.get("schema") == HUMAN_ACTION_SCHEMA_V2:
        return _normalize_human_action_payload_v2(value, action_id=action_id, expected_kind=expected_kind)
    if not HUMAN_ACTION_ID_RE.fullmatch(action_id) or not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", "action identity or payload is invalid"
        )
    allowed = {
        "schema",
        "recipient",
        "kind",
        "reason",
        "ask",
        "recommendation",
        "choice_options",
        "recommended_choice_id",
        "consequence",
        "source_ref",
        "assumption_refs",
        "local_assumptions",
        "evidence_refs",
        "initial_attention",
        "urgency",
        "blockers",
        "configuration_revision_sha256",
        "operation_key",
        "revision_sha256",
        "expected_revision_sha256",
        "revision_reason",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
        "mcp_operation",
        "mcp_request",
    }
    errors: list[HumanActionSchemaError] = []

    def capture(callback, fallback):
        try:
            return callback(), True
        except HumanActionSchemaError as exc:
            errors.append(exc)
            return fallback, False

    capture(
        lambda: _reject_unknown_keys(
            value, allowed, code="HUMAN_ACTION_PAYLOAD_INVALID"
        ),
        None,
    )
    if value.get("schema") != HUMAN_ACTION_SCHEMA:
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_PAYLOAD_INVALID",
                f"schema must be {HUMAN_ACTION_SCHEMA!r}",
            )
        )
    kind = str(value.get("kind") or "")
    if kind not in HUMAN_ACTION_KINDS:
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_PAYLOAD_INVALID",
                "kind must be one of: "
                + ", ".join(sorted(HUMAN_ACTION_KINDS))
                + f"; got {kind!r}",
            )
        )
    source_ref, source_ref_valid = capture(
        lambda: _normalize_versioned_ref(value.get("source_ref"), field="source_ref"),
        {},
    )
    if source_ref_valid and kind == "approval" and not (
        source_ref["kind"] == "canonical_reference"
        and source_ref["domain"] == "decision"
    ):
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_APPROVAL_SOURCE_INVALID",
                "approval actions must bind an exact canonical decision revision",
            )
        )
    blockers, _blockers_valid = capture(
        lambda: _normalize_blockers(value.get("blockers", [])),
        [],
    )
    initial_attention, _attention_valid = capture(
        lambda: _normalize_attention(
            value.get("initial_attention"),
            blockers=blockers,
            optional=True,
            field="initial_attention",
        ),
        None,
    )
    urgency, _urgency_valid = capture(
        lambda: _normalize_urgency(value.get("urgency"), blockers=blockers),
        {"value": "unknown", "reason": ""},
    )
    choice_options_supplied = "choice_options" in value
    if choice_options_supplied and kind != "choice":
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_CHOICE_INVALID",
                "choice_options are available only for choice actions",
            )
        )
    choice_validation_kind = "choice" if choice_options_supplied else kind
    choice_options, choice_options_valid = capture(
        lambda: normalize_human_action_choice_options(
            value.get("choice_options", []), kind=choice_validation_kind
        ),
        [],
    )
    recommended_choice_id = str(value.get("recommended_choice_id") or "")
    recommended_choice_id_valid = True
    if recommended_choice_id:
        recommended_choice_id, recommended_choice_id_valid = capture(
            lambda: _choice_option_id(
                recommended_choice_id, field="recommended_choice_id"
            ),
            "",
        )
        if recommended_choice_id_valid and choice_options_valid and not any(
            option["id"] == recommended_choice_id for option in choice_options
        ):
            errors.append(
                HumanActionSchemaError(
                    "HUMAN_ACTION_CHOICE_INVALID",
                    "recommended_choice_id must reference a typed choice option",
                )
            )
    if kind != "choice" and recommended_choice_id:
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_CHOICE_INVALID",
                "recommended_choice_id is available only for choice actions",
            )
        )
    recommendation_supplied = (
        value.get("recommendation") is not None and value.get("recommendation") != ""
    )
    recommendation = None
    if recommendation_supplied:
        recommendation, _recommendation_valid = capture(
            lambda: _one_line(
                value.get("recommendation"),
                field="recommendation",
                max_bytes=4096,
            ),
            None,
        )
    if choice_options and recommendation_supplied and not recommended_choice_id:
        errors.append(
            HumanActionSchemaError(
                "HUMAN_ACTION_CHOICE_INVALID",
                "typed choice recommendations require recommended_choice_id",
            )
        )

    recipient, _recipient_valid = capture(
        lambda: _one_line(value.get("recipient"), field="recipient", max_bytes=128),
        "",
    )
    reason, _reason_valid = capture(
        lambda: _one_line(value.get("reason"), field="reason", max_bytes=2048),
        "",
    )
    ask, _ask_valid = capture(
        lambda: _one_line(value.get("ask"), field="ask", max_bytes=4096),
        "",
    )
    consequence, _consequence_valid = capture(
        lambda: _one_line(
            value.get("consequence"), field="consequence", max_bytes=4096
        ),
        "",
    )
    assumption_refs, _assumption_refs_valid = capture(
        lambda: _normalize_assumption_refs(value.get("assumption_refs", [])),
        [],
    )
    local_assumptions, _local_assumptions_valid = capture(
        lambda: _unique_text_array(
            value.get("local_assumptions", []),
            field="local_assumptions",
            maximum=MAX_LOCAL_ASSUMPTIONS,
            item_bytes=MAX_LOCAL_ASSUMPTION_BYTES,
            allow_empty=True,
        ),
        [],
    )
    evidence_refs, _evidence_refs_valid = capture(
        lambda: _normalize_reference_array(
            value.get("evidence_refs", []),
            field="evidence_refs",
            maximum=MAX_EVIDENCE_REFS,
        ),
        [],
    )
    configuration_revision, _configuration_revision_valid = capture(
        lambda: _sha256_field(
            value.get("configuration_revision_sha256"),
            field="configuration_revision_sha256",
        ),
        "",
    )
    operation_key, _operation_key_valid = capture(
        lambda: _operation_key(value.get("operation_key")),
        "",
    )
    authority: dict[str, Any] = {}
    capture(lambda: _copy_human_authority(value, authority, optional=True), None)
    expected_revision = ""
    revision_reason = ""
    if expected_kind == "human_action_revised":
        expected_revision, _expected_revision_valid = capture(
            lambda: _sha256_field(
                value.get("expected_revision_sha256"),
                field="expected_revision_sha256",
            ),
            "",
        )
        revision_reason, _revision_reason_valid = capture(
            lambda: _one_line(
                value.get("revision_reason"),
                field="revision_reason",
                max_bytes=1024,
            ),
            "",
        )
    _raise_collected_schema_errors(errors)

    result: dict[str, Any] = {
        "schema": HUMAN_ACTION_SCHEMA,
        "recipient": recipient,
        "kind": kind,
        "reason": reason,
        "ask": ask,
        "consequence": consequence,
        "source_ref": source_ref,
        "assumption_refs": assumption_refs,
        "local_assumptions": local_assumptions,
        "evidence_refs": evidence_refs,
        "blockers": blockers,
        "urgency": urgency,
        "configuration_revision_sha256": configuration_revision,
        "operation_key": operation_key,
    }
    if recommendation is not None:
        result["recommendation"] = recommendation
    if choice_options_supplied:
        result["choice_options"] = choice_options
    if recommended_choice_id:
        result["recommended_choice_id"] = recommended_choice_id
    if initial_attention is not None:
        result["initial_attention"] = initial_attention
    if expected_kind == "human_action_revised":
        result["expected_revision_sha256"] = expected_revision
        result["revision_reason"] = revision_reason
    result.update(authority)
    for metadata_key in ("mcp_operation", "mcp_request"):
        if metadata_key in value:
            if not isinstance(value[metadata_key], Mapping):
                raise HumanActionSchemaError("HUMAN_ACTION_PAYLOAD_INVALID", metadata_key)
            result[metadata_key] = dict(value[metadata_key])
    revision = human_action_revision_sha256(action_id, result)
    supplied = str(value.get("revision_sha256") or "")
    if supplied and supplied != revision:
        raise HumanActionSchemaError("HUMAN_ACTION_REVISION_MISMATCH", revision)
    result["revision_sha256"] = revision
    _check_json_size(
        result,
        maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES,
        code="HUMAN_ACTION_PAYLOAD_TOO_LARGE",
    )
    return result


def _multiline_authored_text(value: Any, *, field: str, max_bytes: int) -> str:
    """Validate v2 text without changing authored line endings or code bytes."""

    if not isinstance(value, str) or not value or not value.strip():
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", f"{field} must be nonempty text")
    if unicodedata.normalize("NFC", value) != value:
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", f"{field} must be NFC text")
    if "\r" in value.replace("\r\n", ""):
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", f"{field} has a lone CR")
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"}
        and character not in {"\r", "\n", "\t"}
        for character in value
    ):
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", f"{field} contains control text")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", f"{field} is not UTF-8") from exc
    if size > max_bytes:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID",
            f"{field} is {size} UTF-8 bytes; maximum is {max_bytes}",
        )
    return value


def normalize_human_action_questions(value: Any) -> list[dict[str, Any]]:
    """Validate one ordered, closed grouped-choice collection."""

    if not isinstance(value, list) or not 2 <= len(value) <= 6:
        raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", "questions must contain 2 to 6 items")
    questions: list[dict[str, Any]] = []
    for index, question in enumerate(value):
        field = f"questions[{index}]"
        if not isinstance(question, Mapping):
            raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", f"{field} must be an object")
        _reject_unknown_keys(question, {"id", "prompt", "options", "recommended_choice_id"}, code="HUMAN_ACTION_QUESTIONS_INVALID")
        question_id = _choice_option_id(question.get("id"), field=f"{field}.id")
        prompt = _one_line(question.get("prompt"), field=f"{field}.prompt", max_bytes=1024)
        options = normalize_human_action_choice_options(question.get("options"), kind="choice")
        if not options:
            raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", f"{field}.options are required")
        result: dict[str, Any] = {"id": question_id, "prompt": prompt, "options": options}
        if "recommended_choice_id" in question:
            recommendation = _choice_option_id(question["recommended_choice_id"], field=f"{field}.recommended_choice_id")
            if recommendation not in {option["id"] for option in options}:
                raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", f"{field}.recommended_choice_id is not an option")
            result["recommended_choice_id"] = recommendation
        questions.append(result)
    if len({question["id"] for question in questions}) != len(questions):
        raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", "question IDs must be unique")
    return questions


def _normalize_human_action_payload_v2(value: Mapping[str, Any], *, action_id: str, expected_kind: str) -> dict[str, Any]:
    if "questions" in value:
        if value.get("kind") != "choice":
            raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", "questions require kind=choice")
        if "choice_options" in value or "recommended_choice_id" in value:
            raise HumanActionSchemaError("HUMAN_ACTION_QUESTIONS_INVALID", "grouped questions cannot mix top-level choices")
    questions = normalize_human_action_questions(value["questions"]) if "questions" in value else None
    fields = {"ask": 4096, "reason": 4096, "consequence": 4096}
    if "recommendation" in value:
        fields["recommendation"] = 4096
    preserved = {field: _multiline_authored_text(value.get(field), field=field, max_bytes=ceiling) for field, ceiling in fields.items()}
    # Reuse v1's stable common-field checks while keeping v1 bytes and validator untouched.
    compatibility = dict(value)
    compatibility.pop("questions", None)
    compatibility.pop("revision_sha256", None)
    compatibility["schema"] = HUMAN_ACTION_SCHEMA
    for field in fields:
        compatibility[field] = "Validated v2 text"
    result = normalize_human_action_payload(compatibility, action_id=action_id, expected_kind=expected_kind)
    result["schema"] = HUMAN_ACTION_SCHEMA_V2
    result.update(preserved)
    if questions is not None:
        result["questions"] = questions
    result["revision_sha256"] = human_action_revision_sha256(action_id, result)
    supplied = str(value.get("revision_sha256") or "")
    if supplied and supplied != result["revision_sha256"]:
        raise HumanActionSchemaError("HUMAN_ACTION_REVISION_MISMATCH", str(result["revision_sha256"]))
    _check_json_size(result, maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES, code="HUMAN_ACTION_PAYLOAD_TOO_LARGE")
    return result


def _normalize_human_action_payload_v3(value: Mapping[str, Any], *, action_id: str, expected_kind: str) -> dict[str, Any]:
    """Bind optional private evidence while preserving every historical byte shape."""

    from agent_mesh.core.human_action_evidence import (
        normalize_media_refs, normalize_text_diff_assets, validate_text_diff_ref,
    )

    evidence: dict[str, Any] = {}
    try:
        if "media_refs" in value:
            evidence["media_refs"] = normalize_media_refs(value["media_refs"])
        if "text_diff_ref" in value:
            evidence["text_diff_ref"] = validate_text_diff_ref(value["text_diff_ref"])
        if "text_diff_assets" in value:
            if "text_diff_ref" not in value:
                raise ValueError("text_diff_assets requires text_diff_ref")
            evidence["text_diff_assets"] = normalize_text_diff_assets(value["text_diff_assets"])
    except ValueError as exc:
        raise HumanActionSchemaError("HUMAN_ACTION_EVIDENCE_INVALID", str(exc)) from exc
    if not evidence.get("media_refs") and "text_diff_ref" not in evidence:
        raise HumanActionSchemaError("HUMAN_ACTION_EVIDENCE_INVALID", "v3 requires evidence")
    compatibility = {key: item for key, item in value.items() if key not in evidence}
    compatibility.pop("revision_sha256", None)
    compatibility["schema"] = HUMAN_ACTION_SCHEMA_V2
    result = _normalize_human_action_payload_v2(compatibility, action_id=action_id, expected_kind=expected_kind)
    result["schema"] = HUMAN_ACTION_SCHEMA_V3
    result.update(evidence)
    result["revision_sha256"] = human_action_revision_sha256(action_id, result)
    supplied = str(value.get("revision_sha256") or "")
    if supplied and supplied != result["revision_sha256"]:
        raise HumanActionSchemaError("HUMAN_ACTION_REVISION_MISMATCH", result["revision_sha256"])
    _check_json_size(result, maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES, code="HUMAN_ACTION_PAYLOAD_TOO_LARGE")
    return result


def _choice_option_id(value: Any, *, field: str) -> str:
    option_id = _one_line(value, field=field, max_bytes=64)
    if not CHOICE_OPTION_ID_RE.fullmatch(option_id):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID",
            f"{field} must use letters, digits, period, underscore, or hyphen",
        )
    return option_id


def normalize_human_action_choice_option(
    value: Any, *, field: str = "choice_option"
) -> dict[str, str]:
    """Validate one closed, human-readable typed choice option."""

    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID", f"{field} must be an object"
        )
    errors: list[HumanActionSchemaError] = []

    def capture(callback, fallback):
        try:
            return callback()
        except HumanActionSchemaError as exc:
            errors.append(exc)
            return fallback

    capture(
        lambda: _reject_unknown_keys(
            value,
            {"id", "label", "description"},
            code="HUMAN_ACTION_CHOICE_INVALID",
        ),
        None,
    )
    option_id = capture(
        lambda: _choice_option_id(value.get("id"), field=f"{field}.id"),
        "",
    )
    label = capture(
        lambda: _one_line(
            value.get("label"), field=f"{field}.label", max_bytes=256
        ),
        "",
    )
    description = capture(
        lambda: _one_line(
            value.get("description"),
            field=f"{field}.description",
            max_bytes=2048,
        ),
        "",
    )
    _raise_collected_schema_errors(errors)
    return {
        "id": option_id,
        "label": label,
        "description": description,
    }


def normalize_human_action_choice_options(
    value: Any, *, kind: str
) -> list[dict[str, str]]:
    """Validate the optional bounded option set on a choice action."""

    if not isinstance(value, list):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID", "choice_options must be an array"
        )
    if not value:
        return []
    if kind != "choice":
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID",
            "choice_options are available only for choice actions",
        )
    if not MIN_CHOICE_OPTIONS <= len(value) <= MAX_CHOICE_OPTIONS:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID",
            f"choice_options must contain {MIN_CHOICE_OPTIONS} to {MAX_CHOICE_OPTIONS} options",
        )
    options: list[dict[str, str]] = []
    errors: list[HumanActionSchemaError] = []
    for index, item in enumerate(value):
        try:
            options.append(
                normalize_human_action_choice_option(
                    item, field=f"choice_options[{index}]"
                )
            )
        except HumanActionSchemaError as exc:
            errors.append(exc)
    _raise_collected_schema_errors(errors)
    option_ids = [option["id"] for option in options]
    if len(set(option_ids)) != len(option_ids):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CHOICE_INVALID", "choice option IDs must be unique"
        )
    return options


def normalize_human_action_transition(
    kind: str,
    value: Any,
    *,
    action_id: str,
) -> dict[str, Any]:
    """Validate one lifecycle, response, or curation event."""

    if kind not in HUMAN_ACTION_EVENT_KINDS - {
        "human_action_configuration_revised",
        "human_action_created",
        "human_action_revised",
    }:
        raise HumanActionSchemaError("HUMAN_ACTION_EVENT_INVALID", kind)
    if not HUMAN_ACTION_ID_RE.fullmatch(action_id) or not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", "action identity or payload is invalid"
        )
    if kind == "human_action_responded" and value.get("schema") == HUMAN_ACTION_RESPONSE_SCHEMA_V3:
        return _normalize_grouped_response_v3(value)
    common = {
        "schema",
        "expected_revision_sha256",
        "configuration_revision_sha256",
        "reason",
        "operation_key",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
        "mcp_operation",
        "mcp_request",
    }
    allowed = set(common)
    if kind == "human_action_responded":
        allowed |= {
            "response_origin",
            "response_text",
            "response_ref",
            "selected_choice_id",
            "selected_choice",
        }
    elif kind == "human_action_resolved":
        allowed |= {"resolution_ref"}
    elif kind == "human_action_curated":
        allowed |= {
            "expected_curation_revision_sha256",
            "attention_code",
            "relative_order",
            "curation_revision_sha256",
        }
    _reject_unknown_keys(value, allowed, code="HUMAN_ACTION_PAYLOAD_INVALID")
    schema = value.get("schema")
    permitted_schemas = (
        {HUMAN_ACTION_SCHEMA, HUMAN_ACTION_RESPONSE_SCHEMA_V2}
        if kind == "human_action_responded"
        else {HUMAN_ACTION_SCHEMA}
    )
    if not isinstance(schema, str) or schema not in permitted_schemas:
        expected = (
            f"{HUMAN_ACTION_SCHEMA!r} or {HUMAN_ACTION_RESPONSE_SCHEMA_V2!r}"
            if kind == "human_action_responded"
            else repr(HUMAN_ACTION_SCHEMA)
        )
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", f"schema must be {expected}"
        )
    raw_reason = value.get("reason")
    response_reason_optional = kind == "human_action_responded" and (
        raw_reason is None or raw_reason == ""
    )
    result: dict[str, Any] = {
        "schema": schema,
        "expected_revision_sha256": _sha256_field(
            value.get("expected_revision_sha256"), field="expected_revision_sha256"
        ),
        "configuration_revision_sha256": _sha256_field(
            value.get("configuration_revision_sha256"),
            field="configuration_revision_sha256",
        ),
        "reason": (
            ""
            if response_reason_optional
            else _one_line(value.get("reason"), field="reason", max_bytes=2048)
        ),
        "operation_key": _operation_key(value.get("operation_key")),
    }
    if kind == "human_action_responded":
        origin = str(value.get("response_origin") or "")
        if origin not in {"direct_recipient", "imported_evidence"}:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_RESPONSE_INVALID", "response_origin is invalid"
            )
        result["response_origin"] = origin
        if origin == "direct_recipient":
            result["response_text"] = (
                _multiline_response_text(value.get("response_text"), max_bytes=8192)
                if schema == HUMAN_ACTION_RESPONSE_SCHEMA_V2
                else _one_line(
                    value.get("response_text"), field="response_text", max_bytes=8192
                )
            )
            if value.get("response_ref") is not None:
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_RESPONSE_INVALID",
                    "direct recipient responses do not use response_ref",
                )
            selected_choice_id = str(value.get("selected_choice_id") or "")
            selected_choice = value.get("selected_choice")
            if schema == HUMAN_ACTION_RESPONSE_SCHEMA_V2 and (
                selected_choice_id or selected_choice is not None
            ):
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_CHOICE_RESPONSE_INVALID",
                    "response schema v2 is only for custom direct responses",
                )
            if bool(selected_choice_id) != (selected_choice is not None):
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_CHOICE_RESPONSE_INVALID",
                    "selected_choice_id and selected_choice must be supplied together",
                )
            if selected_choice_id:
                normalized_choice = normalize_human_action_choice_option(
                    selected_choice, field="selected_choice"
                )
                selected_choice_id = _choice_option_id(
                    selected_choice_id, field="selected_choice_id"
                )
                if normalized_choice["id"] != selected_choice_id:
                    raise HumanActionSchemaError(
                        "HUMAN_ACTION_CHOICE_RESPONSE_INVALID",
                        "selected_choice_id must match the exact selected_choice snapshot",
                    )
                result["selected_choice_id"] = selected_choice_id
                result["selected_choice"] = normalized_choice
        else:
            if schema == HUMAN_ACTION_RESPONSE_SCHEMA_V2:
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_RESPONSE_INVALID",
                    "response schema v2 is only for direct recipient responses",
                )
            result["response_ref"] = _normalize_versioned_ref(
                value.get("response_ref"), field="response_ref"
            )
            if value.get("response_text") not in {None, ""}:
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_RESPONSE_INVALID",
                    "imported evidence must not paraphrase the human response",
                )
            if value.get("selected_choice_id") not in {None, ""} or value.get(
                "selected_choice"
            ) is not None:
                raise HumanActionSchemaError(
                    "HUMAN_ACTION_CHOICE_RESPONSE_INVALID",
                    "imported evidence cannot claim a direct typed choice",
                )
    elif kind == "human_action_resolved":
        result["resolution_ref"] = _normalize_versioned_ref(
            value.get("resolution_ref"), field="resolution_ref"
        )
    elif kind == "human_action_curated":
        result["expected_curation_revision_sha256"] = _sha256_field(
            value.get("expected_curation_revision_sha256"),
            field="expected_curation_revision_sha256",
        )
        attention = _normalize_attention(
            {
                "code": value.get("attention_code"),
                "reason": value.get("reason"),
            },
            blockers=[],
            optional=False,
            permit_a1_without_inline_blocker=True,
        )
        assert attention is not None
        result["attention_code"] = attention["code"]
        raw_order = value.get("relative_order", 0)
        if isinstance(raw_order, bool) or not isinstance(raw_order, int) or raw_order < 0:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_CURATION_INVALID",
                "relative_order must be a non-negative integer",
            )
        result["relative_order"] = raw_order
        result["curation_revision_sha256"] = human_action_curation_revision_sha256(
            action_id, result
        )
        supplied = str(value.get("curation_revision_sha256") or "")
        if supplied and supplied != result["curation_revision_sha256"]:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_CURATION_REVISION_MISMATCH",
                str(result["curation_revision_sha256"]),
            )
    _copy_human_authority(value, result, optional=True)
    for metadata_key in ("mcp_operation", "mcp_request"):
        if metadata_key in value:
            if not isinstance(value[metadata_key], Mapping):
                raise HumanActionSchemaError("HUMAN_ACTION_PAYLOAD_INVALID", metadata_key)
            result[metadata_key] = dict(value[metadata_key])
    _check_json_size(
        result,
        maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES,
        code="HUMAN_ACTION_PAYLOAD_TOO_LARGE",
    )
    return result


def _normalize_grouped_response_v3(value: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown_keys(
        value,
        {"schema", "expected_revision_sha256", "configuration_revision_sha256", "reason", "operation_key", "response_origin", "selected_answers", "human_authority_mode", "human_authority_revision", "human_source"},
        code="HUMAN_ACTION_RESPONSE_INVALID",
    )
    if value.get("response_origin") != "direct_recipient":
        raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "v3 requires direct_recipient")
    answers = value.get("selected_answers")
    if not isinstance(answers, list) or not 2 <= len(answers) <= 6:
        raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "selected_answers must contain 2 to 6 items")
    normalized_answers: list[dict[str, Any]] = []
    for index, answer in enumerate(answers):
        if not isinstance(answer, Mapping):
            raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", f"selected_answers[{index}] must be an object")
        _reject_unknown_keys(answer, {"question_id", "selected_choice_id", "selected_option"}, code="HUMAN_ACTION_RESPONSE_INVALID")
        question_id = _choice_option_id(answer.get("question_id"), field=f"selected_answers[{index}].question_id")
        selected_id = _choice_option_id(answer.get("selected_choice_id"), field=f"selected_answers[{index}].selected_choice_id")
        snapshot = normalize_human_action_choice_option(answer.get("selected_option"), field=f"selected_answers[{index}].selected_option")
        if snapshot["id"] != selected_id:
            raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "selected_choice_id differs from snapshot")
        normalized_answers.append({"question_id": question_id, "selected_choice_id": selected_id, "selected_option": snapshot})
    if len({answer["question_id"] for answer in normalized_answers}) != len(normalized_answers):
        raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "question IDs must be unique")
    raw_reason = value.get("reason")
    result: dict[str, Any] = {
        "schema": HUMAN_ACTION_RESPONSE_SCHEMA_V3,
        "expected_revision_sha256": _sha256_field(value.get("expected_revision_sha256"), field="expected_revision_sha256"),
        "configuration_revision_sha256": _sha256_field(value.get("configuration_revision_sha256"), field="configuration_revision_sha256"),
        "reason": "" if raw_reason is None or raw_reason == "" else _one_line(raw_reason, field="reason", max_bytes=2048),
        "operation_key": _operation_key(value.get("operation_key")),
        "response_origin": "direct_recipient",
        "selected_answers": normalized_answers,
    }
    _copy_human_authority(value, result, optional=True)
    _check_json_size(result, maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES, code="HUMAN_ACTION_PAYLOAD_TOO_LARGE")
    return result


def _materialize_grouped_response(conn: Any, value: Mapping[str, Any], action_id: str) -> dict[str, Any]:
    """Derive immutable answer snapshots from the current projection, never client labels."""

    answers = value.get("selected_answers")
    if not isinstance(answers, list) or not 2 <= len(answers) <= 6:
        raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "selected_answers must contain 2 to 6 IDs")
    current = conn.execute("SELECT * FROM human_actions WHERE action_id=?", (action_id,)).fetchone()
    if current is None or current["contract_version"] not in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3} or current["kind"] != "choice":
        raise HumanActionStopLine("HUMAN_ACTION_GROUPED_REVISION_INVALID", action_id)
    if value.get("expected_revision_sha256") != current["revision_sha256"] or value.get("configuration_revision_sha256") != current["configuration_revision"]:
        raise HumanActionStopLine("HUMAN_ACTION_CHOICE_REVISION_STALE", action_id)
    from agent_mesh.store.sqlite import json_loads

    questions = json_loads(current["questions_json"], [])
    if len(answers) != len(questions):
        raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "every question requires one answer")
    snapshots: list[dict[str, Any]] = []
    for answer, question in zip(answers, questions):
        if not isinstance(answer, Mapping) or set(answer) != {"question_id", "selected_choice_id"}:
            raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "client answers must contain IDs only")
        if answer["question_id"] != question["id"]:
            raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "answers must follow every current question exactly once")
        selected_id = _choice_option_id(answer["selected_choice_id"], field="selected_choice_id")
        selected = next((option for option in question["options"] if option["id"] == selected_id), None)
        if selected is None:
            raise HumanActionSchemaError("HUMAN_ACTION_RESPONSE_INVALID", "selected option is not current")
        snapshots.append({"question_id": question["id"], "selected_choice_id": selected_id, "selected_option": selected})
    return {**value, "selected_answers": snapshots}


def _materialize_grouped_response_from_receipt(
    value: Mapping[str, Any], stored: Mapping[str, Any], *, operation_key: str
) -> dict[str, Any]:
    """Reconcile only exact ID-only retries against the immutable prior event."""

    submitted = value.get("selected_answers")
    snapshots = stored.get("selected_answers") if stored.get("schema") == HUMAN_ACTION_RESPONSE_SCHEMA_V3 else None
    if not isinstance(submitted, list) or not isinstance(snapshots, list) or len(submitted) != len(snapshots):
        raise HumanActionStopLine("HUMAN_ACTION_OPERATION_CONFLICT", operation_key)
    for answer, snapshot in zip(submitted, snapshots):
        if not isinstance(answer, Mapping) or set(answer) != {"question_id", "selected_choice_id"}:
            raise HumanActionStopLine("HUMAN_ACTION_OPERATION_CONFLICT", operation_key)
        if answer["question_id"] != snapshot["question_id"] or answer["selected_choice_id"] != snapshot["selected_choice_id"]:
            raise HumanActionStopLine("HUMAN_ACTION_OPERATION_CONFLICT", operation_key)
    return {**value, "selected_answers": snapshots}


def normalize_human_action_maintenance(
    kind: str, value: Any, *, action_id: str,
) -> dict[str, Any]:
    """Validate a closed, identity-bound maintenance request without granting it."""
    if kind not in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}:
        raise HumanActionSchemaError("HUMAN_ACTION_EVENT_INVALID", kind)
    if not HUMAN_ACTION_ID_RE.fullmatch(action_id) or not isinstance(value, Mapping):
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "action identity or payload")
    common = {
        "schema", "mail_schema_version", "operation_key", "expected_store_id", "expected_revision_sha256",
        "expected_curation_revision_sha256", "configuration_revision_sha256", "reason",
    }
    allowed = common | {"mcp_operation", "mcp_request"} | (
        {"changes", "revision_sha256"} if kind == "human_action_maintain_revised" else set()
    )
    _reject_unknown_keys(value, allowed, code="HUMAN_ACTION_MAINTENANCE_INVALID")
    if value.get("schema") != HUMAN_ACTION_MAINTENANCE_SCHEMA:
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "schema")
    if value.get("mail_schema_version") != 9:
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "mail_schema_version")
    from agent_mesh.config import STORE_ID_RE, LEGACY_STORE_ID_RE
    store_id = value.get("expected_store_id")
    if not isinstance(store_id, str) or not (STORE_ID_RE.fullmatch(store_id) or LEGACY_STORE_ID_RE.fullmatch(store_id)):
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "expected_store_id")
    result = {
        "schema": HUMAN_ACTION_MAINTENANCE_SCHEMA,
        "mail_schema_version": 9,
        "operation_key": _operation_key(value.get("operation_key")),
        "expected_store_id": store_id,
        "expected_revision_sha256": _sha256_field(value.get("expected_revision_sha256"), field="expected_revision_sha256"),
        "expected_curation_revision_sha256": _sha256_field(value.get("expected_curation_revision_sha256"), field="expected_curation_revision_sha256"),
        "configuration_revision_sha256": _sha256_field(value.get("configuration_revision_sha256"), field="configuration_revision_sha256"),
        "reason": _one_line(value.get("reason"), field="reason", max_bytes=2048),
    }
    if kind == "human_action_maintain_revised":
        changes = value.get("changes")
        if not isinstance(changes, Mapping) or not changes:
            raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "changes")
        allowed_changes = {"ask", "reason", "consequence", "recommendation"}
        if not set(changes) <= allowed_changes:
            unknown = next(field for field in changes if field not in allowed_changes)
            # Only bounded ASCII identifiers may enter a diagnostic path. Never
            # echo values, arbitrary keys, terminal controls or path syntax.
            path = "changes"
            if isinstance(unknown, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", unknown):
                path += "." + unknown
            raise HumanActionSchemaError(
                "HUMAN_ACTION_MAINTENANCE_INVALID",
                path + ": unsupported maintenance field; "
                "only generated source clarification is permitted; "
                "substantive revisions must go to the original author",
            )
        normalized_changes = {
            field: _multiline_authored_text(text, field=field, max_bytes=4096)
            for field, text in changes.items()
        }
        result["changes"] = normalized_changes
        revision = _domain_sha256(HUMAN_ACTION_MAINTENANCE_SCHEMA, {
            "action_id": action_id, "expected_revision_sha256": result["expected_revision_sha256"],
            "configuration_revision_sha256": result["configuration_revision_sha256"],
            "changes": normalized_changes,
        })
        supplied = value.get("revision_sha256")
        if supplied is not None and supplied != revision:
            raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_REVISION_MISMATCH", revision)
        result["revision_sha256"] = revision
    if ("mcp_operation" in value) != ("mcp_request" in value):
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", "mcp metadata pair")
    for metadata_key in ("mcp_operation", "mcp_request"):
        if metadata_key in value:
            if not isinstance(value[metadata_key], Mapping):
                raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_INVALID", metadata_key)
            result[metadata_key] = dict(value[metadata_key])
    _check_json_size(result, maximum=MAX_HUMAN_ACTION_PAYLOAD_BYTES,
                     code="HUMAN_ACTION_MAINTENANCE_TOO_LARGE")
    return result


def maintenance_clarification_suffix(
    source_ref: Mapping[str, Any], *, action_schema: str | None = None,
) -> str:
    """The only permitted D047 text clarification: immutable source identity."""
    if (not isinstance(source_ref, Mapping)
            or source_ref.get("kind") != "canonical_reference"
            or source_ref.get("domain") not in CANONICAL_REFERENCE_DOMAINS
            or not isinstance(source_ref.get("public_id"), str)
            or not source_ref["public_id"]
            or not isinstance(source_ref.get("revision_sha256"), str)
            or SHA256_RE.fullmatch(source_ref["revision_sha256"]) is None):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_MAINTENANCE_SEMANTIC_SCOPE", "canonical source required"
        )
    if action_schema not in {None, HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2}:
        raise HumanActionSchemaError("HUMAN_ACTION_MAINTENANCE_SEMANTIC_SCOPE", "action schema")
    separator = "\n\n" if action_schema == HUMAN_ACTION_SCHEMA_V2 else " "
    return (separator + "[Source binding unchanged: "
            f"{source_ref['domain']}:{source_ref['public_id']}@{source_ref['revision_sha256']}]")


def validate_human_action_event(
    kind: str,
    payload: Any,
    *,
    action_id: str,
) -> dict[str, Any] | None:
    """Return the canonical payload for a human-action event, if applicable."""

    if kind not in HUMAN_ACTION_EVENT_KINDS:
        return None
    schema = payload.get("schema") if isinstance(payload, Mapping) else None
    if isinstance(schema, str) and schema.startswith("agent-mesh.human-action") and schema not in {
        HUMAN_ACTION_CONFIG_SCHEMA,
        HUMAN_ACTION_MAINTENANCE_SCHEMA, HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3,
        HUMAN_ACTION_RESPONSE_SCHEMA_V2, HUMAN_ACTION_RESPONSE_SCHEMA_V3,
    }:
        raise HumanActionSchemaError("unsupported_contract_version", schema)
    if kind == "human_action_configuration_revised":
        if action_id != HUMAN_ACTION_CONFIG_ENTITY:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_CONFIG_ENTITY_INVALID", action_id
            )
        return normalize_human_action_configuration(payload)
    if kind in {"human_action_created", "human_action_revised"}:
        return normalize_human_action_payload(
            payload,
            action_id=action_id,
            expected_kind=kind,
        )
    if kind in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}:
        return normalize_human_action_maintenance(kind, payload, action_id=action_id)
    return normalize_human_action_transition(kind, payload, action_id=action_id)


def human_action_configuration_revision_sha256(payload: Mapping[str, Any]) -> str:
    """Return the immutable identity for a complete effective configuration."""

    material = {
        key: value
        for key, value in payload.items()
        if key
        not in {
            "expected_revision_sha256",
            "operation_key",
            "revision_sha256",
            "human_authority_mode",
            "human_authority_revision",
            "human_source",
        }
    }
    return _domain_sha256(str(payload["schema"]), material)


def human_action_revision_sha256(action_id: str, payload: Mapping[str, Any]) -> str:
    """Return the immutable version identity for one authored action revision."""

    material = {
        key: value
        for key, value in payload.items()
        if key
        not in {
            "expected_revision_sha256",
            "operation_key",
            "revision_sha256",
            "revision_reason",
            "human_authority_mode",
            "human_authority_revision",
            "human_source",
            "mcp_operation",
            "mcp_request",
        }
    }
    return _domain_sha256(
        payload["schema"] if payload.get("schema") in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3} else HUMAN_ACTION_SCHEMA,
        {"action_id": action_id, "content": material},
    )


def human_action_curation_revision_sha256(
    action_id: str, payload: Mapping[str, Any]
) -> str:
    """Return the immutable version identity for one Attention placement."""

    material = {
        "action_id": action_id,
        "action_revision_sha256": payload.get("expected_revision_sha256"),
        "attention_code": payload.get("attention_code"),
        "relative_order": payload.get("relative_order"),
        "reason": payload.get("reason"),
        "configuration_revision_sha256": payload.get(
            "configuration_revision_sha256"
        ),
    }
    return _domain_sha256("agent-mesh.human-action-curation.v1", material)


def _event_thread_id(conn: Any, kind: str, identifier: str, payload: Mapping[str, Any]) -> str:
    if kind == "human_action_configuration_revised":
        return HUMAN_ACTION_CONFIG_ENTITY
    if kind in {"human_action_maintain_revised", "human_action_maintain_withdrawn"}:
        return identifier
    if kind in {"human_action_created", "human_action_revised"}:
        source = payload["source_ref"]
        return str(source.get("public_id") or identifier)
    row = conn.execute(
        "SELECT source_ref_json FROM human_actions WHERE action_id=?", (identifier,)
    ).fetchone()
    if row is None:
        raise HumanActionStopLine("HUMAN_ACTION_UNKNOWN", identifier)
    import json

    source = json.loads(str(row["source_ref_json"]))
    return str(source.get("public_id") or identifier)


def _normalize_curator(value: Any, configured_recipients: list[str]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "each curator must be an object"
        )
    _reject_unknown_keys(
        value,
        {"instance_handle", "recipients"},
        code="HUMAN_ACTION_CONFIG_INVALID",
    )
    handle = _one_line(
        value.get("instance_handle"), field="instance_handle", max_bytes=128
    )
    if not INSTANCE_HANDLE_RE.fullmatch(handle):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "curator instance handle is invalid"
        )
    recipients = _unique_text_array(
        value.get("recipients", []),
        field="curator.recipients",
        maximum=32,
        item_bytes=128,
        allow_empty=False,
    )
    if not set(recipients).issubset(configured_recipients):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID",
            "curator recipients must be configured human-action recipients",
        )
    return {
        "instance_handle": handle,
        "recipients": sorted(recipients, key=lambda item: item.encode("utf-8")),
    }


def _normalize_wake(value: Any, *, curator_count: int) -> dict[str, Any]:
    if value is None or value == {}:
        value = {"policy": "off", "budget": {}}
    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "wake must be an object"
        )
    _reject_unknown_keys(value, {"policy", "budget"}, code="HUMAN_ACTION_CONFIG_INVALID")
    policy = str(value.get("policy") or "off")
    if policy not in WAKE_POLICIES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", f"unsupported wake policy {policy!r}"
        )
    raw_budget = value.get("budget", {})
    if not isinstance(raw_budget, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID", "wake.budget must be an object"
        )
    _reject_unknown_keys(
        raw_budget,
        {
            "max_requests",
            "interval_seconds",
            "minimum_cooldown_seconds",
            "max_items_per_delivery",
            "measured_spend_ceiling",
            "spend_currency",
        },
        code="HUMAN_ACTION_CONFIG_INVALID",
    )
    budget: dict[str, Any] = {}
    for field, default, minimum, maximum in (
        ("max_requests", 0, 0, 10_000),
        ("interval_seconds", 3600, 60, 31_536_000),
        ("minimum_cooldown_seconds", 300, 0, 31_536_000),
        ("max_items_per_delivery", 1, 1, 20),
    ):
        raw = raw_budget.get(field, default)
        if isinstance(raw, bool) or not isinstance(raw, int) or not minimum <= raw <= maximum:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_CONFIG_INVALID",
                f"wake.budget.{field} must be from {minimum} to {maximum}",
            )
        budget[field] = raw
    if "measured_spend_ceiling" in raw_budget:
        raw_spend = raw_budget["measured_spend_ceiling"]
        if isinstance(raw_spend, bool) or not isinstance(raw_spend, (int, float)) or raw_spend < 0:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_CONFIG_INVALID",
                "wake.budget.measured_spend_ceiling must be non-negative",
            )
        currency = _one_line(
            raw_budget.get("spend_currency"), field="spend_currency", max_bytes=16
        ).upper()
        budget["measured_spend_ceiling"] = raw_spend
        budget["spend_currency"] = currency
    elif "spend_currency" in raw_budget:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID",
            "spend_currency requires measured_spend_ceiling",
        )
    if policy != "off" and (not curator_count or budget["max_requests"] == 0):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_CONFIG_INVALID",
            "wake-capable policy requires a curator and a positive request budget",
        )
    return {"policy": policy, "budget": budget}


def _normalize_attention(
    value: Any,
    *,
    blockers: list[dict[str, Any]],
    optional: bool,
    permit_a1_without_inline_blocker: bool = False,
    field: str = "attention",
) -> dict[str, str] | None:
    if value is None and optional:
        return None
    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_ATTENTION_INVALID",
            f'{field} must be an object shaped as {{"code":"A0-A4","reason":"..."}}',
        )
    _reject_unknown_keys(value, {"code", "reason"}, code="HUMAN_ACTION_ATTENTION_INVALID")
    code = str(value.get("code") or "")
    if code not in ATTENTION_CODES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_ATTENTION_INVALID",
            f"{field}.code must be one of: {', '.join(ATTENTION_CODES)}; got {code!r}",
        )
    reason = _one_line(value.get("reason"), field=f"{field}.reason", max_bytes=1024)
    if code == "A1" and not blockers and not permit_a1_without_inline_blocker:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_ATTENTION_INVALID",
            f'{field}.code="A1" requires at least one validated blockers[] item; '
            f"accepted item shape: {HUMAN_ACTION_BLOCKER_ITEM_SHAPE}",
        )
    return {"code": code, "reason": reason}


def _normalize_urgency(value: Any, *, blockers: list[dict[str, Any]]) -> dict[str, str]:
    if value is None or value == {}:
        return {"value": "unknown", "reason": ""}
    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_URGENCY_INVALID",
            'urgency must be an object shaped as {"value":"blocking_now|time_sensitive|routine|unknown","reason":"..."}',
        )
    _reject_unknown_keys(value, {"value", "reason"}, code="HUMAN_ACTION_URGENCY_INVALID")
    urgency = str(value.get("value") or "")
    if urgency not in URGENCY_VALUES:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_URGENCY_INVALID",
            "urgency.value must be one of: "
            + ", ".join(sorted(URGENCY_VALUES))
            + f"; got {urgency!r}",
        )
    reason = ""
    if value.get("reason") not in {None, ""}:
        reason = _one_line(value.get("reason"), field="urgency.reason", max_bytes=1024)
    if urgency != "unknown" and not reason:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_URGENCY_INVALID",
            f'urgency.reason must be non-empty when urgency.value="{urgency}"',
        )
    if urgency == "blocking_now" and not blockers:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_URGENCY_INVALID",
            'urgency.value="blocking_now" requires at least one validated blockers[] '
            f"item; accepted item shape: {HUMAN_ACTION_BLOCKER_ITEM_SHAPE}",
        )
    return {"value": urgency, "reason": reason}


def _normalize_blockers(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_BLOCKER_INVALID",
            f"blockers must be an array of at most {MAX_BLOCKERS} items; "
            f"accepted item shape: {HUMAN_ACTION_BLOCKER_ITEM_SHAPE}",
        )
    if len(value) > MAX_BLOCKERS:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_BLOCKER_INVALID",
            f"blockers must contain at most {MAX_BLOCKERS} items; got {len(value)}",
        )
    result: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise HumanActionSchemaError(
                "HUMAN_ACTION_BLOCKER_INVALID",
                f"blockers[{index}] must match: {HUMAN_ACTION_BLOCKER_ITEM_SHAPE}",
            )
        _reject_unknown_keys(
            item, {"blocked_ref", "reason"}, code="HUMAN_ACTION_BLOCKER_INVALID"
        )
        result.append(
            {
                "blocked_ref": _normalize_versioned_ref(
                    item.get("blocked_ref"), field=f"blockers[{index}].blocked_ref"
                ),
                "reason": _one_line(
                    item.get("reason"), field=f"blockers[{index}].reason", max_bytes=1024
                ),
            }
        )
    keys = [canonical_json(item) for item in result]
    if len(keys) != len(set(keys)):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_BLOCKER_INVALID", "blockers must be unique"
        )
    return [item for _key, item in sorted(zip(keys, result), key=lambda pair: pair[0])]


def _normalize_assumption_refs(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) > MAX_ASSUMPTION_REFS:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_ASSUMPTION_REF_INVALID",
            f"assumption_refs must contain at most {MAX_ASSUMPTION_REFS} items",
        )
    result: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise HumanActionSchemaError(
                "HUMAN_ACTION_ASSUMPTION_REF_INVALID", "each reference must be an object"
            )
        _reject_unknown_keys(
            item,
            {"decision_id", "revision_sha256", "assumption_id"},
            code="HUMAN_ACTION_ASSUMPTION_REF_INVALID",
        )
        result.append(
            {
                "decision_id": _one_line(
                    item.get("decision_id"), field="decision_id", max_bytes=160
                ),
                "revision_sha256": _sha256_field(
                    item.get("revision_sha256"), field="revision_sha256"
                ),
                "assumption_id": _one_line(
                    item.get("assumption_id"), field="assumption_id", max_bytes=128
                ),
            }
        )
    keys = [canonical_json(item) for item in result]
    if len(keys) != len(set(keys)):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_ASSUMPTION_REF_INVALID", "assumption_refs must be unique"
        )
    return [item for _key, item in sorted(zip(keys, result), key=lambda pair: pair[0])]


def _normalize_reference_array(value: Any, *, field: str, maximum: int) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_REFERENCE_INVALID",
            f"{field} must be an array of at most {maximum} typed reference objects",
        )
    if len(value) > maximum:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_REFERENCE_INVALID",
            f"{field} must contain at most {maximum} items; got {len(value)}",
        )
    result = [
        _normalize_versioned_ref(item, field=f"{field}[{index}]")
        for index, item in enumerate(value)
    ]
    keys = [canonical_json(item) for item in result]
    if len(keys) != len(set(keys)):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_REFERENCE_INVALID", f"{field} must be unique"
        )
    return [item for _key, item in sorted(zip(keys, result), key=lambda pair: pair[0])]


def _normalize_versioned_ref(value: Any, *, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_REFERENCE_INVALID",
            f"{field} must be a canonical_reference or external_reference object",
        )
    kind = str(value.get("kind") or "")
    if kind == "canonical_reference":
        _reject_unknown_keys(
            value,
            {"kind", "domain", "public_id", "revision_sha256"},
            code="HUMAN_ACTION_REFERENCE_INVALID",
        )
        domain = str(value.get("domain") or "")
        if domain not in CANONICAL_REFERENCE_DOMAINS:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_REFERENCE_INVALID",
                f"{field}.domain must be one of: "
                + ", ".join(sorted(CANONICAL_REFERENCE_DOMAINS))
                + f"; got {domain!r}",
            )
        return {
            "kind": kind,
            "domain": domain,
            "public_id": _one_line(
                value.get("public_id"), field=f"{field}.public_id", max_bytes=160
            ),
            "revision_sha256": _sha256_field(
                value.get("revision_sha256"), field=f"{field}.revision_sha256"
            ),
        }
    if kind == "external_reference":
        _reject_unknown_keys(
            value,
            {"kind", "locator", "revision_sha256"},
            code="HUMAN_ACTION_REFERENCE_INVALID",
        )
        locator = _one_line(
            value.get("locator"), field=f"{field}.locator", max_bytes=2048
        )
        if "?" in locator:
            raise HumanActionSchemaError(
                "HUMAN_ACTION_REFERENCE_INVALID",
                f"{field}.locator must not contain a URL query string",
            )
        return {
            "kind": kind,
            "locator": locator,
            "revision_sha256": _sha256_field(
                value.get("revision_sha256"), field=f"{field}.revision_sha256"
            ),
        }
    raise HumanActionSchemaError(
        "HUMAN_ACTION_REFERENCE_INVALID",
        f"{field}.kind must be canonical_reference or external_reference; got {kind!r}",
    )


def _copy_human_authority(
    source: Mapping[str, Any], target: dict[str, Any], *, optional: bool
) -> None:
    fields = (
        source.get("human_authority_mode"),
        source.get("human_authority_revision"),
        source.get("human_source"),
    )
    if all(value in {None, ""} for value in fields) and optional:
        return
    mode, revision, human_source = (str(value or "") for value in fields)
    if mode not in {
        "legacy_participants",
        "explicit_human_approvers",
        "human_action_recipients",
    }:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_HUMAN_AUTHORITY_INVALID", "human_authority_mode is invalid"
        )
    if not SHA256_RE.fullmatch(revision):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_HUMAN_AUTHORITY_INVALID",
            "human_authority_revision is invalid",
        )
    if human_source not in {"workbench", "interactive_cli"}:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_HUMAN_AUTHORITY_INVALID", "human_source is invalid"
        )
    target.update(
        {
            "human_authority_mode": mode,
            "human_authority_revision": revision,
            "human_source": human_source,
        }
    )


def _unique_text_array(
    value: Any,
    *,
    field: str,
    maximum: int,
    item_bytes: int,
    allow_empty: bool,
) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum or (not allow_empty and not value):
        qualifier = "one to" if not allow_empty else "at most"
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID",
            f"{field} must contain {qualifier} {maximum} items",
        )
    result = [
        _one_line(item, field=f"{field}[{index}]", max_bytes=item_bytes)
        for index, item in enumerate(value)
    ]
    if len(result) != len(set(result)):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", f"{field} must not contain duplicates"
        )
    return result


def _operation_key(value: Any) -> str:
    result = _one_line(value, field="operation_key", max_bytes=128)
    if not OPERATION_KEY_RE.fullmatch(result):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", "operation_key has an invalid format"
        )
    return result


def _sha256_field(value: Any, *, field: str) -> str:
    result = str(value or "")
    if not SHA256_RE.fullmatch(result):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_PAYLOAD_INVALID", f"{field} must be a lowercase SHA-256 digest"
        )
    return result


def _one_line(value: Any, *, field: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID", f"{field} must be text"
        )
    normalized = unicodedata.normalize("NFC", value)
    if normalized != value or not normalized or normalized != normalized.strip():
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID",
            f"{field} must be non-empty NFC text without surrounding whitespace",
        )
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"}
        for character in normalized
    ):
        detail = f"{field} must not contain control text"
        if field == "response_text" and any(char in normalized for char in "\r\n\u2028\u2029"):
            detail = (
                "response_text must be one paragraph; replace line breaks with spaces "
                "or semicolons, keeping each URL unchanged"
            )
        raise HumanActionSchemaError("HUMAN_ACTION_TEXT_INVALID", detail)
    if len(normalized.encode("utf-8")) > max_bytes:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID", f"{field} exceeds {max_bytes} UTF-8 bytes"
        )
    return normalized


def human_action_response_schema(response_text: str) -> str:
    """Select the narrowest response schema capable of preserving exact text."""

    return (
        HUMAN_ACTION_RESPONSE_SCHEMA_V2
        if "\n" in response_text or "\r" in response_text
        else HUMAN_ACTION_SCHEMA
    )


def _multiline_response_text(value: Any, *, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID", "response_text must be text"
        )
    normalized = unicodedata.normalize("NFC", value)
    if normalized != value or not normalized or normalized != normalized.strip():
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID",
            "response_text must be non-empty NFC text without surrounding whitespace",
        )
    without_crlf = normalized.replace("\r\n", "")
    if "\r" in without_crlf:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID",
            "response_text may contain LF or CRLF line breaks, but not a lone CR",
        )
    if "\n" not in normalized:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID",
            "response schema v2 requires an LF or CRLF line break",
        )
    if any(
        unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"}
        and character not in {"\r", "\n"}
        for character in normalized
    ):
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID", "response_text must not contain control text"
        )
    if len(normalized.encode("utf-8")) > max_bytes:
        raise HumanActionSchemaError(
            "HUMAN_ACTION_TEXT_INVALID", f"response_text exceeds {max_bytes} UTF-8 bytes"
        )
    return normalized


def _reject_unknown_keys(value: Mapping[str, Any], allowed: set[str], *, code: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise HumanActionSchemaError(code, f"unknown fields: {', '.join(unknown)}")


def _check_json_size(value: Mapping[str, Any], *, maximum: int, code: str) -> None:
    size = len(canonical_json(dict(value)))
    if size > maximum:
        raise HumanActionSchemaError(code, f"payload is {size} bytes; maximum is {maximum}")


def _domain_sha256(domain: str, value: Mapping[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(domain.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(dict(value)))
    return digest.hexdigest()
