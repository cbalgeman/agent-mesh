"""Bounded immutable handoff packets for provider-neutral work resume."""

from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from agent_mesh.core.hashing import canonical_json

HANDOFF_SCHEMA = "agent-mesh.handoff.v1"
HANDOFF_EVENT_KINDS = frozenset({"handoff_written"})
HANDOFF_ID_RE = re.compile(r"^HOF-[0-9A-HJKMNP-TV-Z]{26}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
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
MAX_HANDOFF_PAYLOAD_BYTES = 32 * 1024
MAX_HANDOFF_RENDER_BYTES = 12_000
MAX_HANDOFF_REFS = 24
MAX_HANDOFF_COMPLETED = 12
MAX_HANDOFF_LIST_ITEMS = 12
MAX_HANDOFF_ITEM_BYTES = 1024
MAX_HANDOFF_ARTIFACT_BYTES = 64 * 1024 * 1024
HANDOFF_ARTIFACT_READ_SECONDS = 5.0
HANDOFF_BASE_CONTENT_FIELDS = frozenset(
    {
        "schema",
        "lane",
        "objective",
        "verified_completed_summary",
        "verified_completed",
        "stop_line",
        "open_questions",
        "next_safe_action",
        "refs",
        "assumptions",
        "risks",
        "unverified_notes",
        "supersedes",
        "git_snapshot_sha256",
        "operation_key",
    }
)
HANDOFF_CONTEXT_FIELDS = frozenset(
    {
        "user_steering",
        "acceptance_criteria",
        "constraints",
        "next_work",
        "save_intent_sha256",
    }
)
HANDOFF_CONTENT_FIELDS = HANDOFF_BASE_CONTENT_FIELDS | HANDOFF_CONTEXT_FIELDS | {
    "mcp_operation", "mcp_request"
}


class HandoffSchemaError(ValueError):
    """Raised when a handoff payload violates its closed contract."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class HandoffStopLine(RuntimeError):
    """Raised when current canonical state does not admit a handoff."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class HandoffWriteResult:
    handoff_id: str
    revision_sha256: str
    event_id: str
    created: bool


def new_handoff_id() -> str:
    """Mint one sortable public handoff identifier."""

    from agent_mesh.core.ids import new_ulid

    return "HOF-" + new_ulid("hof").partition("_")[2]


def normalize_handoff_content(value: Any, *, handoff_id: str) -> dict[str, Any]:
    """Normalize authored handoff content before store-generation binding."""

    if not HANDOFF_ID_RE.fullmatch(handoff_id) or not isinstance(value, Mapping):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "handoff identity or payload is invalid")
    _reject_unknown(value, set(HANDOFF_CONTENT_FIELDS))
    if value.get("schema") not in {None, HANDOFF_SCHEMA}:
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", f"schema must be {HANDOFF_SCHEMA!r}")
    refs = _reference_array(
        value.get("refs"),
        field="refs",
        maximum=MAX_HANDOFF_REFS,
        minimum=0 if "next_work" in value else 1,
    )
    completed_raw = value.get("verified_completed", [])
    if not isinstance(completed_raw, list) or len(completed_raw) > MAX_HANDOFF_COMPLETED:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            f"verified_completed must contain at most {MAX_HANDOFF_COMPLETED} claims",
        )
    completed: list[dict[str, Any]] = []
    for index, item in enumerate(completed_raw):
        if not isinstance(item, Mapping):
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID", f"verified_completed[{index}] must be an object"
            )
        if set(item) != {"summary", "evidence_refs"}:
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                f"verified_completed[{index}] requires only summary and evidence_refs",
            )
        evidence = _reference_array(
            item.get("evidence_refs"),
            field=f"verified_completed[{index}].evidence_refs",
            maximum=4,
        )
        completed.append(
            {
                "summary": _one_line(
                    item.get("summary"),
                    field=f"verified_completed[{index}].summary",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "evidence_refs": evidence,
            }
        )
    supersedes = str(value.get("supersedes") or "")
    if supersedes and (not HANDOFF_ID_RE.fullmatch(supersedes) or supersedes == handoff_id):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "supersedes must name another handoff")
    git_snapshot = str(value.get("git_snapshot_sha256") or "")
    if git_snapshot and not SHA256_RE.fullmatch(git_snapshot):
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID", "git_snapshot_sha256 must be a SHA-256 digest"
        )
    operation_key = _one_line(value.get("operation_key"), field="operation_key", max_bytes=128)
    if not OPERATION_KEY_RE.fullmatch(operation_key):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "operation_key has an invalid format")
    result: dict[str, Any] = {
        "schema": HANDOFF_SCHEMA,
        "lane": _one_line(value.get("lane"), field="lane", max_bytes=128),
        "objective": _one_line(value.get("objective"), field="objective", max_bytes=2048),
        "verified_completed_summary": _one_line(
            value.get("verified_completed_summary"),
            field="verified_completed_summary",
            max_bytes=2048,
        ),
        "verified_completed": completed,
        "stop_line": _one_line(value.get("stop_line"), field="stop_line", max_bytes=2048),
        "open_questions": _text_array(value.get("open_questions", []), field="open_questions"),
        "next_safe_action": _one_line(
            value.get("next_safe_action"), field="next_safe_action", max_bytes=2048
        ),
        "refs": refs,
        "assumptions": _text_array(value.get("assumptions", []), field="assumptions"),
        "risks": _text_array(value.get("risks", []), field="risks"),
        "unverified_notes": _text_array(
            value.get("unverified_notes", []), field="unverified_notes"
        ),
        "supersedes": supersedes,
        "git_snapshot_sha256": git_snapshot,
        "operation_key": operation_key,
    }
    # These fields extend the v1 payload without changing historical revision
    # material. Their absence must remain observable during replay: adding empty
    # defaults here would change every previously recorded v1 digest.
    for field in ("user_steering", "acceptance_criteria", "constraints"):
        if field in value:
            result[field] = _text_array(value[field], field=field)
    if "next_work" in value:
        result["next_work"] = _next_work_array(value["next_work"])
        if result["next_safe_action"] != result["next_work"][0]["action"]:
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                "next_safe_action must equal next_work[0].action",
            )
    if "save_intent_sha256" in value:
        result["save_intent_sha256"] = _sha256(
            value["save_intent_sha256"], field="save_intent_sha256"
        )
    if "mcp_operation" in value:
        operation = value["mcp_operation"]
        required = {
            "schema", "project_key", "store_id", "domain", "action", "actor",
            "actor_instance_id", "authority_sha256", "operation_key",
            "normalized_input_sha256",
        }
        if (
            not isinstance(operation, Mapping)
            or set(operation) != required
            or any(not isinstance(operation[key], str) or not operation[key] for key in required)
            or operation["schema"] != "agent-mesh.mcp-operation.v1"
            or operation["domain"] != "handoff"
            or operation["action"] != "save"
            or not SHA256_RE.fullmatch(operation["authority_sha256"])
            or not SHA256_RE.fullmatch(operation["normalized_input_sha256"])
        ):
            raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "mcp_operation is invalid")
        result["mcp_operation"] = dict(operation)
    if "mcp_request" in value:
        from agent_mesh.core.mcp_operations import OperationError, normalized_input_digest

        capsule = value["mcp_request"]
        request = capsule.get("input") if isinstance(capsule, Mapping) else None
        if (not isinstance(capsule, Mapping) or set(capsule) != {"schema", "input"}
                or capsule.get("schema") != "agent-mesh.mcp-handoff-request.v1"
                or not isinstance(request, dict)
                or set(request) != {"operation_key", "content", "expected_head", "capture_git"}
                or "mcp_operation" not in result
                or request.get("operation_key") != result["mcp_operation"]["operation_key"]):
            raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "mcp_request is invalid")
        try:
            digest = normalized_input_digest(request)
        except OperationError:
            raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "mcp_request is invalid") from None
        if digest != result["mcp_operation"]["normalized_input_sha256"]:
            raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "mcp_request digest is invalid")
        result["mcp_request"] = dict(capsule)
    elif "mcp_operation" in value:
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "mcp_request is required")
    _check_size(result)
    return result


def bind_handoff_to_store(
    content: Mapping[str, Any],
    *,
    project_key: str,
    store_id: str,
    expected_event_seq: int,
    expected_tail_event_sha256: str,
) -> dict[str, Any]:
    """Add exact project and pre-append store-generation binding."""

    if expected_event_seq < 0 or not SHA256_RE.fullmatch(expected_tail_event_sha256):
        raise HandoffSchemaError("HANDOFF_STORE_BINDING_INVALID", "store generation is invalid")
    result = dict(content)
    result.update(
        {
            "project_key": _one_line(project_key, field="project_key", max_bytes=128),
            "store_id": _one_line(store_id, field="store_id", max_bytes=128),
            "expected_event_seq": expected_event_seq,
            "expected_tail_event_sha256": expected_tail_event_sha256,
        }
    )
    revision_material = {key: item for key, item in result.items() if key != "operation_key"}
    result["revision_sha256"] = hashlib.sha256(canonical_json(revision_material)).hexdigest()
    _check_size(result)
    return result


def validate_handoff_event(kind: str, value: Any, *, handoff_id: str) -> dict[str, Any] | None:
    """Validate a handoff event and return its normalized closed payload."""

    if kind not in HANDOFF_EVENT_KINDS:
        return None
    if not isinstance(value, Mapping):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "payload must be an object")
    binding_fields = {
        "project_key",
        "store_id",
        "expected_event_seq",
        "expected_tail_event_sha256",
        "revision_sha256",
    }
    content = normalize_handoff_content(
        {key: item for key, item in value.items() if key not in binding_fields},
        handoff_id=handoff_id,
    )
    expected_seq = value.get("expected_event_seq")
    if isinstance(expected_seq, bool) or not isinstance(expected_seq, int):
        raise HandoffSchemaError(
            "HANDOFF_STORE_BINDING_INVALID", "expected_event_seq must be an integer"
        )
    normalized = bind_handoff_to_store(
        content,
        project_key=str(value.get("project_key") or ""),
        store_id=str(value.get("store_id") or ""),
        expected_event_seq=expected_seq,
        expected_tail_event_sha256=str(value.get("expected_tail_event_sha256") or ""),
    )
    supplied = str(value.get("revision_sha256") or "")
    if supplied != normalized["revision_sha256"]:
        raise HandoffSchemaError(
            "HANDOFF_REVISION_MISMATCH", str(normalized["revision_sha256"])
        )
    return normalized


def handoff_authored_sha256(content: Mapping[str, Any]) -> str:
    """Digest normalized authored content independently of store generation."""

    return hashlib.sha256(canonical_json(dict(content))).hexdigest()


def handoff_references(content: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Collect context and claim evidence without assigning order or authority."""

    references = list(content["refs"])
    for claim in content["verified_completed"]:
        references.extend(claim["evidence_refs"])
    for step in content.get("next_work", []):
        backlog_ref = step.get("backlog_ref")
        if backlog_ref is not None:
            references.append(backlog_ref)
    return references


def handoff_artifact_freshness(
    config: Any,
    reference: Mapping[str, Any],
    *,
    deadline_monotonic: float | None = None,
) -> dict[str, str]:
    """Inspect current artifact bytes without affecting immutable event replay."""

    # Local import avoids the assurance -> rebuild -> handoff dependency cycle.
    from agent_mesh.core.assurance import AssuranceResolutionError, _stable_file_at

    deadline = (
        time.monotonic() + HANDOFF_ARTIFACT_READ_SECONDS
        if deadline_monotonic is None
        else deadline_monotonic
    )
    relative = Path(str(reference.get("path") or ""))
    unavailable = {"status": "unavailable", "current_revision_sha256": ""}
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        return {**unavailable, "diagnostic": "HANDOFF_REFERENCE_INVALID"}
    try:
        # Produce a precise diagnostic for static symlinks. The descriptor-based
        # reader below also prevents traversal if a path changes after this check.
        current = config.project_root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                return {**unavailable, "diagnostic": "HANDOFF_ARTIFACT_SYMLINK"}
        actual = _stable_file_at(
            config.project_root,
            relative,
            max_bytes=MAX_HANDOFF_ARTIFACT_BYTES,
            deadline_monotonic=deadline,
        ).sha256
    except AssuranceResolutionError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            return {
                "status": "missing",
                "current_revision_sha256": "",
                "diagnostic": "HANDOFF_ARTIFACT_UNAVAILABLE",
            }
        return {**unavailable, "diagnostic": "HANDOFF_ARTIFACT_UNAVAILABLE"}
    except OSError:
        return {**unavailable, "diagnostic": "HANDOFF_ARTIFACT_UNAVAILABLE"}
    return {
        "status": "current" if actual == reference.get("revision_sha256") else "changed",
        "current_revision_sha256": actual,
    }


def validate_handoff_artifacts(config: Any, content: Mapping[str, Any]) -> None:
    """Admit only the new candidate's artifacts under the caller's append lock."""

    deadline = time.monotonic() + HANDOFF_ARTIFACT_READ_SECONDS
    checked: set[tuple[str, str]] = set()
    for reference in handoff_references(content):
        if reference["kind"] != "project_artifact":
            continue
        key = (str(reference["path"]), str(reference["revision_sha256"]))
        if key in checked:
            continue
        freshness = handoff_artifact_freshness(config, reference, deadline_monotonic=deadline)
        if freshness["status"] != "current":
            code = (
                "HANDOFF_REFERENCE_REVISION_STALE"
                if freshness["status"] == "changed"
                else freshness["diagnostic"]
            )
            raise HandoffStopLine(code, str(reference["path"]))
        checked.add(key)


def handoff_reference_freshness(
    config: Any, conn: Any, content: Mapping[str, Any]
) -> list[dict[str, Any]]:
    """Refresh references once per read, sharing one artifact time budget."""

    from agent_mesh.core.human_actions import human_action_reference_freshness

    deadline = time.monotonic() + HANDOFF_ARTIFACT_READ_SECONDS
    checked: dict[str, dict[str, str]] = {}
    result = []
    for reference in handoff_references(content):
        key = json.dumps(reference, sort_keys=True)
        if key not in checked:
            checked[key] = (
                handoff_artifact_freshness(config, reference, deadline_monotonic=deadline)
                if reference["kind"] == "project_artifact"
                else human_action_reference_freshness(conn, reference)
            )
        result.append({"reference": reference, **checked[key]})
    return result


def append_handoff(config: Any, *, actor: str, payload: Mapping[str, Any]) -> HandoffWriteResult:
    """Append one immutable handoff with lock-scoped idempotency."""

    from agent_mesh.core.events import read_tail_line
    from agent_mesh.core.lock import acquire
    from agent_mesh.store.rebuild import rebuild_all
    from agent_mesh.store.sqlite import connect, initialize_schema

    handoff_id = new_handoff_id()
    content = normalize_handoff_content(payload, handoff_id=handoff_id)
    authored_sha256 = handoff_authored_sha256(content)
    operation_key = str(content["operation_key"])
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            existing = conn.execute(
                "SELECT handoff_id, revision_sha256, event_id, actor, authored_sha256 "
                "FROM handoffs WHERE operation_key=?",
                (operation_key,),
            ).fetchone()
            if existing is not None:
                if str(existing["actor"]) == actor and str(existing["authored_sha256"]) == authored_sha256:
                    return HandoffWriteResult(
                        handoff_id=str(existing["handoff_id"]),
                        revision_sha256=str(existing["revision_sha256"]),
                        event_id=str(existing["event_id"]),
                        created=False,
                    )
                raise HandoffStopLine("HANDOFF_OPERATION_CONFLICT", operation_key)
            event_seq = int(conn.execute("SELECT last_event_seq FROM events_seen").fetchone()[0])
        finally:
            conn.close()
        _tail, tail_sha256 = read_tail_line(config.events_path)
        write_result = _append_normalized_handoff_locked(
            config,
            actor=actor,
            handoff_id=handoff_id,
            content=content,
            event_seq=event_seq,
            tail_sha256=tail_sha256,
        )
        last_event_seq = event_seq + 1
        return write_result
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def prepare_handoff_save(
    config: Any, conn: Any, *, actor: str, intent: Mapping[str, Any]
) -> HandoffWriteResult | tuple[str, dict[str, Any]]:
    """Resolve a retry or proposed checkpoint against the caller's projection."""
    from agent_mesh.core.git_changes import GitChangeUnavailable, capture_git_snapshot_identity

    intent_sha256 = hashlib.sha256(canonical_json(intent)).hexdigest()
    operation_key = str(intent["operation_key"])
    expected_head = intent["expected_head"]
    existing = conn.execute(
        "SELECT handoff_id, revision_sha256, event_id, actor, context_json "
        "FROM handoffs WHERE operation_key=?",
        (operation_key,),
    ).fetchone()
    if existing is not None:
        context = json.loads(str(existing["context_json"] or "{}"))
        if (
            str(existing["actor"]) == actor
            and context.get("save_intent_sha256") == intent_sha256
        ):
            return _write_result_from_row(existing)
        raise HandoffStopLine("HANDOFF_OPERATION_CONFLICT", operation_key)

    heads = conn.execute(
        "SELECT h.* FROM handoffs h "
        "LEFT JOIN handoffs successor ON successor.supersedes=h.handoff_id "
        "WHERE h.project_key=? AND h.store_id=? AND h.lane=? "
        "AND successor.handoff_id IS NULL ORDER BY h.event_seq, h.handoff_id",
        (str(config.project_key), str(config.store_id), str(intent["lane"])),
    ).fetchall()
    if len(heads) > 1:
        raise HandoffStopLine(
            "HANDOFF_LANE_AMBIGUOUS",
            ",".join(str(row["handoff_id"]) for row in heads),
        )
    head = heads[0] if heads else None
    actual_head = str(head["handoff_id"]) if head is not None else ""
    if expected_head is not None and expected_head != actual_head:
        raise HandoffStopLine(
            "HANDOFF_LANE_ADVANCED",
            f"expected {expected_head or '[none]'}; current {actual_head or '[none]'}",
        )

    deadline = time.monotonic() + HANDOFF_ARTIFACT_READ_SECONDS
    resolved = _resolve_save_content(
        config,
        conn,
        intent,
        deadline_monotonic=deadline,
    )
    git_snapshot_sha256 = ""
    if intent["capture_git"]:
        try:
            git_snapshot_sha256 = capture_git_snapshot_identity(
                config.project_root,
                deadline_monotonic=deadline,
            )
        except GitChangeUnavailable as exc:
            raise HandoffStopLine("HANDOFF_GIT_SNAPSHOT_UNAVAILABLE", str(exc)) from exc
    handoff_id = new_handoff_id()
    content = normalize_handoff_content(
        {
            **resolved,
            "schema": HANDOFF_SCHEMA,
            "supersedes": actual_head,
            "git_snapshot_sha256": git_snapshot_sha256,
            "operation_key": operation_key,
            "save_intent_sha256": intent_sha256,
        },
        handoff_id=handoff_id,
    )
    return handoff_id, content


def save_handoff(
    config: Any,
    *,
    actor: str,
    payload: Mapping[str, Any],
    operation_key: str,
    capture_git: bool = False,
    expected_head: str | None = None,
) -> HandoffWriteResult:
    """Save one lane checkpoint, automatically continuing its sole current head."""

    from agent_mesh.core.events import read_tail_line
    from agent_mesh.core.lock import acquire
    from agent_mesh.store.rebuild import rebuild_all
    from agent_mesh.store.sqlite import connect, initialize_schema

    intent = _normalize_save_intent(
        payload,
        operation_key=operation_key,
        capture_git=capture_git,
        expected_head=expected_head,
    )
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            prepared = prepare_handoff_save(config, conn, actor=actor, intent=intent)
            if isinstance(prepared, HandoffWriteResult):
                return prepared
            handoff_id, content = prepared
            event_seq = int(conn.execute("SELECT last_event_seq FROM events_seen").fetchone()[0])
        finally:
            conn.close()
        _tail, tail_sha256 = read_tail_line(config.events_path)
        result = _append_normalized_handoff_locked(
            config,
            actor=actor,
            handoff_id=handoff_id,
            content=content,
            event_seq=event_seq,
            tail_sha256=tail_sha256,
        )
        last_event_seq = event_seq + 1
        return result
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _append_normalized_handoff_locked(
    config: Any,
    *,
    actor: str,
    actor_instance_id: str = "",
    lock_handle: Any = None,
    handoff_id: str,
    content: Mapping[str, Any],
    event_seq: int,
    tail_sha256: str,
) -> HandoffWriteResult:
    from agent_mesh.core.events import Event, append_event, generate_event_id

    bound = bind_handoff_to_store(
        content,
        project_key=str(config.project_key),
        store_id=str(config.store_id),
        expected_event_seq=event_seq,
        expected_tail_event_sha256=tail_sha256,
    )
    event = Event(
        event_id=generate_event_id(),
        actor=actor,
        actor_instance_id=actor_instance_id,
        kind="handoff_written",
        entity_id=handoff_id,
        thread_id=handoff_id,
        payload=bound,
    )
    result = append_event(
        config.events_path, event, lock_acquired=True, _lock_handle=lock_handle
    )
    return HandoffWriteResult(
        handoff_id=handoff_id,
        revision_sha256=str(bound["revision_sha256"]),
        event_id=result.event.event_id,
        created=True,
    )


def _normalize_save_intent(
    value: Any,
    *,
    operation_key: str,
    capture_git: bool,
    expected_head: str | None,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "save payload must be an object")
    controlled = {
        "schema",
        "operation_key",
        "git_snapshot_sha256",
        "supersedes",
        "save_intent_sha256",
        "mcp_operation",
        "mcp_request",
    }
    overlap = sorted(set(value).intersection(controlled))
    if overlap:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            "save payload must not set controlled fields: " + ", ".join(overlap),
        )
    allowed = (HANDOFF_CONTENT_FIELDS - controlled)
    _reject_unknown(value, set(allowed))
    required_context = {"user_steering", "acceptance_criteria", "constraints", "next_work"}
    missing = sorted(required_context - set(value))
    if missing:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            "save payload is missing required fields: " + ", ".join(missing),
        )
    normalized_operation_key = _one_line(
        operation_key,  # gitleaks:allow -- field value, not a credential
        field="operation_key",
        max_bytes=128,
    )
    if not OPERATION_KEY_RE.fullmatch(normalized_operation_key):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "operation_key has an invalid format")
    if not isinstance(capture_git, bool):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "capture_git must be boolean")
    normalized_expected_head = expected_head
    if expected_head is not None:
        if not isinstance(expected_head, str):
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID", "expected_head must be an exact handoff ID or empty"
            )
        normalized_expected_head = expected_head.strip()
        if normalized_expected_head and not HANDOFF_ID_RE.fullmatch(normalized_expected_head):
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID", "expected_head must be an exact handoff ID or empty"
            )
    refs = _raw_reference_array(value.get("refs", []), field="refs", maximum=MAX_HANDOFF_REFS)
    completed_raw = value.get("verified_completed", [])
    if not isinstance(completed_raw, list) or len(completed_raw) > MAX_HANDOFF_COMPLETED:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            f"verified_completed must contain at most {MAX_HANDOFF_COMPLETED} claims",
        )
    completed: list[dict[str, Any]] = []
    for index, item in enumerate(completed_raw):
        if not isinstance(item, Mapping) or set(item) != {"summary", "evidence_refs"}:
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                f"verified_completed[{index}] requires only summary and evidence_refs",
            )
        completed.append(
            {
                "summary": _one_line(
                    item.get("summary"),
                    field=f"verified_completed[{index}].summary",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "evidence_refs": _raw_reference_array(
                    item.get("evidence_refs"),
                    field=f"verified_completed[{index}].evidence_refs",
                    maximum=4,
                    minimum=1,
                ),
            }
        )
    context_refs = len(refs) + sum(len(item["evidence_refs"]) for item in completed)
    next_work, next_safe_action = _normalize_save_work_plan(value, context_refs)
    result = {
        "lane": _one_line(value.get("lane"), field="lane", max_bytes=128),
        "objective": _save_objective(value),
        "verified_completed_summary": _one_line(
            value.get("verified_completed_summary"),
            field="verified_completed_summary",
            max_bytes=2048,
        ),
        "verified_completed": completed,
        "stop_line": _one_line(value.get("stop_line"), field="stop_line", max_bytes=2048),
        "open_questions": _text_array(value.get("open_questions", []), field="open_questions"),
        "next_safe_action": next_safe_action,
        "refs": refs,
        "assumptions": _text_array(value.get("assumptions", []), field="assumptions"),
        "risks": _text_array(value.get("risks", []), field="risks"),
        "unverified_notes": _text_array(
            value.get("unverified_notes", []), field="unverified_notes"
        ),
        "user_steering": _text_array(value["user_steering"], field="user_steering"),
        "acceptance_criteria": _text_array(
            value["acceptance_criteria"], field="acceptance_criteria"
        ),
        "constraints": _save_constraints(value["constraints"]),
        "next_work": next_work,
        "operation_key": normalized_operation_key,
        "capture_git": capture_git,
        "expected_head": normalized_expected_head,
    }
    _check_size(result)
    return result


def _save_constraints(value: Any, *, secondary: bool = False) -> list[str]:
    if not isinstance(value, list):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "constraints must be an array")
    return _text_array(value, field="constraints", describe_encoding_error=secondary)


def _save_objective(value: Mapping[str, Any]) -> str:
    try:
        return _one_line(value.get("objective"), field="objective", max_bytes=2048)
    except HandoffSchemaError as objective_error:
        # On the error path also check the independent field. Successful saves
        # keep their original validation order, normalized values and intent hash.
        try:
            _save_constraints(value["constraints"], secondary=True)
        except HandoffSchemaError as constraints_error:
            raise HandoffSchemaError(
                objective_error.code, f"{objective_error.detail}; {constraints_error}"
            ) from None
        raise


def _normalize_save_work_plan(
    value: Mapping[str, Any], context_refs: int
) -> tuple[list[dict[str, Any]], str]:
    issues: list[HandoffSchemaError] = []
    try:
        steps = _normalize_raw_next_work(value["next_work"], issues)
        action = _one_line(value.get("next_safe_action"), field="next_safe_action", max_bytes=2048)
    except (HandoffSchemaError, UnicodeEncodeError):
        # A malformed later field must not displace an earlier step-choice error.
        if issues:
            raise issues[0] from None
        raise

    if action != steps[0]["action"]:
        issues.append(HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID", "next_safe_action must equal next_work[0].action"
        ))
    total = context_refs + sum(step["backlog_ref"] is not None for step in steps)
    if not 1 <= total <= MAX_HANDOFF_REFS:
        detail = f"save payload must contain one to {MAX_HANDOFF_REFS} total references"
        if issues:
            correction = f"reduce by at least {total - MAX_HANDOFF_REFS}" if total else "add at least one"
            detail += (
                f" ({total} supplied across refs, verified_completed[].evidence_refs "
                f"and non-null next_work[].backlog_ref; {correction})"
            )
        issues.append(HandoffSchemaError("HANDOFF_REFERENCE_INVALID", detail))
    if len(issues) == 1:
        raise issues[0]
    if issues:
        primary, *others = issues
        detail = "; ".join([primary.detail, *(str(error) for error in others)])
        raise HandoffSchemaError(primary.code, detail)
    return steps, action


def _normalize_raw_next_work(value: Any, issues: list[HandoffSchemaError]) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value or len(value) > MAX_HANDOFF_LIST_ITEMS:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            f"next_work must contain one to {MAX_HANDOFF_LIST_ITEMS} steps",
        )
    result: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping) or set(item) != {
            "action",
            "reason",
            "backlog_ref",
            "unresolved_reason",
        }:
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                f"next_work[{index}] has invalid fields",
            )
        raw_ref = item.get("backlog_ref")
        unresolved = str(item.get("unresolved_reason") or "")
        if (raw_ref is None) == (not unresolved):
            issues.append(HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                f"next_work[{index}] requires exactly one of backlog_ref or unresolved_reason",
            ))
        result.append(
            {
                "action": _one_line(
                    item.get("action"),
                    field=f"next_work[{index}].action",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "reason": _one_line(
                    item.get("reason"),
                    field=f"next_work[{index}].reason",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "backlog_ref": (
                    _normalize_raw_reference(raw_ref, field=f"next_work[{index}].backlog_ref")
                    if raw_ref is not None
                    else None
                ),
                "unresolved_reason": (
                    _one_line(
                        unresolved,
                        field=f"next_work[{index}].unresolved_reason",
                        max_bytes=MAX_HANDOFF_ITEM_BYTES,
                    )
                    if unresolved
                    else ""
                ),
            }
        )
    return result


def _resolve_save_content(
    config: Any,
    conn: Any,
    intent: Mapping[str, Any],
    *,
    deadline_monotonic: float,
) -> dict[str, Any]:
    from agent_mesh.core.handoff_context import resolve_handoff_reference

    def resolve(value: Any) -> dict[str, str]:
        return resolve_handoff_reference(
            config,
            conn,
            value,
            deadline_monotonic=deadline_monotonic,
        )

    result = {
        key: item
        for key, item in intent.items()
        if key not in {"operation_key", "capture_git", "expected_head"}
    }
    result["refs"] = [resolve(item) for item in intent["refs"]]
    result["verified_completed"] = [
        {
            "summary": item["summary"],
            "evidence_refs": [resolve(reference) for reference in item["evidence_refs"]],
        }
        for item in intent["verified_completed"]
    ]
    next_work = []
    for index, item in enumerate(intent["next_work"]):
        backlog_ref = resolve(item["backlog_ref"]) if item["backlog_ref"] is not None else None
        if backlog_ref is not None and (
            backlog_ref.get("kind") != "canonical_reference"
            or backlog_ref.get("domain") != "backlog"
        ):
            raise HandoffSchemaError(
                "HANDOFF_REFERENCE_INVALID",
                f"next_work[{index}].backlog_ref must resolve to backlog",
            )
        next_work.append({**item, "backlog_ref": backlog_ref})
    result["next_work"] = next_work
    return result


def _write_result_from_row(row: Any) -> HandoffWriteResult:
    return HandoffWriteResult(
        handoff_id=str(row["handoff_id"]),
        revision_sha256=str(row["revision_sha256"]),
        event_id=str(row["event_id"]),
        created=False,
    )


def _normalize_reference(value: Any, *, field: str) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} must be an object")
    kind = str(value.get("kind") or "")
    if kind == "canonical_reference":
        if set(value) != {"kind", "domain", "public_id", "revision_sha256"}:
            raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} has invalid fields")
        domain = str(value.get("domain") or "")
        if domain not in CANONICAL_REFERENCE_DOMAINS:
            raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"unsupported domain {domain!r}")
        return {
            "kind": kind,
            "domain": domain,
            "public_id": _one_line(value.get("public_id"), field=f"{field}.public_id", max_bytes=160),
            "revision_sha256": _sha256(value.get("revision_sha256"), field=f"{field}.revision_sha256"),
        }
    if kind == "project_artifact":
        if set(value) != {"kind", "path", "revision_sha256"}:
            raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} has invalid fields")
        path = _one_line(value.get("path"), field=f"{field}.path", max_bytes=2048)
        candidate = PurePosixPath(path)
        if candidate.is_absolute() or not candidate.parts or any(part in {"", ".", ".."} for part in candidate.parts):
            raise HandoffSchemaError(
                "HANDOFF_REFERENCE_INVALID", f"{field}.path must be repository-relative"
            )
        return {
            "kind": kind,
            "path": candidate.as_posix(),
            "revision_sha256": _sha256(value.get("revision_sha256"), field=f"{field}.revision_sha256"),
        }
    raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"unsupported {field}.kind {kind!r}")


def _normalize_raw_reference(value: Any, *, field: str) -> str | dict[str, str]:
    if isinstance(value, str):
        return _one_line(value, field=field, max_bytes=160)
    if not isinstance(value, Mapping):
        raise HandoffSchemaError(
            "HANDOFF_REFERENCE_INVALID", f"{field} must be an exact ID or object"
        )
    kind = str(value.get("kind") or "")
    expected_keys = (
        {"kind", "domain", "public_id", "revision_sha256"}
        if kind == "canonical_reference"
        else {"kind", "path", "revision_sha256"}
        if kind == "project_artifact"
        else set()
    )
    if not expected_keys or set(value) not in (expected_keys, expected_keys - {"revision_sha256"}):
        raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} has invalid fields")
    if kind == "canonical_reference":
        domain = str(value.get("domain") or "")
        if domain not in CANONICAL_REFERENCE_DOMAINS:
            raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"unsupported domain {domain!r}")
        result = {
            "kind": kind,
            "domain": domain,
            "public_id": _one_line(
                value.get("public_id"), field=f"{field}.public_id", max_bytes=160
            ),
        }
    else:
        path = _one_line(value.get("path"), field=f"{field}.path", max_bytes=2048)
        candidate = PurePosixPath(path)
        if candidate.is_absolute() or not candidate.parts or any(
            part in {"", ".", ".."} for part in candidate.parts
        ):
            raise HandoffSchemaError(
                "HANDOFF_REFERENCE_INVALID", f"{field}.path must be repository-relative"
            )
        result = {"kind": kind, "path": candidate.as_posix()}
    if "revision_sha256" in value:
        result["revision_sha256"] = _sha256(
            value.get("revision_sha256"), field=f"{field}.revision_sha256"
        )
    return result


def _raw_reference_array(
    value: Any,
    *,
    field: str,
    maximum: int,
    minimum: int = 0,
) -> list[str | dict[str, str]]:
    if not isinstance(value, list) or len(value) < minimum or len(value) > maximum:
        raise HandoffSchemaError(
            "HANDOFF_REFERENCE_INVALID",
            f"{field} must contain {minimum} to {maximum} references",
        )
    result = [
        _normalize_raw_reference(item, field=f"{field}[{index}]")
        for index, item in enumerate(value)
    ]
    if len({json.dumps(item, sort_keys=True) for item in result}) != len(result):
        raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} contains duplicates")
    return result


def _reference_array(
    value: Any,
    *,
    field: str,
    maximum: int,
    minimum: int = 1,
) -> list[dict[str, str]]:
    if not isinstance(value, list) or len(value) < minimum or len(value) > maximum:
        raise HandoffSchemaError(
            "HANDOFF_REFERENCE_INVALID",
            f"{field} must contain {minimum} to {maximum} references",
        )
    result = [_normalize_reference(item, field=f"{field}[{index}]") for index, item in enumerate(value)]
    if len({json.dumps(item, sort_keys=True) for item in result}) != len(result):
        raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} contains duplicates")
    return result


def _next_work_array(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value or len(value) > MAX_HANDOFF_LIST_ITEMS:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID",
            f"next_work must contain one to {MAX_HANDOFF_LIST_ITEMS} steps",
        )
    result: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping) or set(item) != {
            "action",
            "reason",
            "backlog_ref",
            "unresolved_reason",
        }:
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID", f"next_work[{index}] has invalid fields"
            )
        backlog_ref = item.get("backlog_ref")
        unresolved = str(item.get("unresolved_reason") or "")
        if (backlog_ref is None) == (not unresolved):
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID",
                f"next_work[{index}] requires exactly one of backlog_ref or unresolved_reason",
            )
        normalized_ref = None
        if backlog_ref is not None:
            normalized_ref = _normalize_reference(
                backlog_ref, field=f"next_work[{index}].backlog_ref"
            )
            if normalized_ref.get("kind") != "canonical_reference" or normalized_ref.get(
                "domain"
            ) != "backlog":
                raise HandoffSchemaError(
                    "HANDOFF_REFERENCE_INVALID",
                    f"next_work[{index}].backlog_ref must be a backlog reference",
                )
        result.append(
            {
                "action": _one_line(
                    item.get("action"),
                    field=f"next_work[{index}].action",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "reason": _one_line(
                    item.get("reason"),
                    field=f"next_work[{index}].reason",
                    max_bytes=MAX_HANDOFF_ITEM_BYTES,
                ),
                "backlog_ref": normalized_ref,
                "unresolved_reason": (
                    _one_line(
                        unresolved,
                        field=f"next_work[{index}].unresolved_reason",
                        max_bytes=MAX_HANDOFF_ITEM_BYTES,
                    )
                    if unresolved
                    else ""
                ),
            }
        )
    return result


def _text_array(value: Any, *, field: str, describe_encoding_error: bool = False) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_HANDOFF_LIST_ITEMS:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_INVALID", f"{field} must contain at most {MAX_HANDOFF_LIST_ITEMS} items"
        )
    result: list[str] = []
    for index, item in enumerate(value):
        item_field = f"{field}[{index}]"
        try:
            result.append(_one_line(item, field=item_field, max_bytes=MAX_HANDOFF_ITEM_BYTES))
        except UnicodeEncodeError:
            if not describe_encoding_error:
                raise
            raise HandoffSchemaError(
                "HANDOFF_PAYLOAD_INVALID", f"{item_field} must be UTF-8 encodable"
            ) from None
    if len(result) != len(set(result)):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", f"{field} contains duplicates")
    return result


def _one_line(value: Any, *, field: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", f"{field} must be text")
    result = unicodedata.normalize("NFC", value).strip()
    if not result or "\x00" in result or "\r" in result or "\n" in result:
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", f"{field} must be non-empty one-line text")
    if len(result.encode("utf-8")) > max_bytes:
        raise HandoffSchemaError("HANDOFF_PAYLOAD_TOO_LARGE", f"{field} exceeds {max_bytes} UTF-8 bytes")
    return result


def _sha256(value: Any, *, field: str) -> str:
    result = str(value or "")
    if not SHA256_RE.fullmatch(result):
        raise HandoffSchemaError("HANDOFF_REFERENCE_INVALID", f"{field} must be a SHA-256 digest")
    return result


def _reject_unknown(value: Mapping[str, Any], allowed: set[str]) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise HandoffSchemaError("HANDOFF_PAYLOAD_INVALID", "unknown fields: " + ", ".join(unknown))


def _check_size(value: Mapping[str, Any]) -> None:
    size = len(canonical_json(dict(value)))
    if size > MAX_HANDOFF_PAYLOAD_BYTES:
        raise HandoffSchemaError(
            "HANDOFF_PAYLOAD_TOO_LARGE", f"payload is {size} bytes; maximum is {MAX_HANDOFF_PAYLOAD_BYTES}"
        )
