"""Shared, bounded checkpoint selection and views for agents and Workbench."""

from __future__ import annotations

import copy
import json
import re
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping

from agent_mesh.core.git_changes import GitChangeUnavailable, capture_git_snapshot_identity
from agent_mesh.core.handoff import (
    CANONICAL_REFERENCE_DOMAINS,
    HANDOFF_ID_RE,
    MAX_HANDOFF_RENDER_BYTES,
    HandoffSchemaError,
    HandoffStopLine,
    HandoffWriteResult,
    _normalize_save_intent,
    bind_handoff_to_store,
    prepare_handoff_save,
    _normalize_reference,
    handoff_artifact_freshness,
    handoff_reference_freshness,
    handoff_references,
)
from agent_mesh.core.hashing import canonical_json, hash_event_line
from agent_mesh.message_packet import public_instance_handle_for_id
from agent_mesh.store.sqlite import resolve_decision

_HANDOFF_SELECT = (
    "SELECT h.*, successor.handoff_id AS superseded_by FROM handoffs h "
    "LEFT JOIN handoffs successor ON successor.supersedes=h.handoff_id "
)


def resolve_handoff_reference(
    config: Any, conn: Any, value: Any, *, deadline_monotonic: float
) -> dict[str, str]:
    """Bind an explicit reference to current bytes/state without inferring work."""

    from agent_mesh.store.rebuild import _canonical_reference_revision

    if isinstance(value, str):
        identifier = value.strip()
        prefixes = {
            "BKL-": "backlog",
            "REQ-": "request",
            "RES-": "response",
            "HAC-": "human_action",
            "RUL-": "agent_ruling",
            "HOF-": "handoff",
        }
        domain = next(
            (domain for prefix, domain in prefixes.items() if identifier.startswith(prefix)), ""
        )
        if re.fullmatch(r"D[0-9]+", identifier):
            domain = "decision"
        if not domain:
            # Assurance IDs have their own existing registry; no free-text match.
            row = conn.execute(
                "SELECT 1 FROM review_assurances WHERE assurance_id=?", (identifier,)
            ).fetchone()
            if row is not None:
                domain = "review_assurance"
        reference: dict[str, Any] = {
            "kind": "canonical_reference",
            "domain": domain,
            "public_id": identifier,
        }
    elif isinstance(value, Mapping):
        reference = dict(value)
    else:
        raise HandoffSchemaError(
            "HANDOFF_REFERENCE_INVALID", "use an exact canonical ID or typed reference"
        )
    expected = str(reference.get("revision_sha256") or "")
    if reference.get("kind") == "project_artifact":
        normalized = _normalize_reference(
            {**reference, "revision_sha256": expected or "0" * 64}, field="reference"
        )
        observed = handoff_artifact_freshness(
            config, normalized, deadline_monotonic=deadline_monotonic
        )
        actual = observed["current_revision_sha256"]
        if not actual:
            raise HandoffStopLine(
                observed.get("diagnostic", "HANDOFF_ARTIFACT_UNAVAILABLE"), normalized["path"]
            )
    else:
        domain = str(reference.get("domain") or "")
        identifier = str(reference.get("public_id") or "")
        if domain not in CANONICAL_REFERENCE_DOMAINS:
            raise HandoffSchemaError(
                "HANDOFF_REFERENCE_INVALID", f"unknown exact reference: {identifier[:160]}"
            )
        if domain == "decision":
            decision_id = resolve_decision(conn, identifier)
            row = conn.execute(
                "SELECT human_id FROM decisions WHERE dec_ulid=?", (decision_id,)
            ).fetchone()
            if row is not None:
                reference["public_id"] = str(row["human_id"])
        normalized = _normalize_reference(
            {**reference, "revision_sha256": expected or "0" * 64}, field="reference"
        )
        actual = _canonical_reference_revision(conn, domain, normalized["public_id"]) or ""
        if not actual:
            raise HandoffStopLine("HANDOFF_REFERENCE_UNKNOWN", normalized["public_id"])
    if expected and actual != expected:
        raise HandoffStopLine(
            "HANDOFF_REFERENCE_REVISION_STALE",
            str(reference.get("public_id") or reference.get("path")),
        )
    return {**normalized, "revision_sha256": actual}


def select_handoff(conn: Any, *, handoff_id: str = "", lane: str = "", work: str = "") -> Any:
    """Select one exact packet or one unambiguous current work/lane head."""

    handoff_id, lane, work = handoff_id.strip(), lane.strip(), work.strip()
    if handoff_id:
        if lane or work or not HANDOFF_ID_RE.fullmatch(handoff_id):
            raise HandoffStopLine(
                "HANDOFF_SELECTOR_INVALID", "use an exact HOF ID or lane/work selectors"
            )
        rows = conn.execute(_HANDOFF_SELECT + "WHERE h.handoff_id=?", (handoff_id,)).fetchall()
    else:
        if not lane and not work:
            raise HandoffStopLine(
                "HANDOFF_SELECTOR_REQUIRED",
                "choose an exact lane or linked work ID; repository-wide context was not returned",
            )
        if len(lane.encode("utf-8")) > 128 or len(work.encode("utf-8")) > 160:
            raise HandoffStopLine("HANDOFF_SELECTOR_INVALID", "selector exceeds its bound")
        conditions = ["successor.handoff_id IS NULL"]
        params = []
        if lane:
            conditions.append("h.lane=?")
            params.append(lane)
        if work:
            conditions.append(
                "EXISTS (SELECT 1 FROM handoff_references r WHERE r.handoff_id=h.handoff_id AND json_extract(r.ref_json, '$.public_id')=?)"
            )
            params.append(work)
        rows = conn.execute(
            _HANDOFF_SELECT
            + "WHERE "
            + " AND ".join(conditions)
            + " ORDER BY h.event_seq DESC LIMIT 2",
            params,
        ).fetchall()
    if not rows:
        raise HandoffStopLine("HANDOFF_NOT_FOUND", handoff_id or lane or work)
    if len(rows) > 1:
        raise HandoffStopLine(
            "HANDOFF_LANE_AMBIGUOUS",
            "multiple current checkpoints; use an exact HOF ID: "
            + ", ".join(str(row["handoff_id"]) for row in rows),
        )
    return rows[0]


def public_handoff_row(conn: Any, row: Any) -> dict[str, Any]:
    item = {
        "id": str(row["handoff_id"]),
        "lane": str(row["lane"]),
        "objective": str(row["objective"]),
        "verified_completed_summary": str(row["verified_completed_summary"]),
        "stop_line": str(row["stop_line"]),
        "next_safe_action": str(row["next_safe_action"]),
        "supersedes": str(row["supersedes"] or ""),
        "superseded_by": str(row["superseded_by"] or ""),
        "git_snapshot_sha256": str(row["git_snapshot_sha256"] or ""),
        "project": {"key": str(row["project_key"]), "store_id": str(row["store_id"])},
        "cursor": {
            "event_seq": int(row["cursor_event_seq"]),
            "event_sha256": str(row["cursor_event_sha256"]),
        },
        "revision_sha256": str(row["revision_sha256"]),
        "author": str(row["actor"]),
        "author_instance": public_instance_handle_for_id(conn, str(row["actor_instance_id"] or "")),
        "created_utc": str(row["created_utc"]),
    }
    for field in (
        "verified_completed",
        "open_questions",
        "refs",
        "assumptions",
        "risks",
        "unverified_notes",
    ):
        item[field] = json.loads(str(row[field + "_json"]))
    if "context_json" in row.keys():
        context = json.loads(str(row["context_json"] or "{}"))
        for field in ("user_steering", "acceptance_criteria", "constraints", "next_work"):
            if field in context:
                item[field] = context[field]
    return item


def list_handoff_rows(
    conn: Any, *, lanes: list[str], work_ids: list[str], limit: int = 10, query: str = ""
) -> tuple[list[Any], int]:
    """Filter before limiting so other lanes cannot hide the requested history."""

    if not lanes and not work_ids:
        raise HandoffStopLine(
            "HANDOFF_SELECTOR_REQUIRED",
            "choose an exact lane or linked work ID; repository-wide context was not returned",
        )
    if (
        len(lanes) > 12
        or len(work_ids) > 12
        or not 1 <= limit <= 20
        or any(not lane.strip() or len(lane.encode("utf-8")) > 128 for lane in lanes)
        or any(not work.strip() or len(work.encode("utf-8")) > 160 for work in work_ids)
        or len(query.encode("utf-8")) > 256
    ):
        raise HandoffStopLine(
            "HANDOFF_SELECTOR_INVALID", "selector or result count exceeds its bound"
        )
    conditions, params = [], []
    if lanes:
        conditions.append("h.lane IN (" + ",".join("?" for _ in lanes) + ")")
        params.extend(lanes)
    if work_ids:
        conditions.append(
            "EXISTS (SELECT 1 FROM handoff_references r WHERE r.handoff_id=h.handoff_id AND json_extract(r.ref_json, '$.public_id') IN ("
            + ",".join("?" for _ in work_ids)
            + "))"
        )
        params.extend(work_ids)
    if query:
        conditions.append(
            "instr(lower(h.handoff_id || ' ' || h.lane || ' ' || h.objective || ' ' || h.next_safe_action), lower(?)) > 0"
        )
        params.append(query)
    clause = " WHERE " + " AND ".join(conditions)
    count = int(conn.execute("SELECT COUNT(*) FROM handoffs h" + clause, params).fetchone()[0])
    rows = conn.execute(
        _HANDOFF_SELECT + clause + " ORDER BY h.event_seq DESC LIMIT ?", [*params, limit]
    ).fetchall()
    return rows, count


def list_handoff_lane_heads(
    conn: Any, *, limit: int = 32, query: str = ""
) -> tuple[list[Any], int]:
    """Return one bounded summary row per lane, never a resume context dump."""

    if (
        not 1 <= limit <= 64
        or len(query.encode("utf-8")) > 256
    ):
        raise HandoffStopLine(
            "HANDOFF_SELECTOR_INVALID", "lane-index selector or result count exceeds its bound"
        )
    current_heads = (
        "WITH current_heads AS ("
        "SELECT h.*, successor.handoff_id AS superseded_by, "
        "COUNT(*) OVER (PARTITION BY h.lane) AS lane_head_count, "
        "ROW_NUMBER() OVER (PARTITION BY h.lane ORDER BY h.event_seq DESC) AS lane_rank "
        "FROM handoffs h "
        "LEFT JOIN handoffs successor ON successor.supersedes=h.handoff_id "
        "WHERE successor.handoff_id IS NULL) "
    )
    condition = "WHERE lane_rank=1"
    params: list[Any] = []
    if query:
        condition += (
            " AND instr(lower(handoff_id || ' ' || lane || ' ' || objective || ' ' "
            "|| next_safe_action), lower(?)) > 0"
        )
        params.append(query)
    count = int(
        conn.execute(
            current_heads + "SELECT COUNT(*) FROM current_heads " + condition,
            params,
        ).fetchone()[0]
    )
    rows = conn.execute(
        current_heads
        + "SELECT * FROM current_heads "
        + condition
        + " ORDER BY event_seq DESC LIMIT ?",
        [*params, limit],
    ).fetchall()
    return rows, count


def handoff_store_freshness(snapshot: Any, item: Mapping[str, Any]) -> str:
    cursor = item["cursor"]
    event_seq = int(cursor["event_seq"])
    if event_seq > snapshot.event_seq:
        return "rolled_back"
    if event_seq < 1 or event_seq > len(snapshot.records):
        return "history_changed"
    observed = hash_event_line(canonical_json(snapshot.records[event_seq - 1]) + b"\n")
    if observed != cursor["event_sha256"]:
        return "history_changed"
    return "current" if event_seq == snapshot.event_seq else "advanced"


def _linked_record(conn: Any, reference: Mapping[str, Any]) -> dict[str, Any]:
    domain, identifier = str(reference["domain"]), str(reference["public_id"])
    specs = {
        "backlog": ("backlog_items", "id", "title", "status"),
        "human_action": ("human_actions", "action_id", "ask", "state"),
        "agent_ruling": ("agent_rulings", "ruling_id", "question", "lifecycle_state"),
        "request": ("messages", "id", "title", "status"),
        "response": ("messages", "id", "title", "status"),
        "review_assurance": ("review_assurances", "assurance_id", "disposition", "disposition"),
        "handoff": ("handoffs", "handoff_id", "objective", "contract_version"),
        "decision": ("decisions", "human_id", "title", "status"),
    }
    table, key, title_key, status_key = specs[domain]
    row = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (identifier,)).fetchone()
    result: dict[str, Any] = {"domain": domain, "id": identifier, "available": row is not None}
    if row is None:
        return result
    result.update(
        {"title": str(row[title_key] or identifier)[:400], "status": str(row[status_key] or "")}
    )
    if domain == "backlog":
        result.update({"priority": str(row["priority"] or ""), "lane": str(row["lane"] or "")})
    elif domain == "human_action":
        result.update(
            {
                "recipient": str(row["recipient"]),
                "attention": str(row["attention_code"] or ""),
                "attention_origin": str(row["attention_origin"] or ""),
                "human_pinned": bool(row["human_pinned"]),
            }
        )
    elif domain == "decision":
        result["tier"] = str(row["tier"] or "")
    elif domain == "agent_ruling":
        result["requires_attention"] = bool(row["requires_attention"])
    elif domain == "review_assurance":
        lifecycle = conn.execute(
            "SELECT state FROM review_assurance_lifecycle WHERE assurance_id=? ORDER BY lifecycle_version DESC LIMIT 1",
            (identifier,),
        ).fetchone()
        result["disposition"] = str(row["disposition"])
        result["status"] = str(lifecycle["state"]) if lifecycle is not None else "active"
    return result


def build_handoff_context(config: Any, snapshot: Any, row: Any) -> dict[str, Any]:
    item = public_handoff_row(snapshot.conn, row)
    return _context_for_item(config, snapshot, item, handoff_store_freshness(snapshot, item))


def _context_for_item(
    config: Any, snapshot: Any, item: Mapping[str, Any], store_freshness: str
) -> dict[str, Any]:
    reference_freshness = handoff_reference_freshness(config, snapshot.conn, item)
    linked, seen = [], set()
    for entry in reference_freshness:
        reference = entry["reference"]
        if reference["kind"] != "canonical_reference":
            continue
        key = (reference["domain"], reference["public_id"])
        if key in seen:
            continue
        seen.add(key)
        linked.append(
            {
                **_linked_record(snapshot.conn, reference),
                "saved_revision_sha256": reference["revision_sha256"],
                "current_revision_sha256": entry["current_revision_sha256"],
                "freshness": entry["status"],
            }
        )
    repository: dict[str, Any] = {"status": "not_captured"}
    if item["git_snapshot_sha256"]:
        try:
            current_git = capture_git_snapshot_identity(
                config.project_root, deadline_monotonic=time.monotonic() + 5.0
            )
            repository = {
                "status": "current" if current_git == item["git_snapshot_sha256"] else "changed",
                "current_revision_sha256": current_git,
            }
        except GitChangeUnavailable as exc:
            repository = {"status": "unavailable", "diagnostic": str(exc)[:300]}
    actionability_reasons = [
        f"reference_{entry['status']}"
        for entry in reference_freshness
        if entry["status"] != "current"
    ]
    if repository["status"] in {"changed", "unavailable"}:
        actionability_reasons.append(f"repository_{repository['status']}")
    if item["superseded_by"]:
        actionability_reasons.append("handoff_superseded")
    actionability_reasons = list(dict.fromkeys(actionability_reasons))
    return {
        "schema": "agent-mesh.handoff-resume-context.v1",
        "complete": True,
        "context_status": "complete",
        "privacy_class": "project_private",
        "handoff": item,
        "repository": {
            "project_key": str(config.project_key),
            "store_id": str(config.store_id),
            "event_seq": snapshot.event_seq,
            "source_log_sha256": snapshot.source_log_sha256,
            "projection_version": snapshot.projection_version,
        },
        "freshness": {
            "store": store_freshness,
            "repository": repository,
            "references": reference_freshness,
        },
        "actionability": {
            "status": "revalidation_required" if actionability_reasons else "ready",
            "reasons": actionability_reasons,
        },
        "linked_records": linked,
    }


def _validate_render_budget(max_bytes: int) -> None:
    if max_bytes < 4096 or max_bytes > 16 * 1024:
        raise HandoffStopLine(
            "HANDOFF_RENDER_BOUND_INVALID", "maximum must be from 4096 to 16384 UTF-8 bytes"
        )


def _save_view_targets(config: Any, conn: Any) -> Iterator[Path]:
    """Destinations of render_all, including project-configured compatibility views."""
    compat = config.compatibility_views
    yield config.views_dir / "inbox.md"
    yield config.views_dir / "message-log.md"
    yield (compat.archive_dir or config.archive_dir) / "inbox-all.md"
    if compat.inbox:
        yield compat.inbox
    if compat.message_log:
        yield compat.message_log
    senders = set(config.participants)
    senders.update(row[0] for row in conn.execute("SELECT DISTINCT sender FROM messages WHERE kind='response'"))
    for sender in senders:
        yield config.views_dir / f"outbox-{sender}.md"
        if sender in compat.outbox:
            yield compat.outbox[sender]
    for row in conn.execute("SELECT human_id FROM decisions"):
        yield config.views_dir / "decisions" / f"{row[0]}.md"
    settings = config.decision_invariants
    if settings.markdown_mode != "off":
        relative = settings.separate_path if settings.markdown_mode == "separate_file" else settings.managed_target
        yield config.project_root / relative


def _save_affected_artifacts(config: Any, conn: Any, content: Mapping[str, Any]) -> list[str]:
    """Identify cited files whose post-save bytes or availability cannot be promised."""
    from agent_mesh.config import config_from_agent_dir
    from agent_mesh.core.handoff import HANDOFF_ARTIFACT_READ_SECONDS

    paths = {r["path"] for r in handoff_references(content) if r["kind"] == "project_artifact"}
    if not paths:
        return []
    affected: set[str] = set()
    identities: dict[tuple[int, int], set[str]] = {}
    log = config.events_path
    # The append protocol also owns lock diagnostics and transient recovery files.
    for name in paths:
        path = config.project_root / name
        if (path.is_relative_to(config.agent_dir / ".mail-lock")
                or (path.parent == log.parent and (
                    path.name.startswith(".events-journal-") or path.name.startswith(log.name + ".partial-")
                ))):
            affected.add(name)
        try:
            stat = path.stat()
        except OSError:
            affected.add(name)
        else:
            identities.setdefault((stat.st_dev, stat.st_ino), set()).add(name)

    # The append projection and view renderer load their config from the log directory.
    projection = config if log.parent == config.agent_dir else config_from_agent_dir(log.parent)

    def targets() -> Iterator[tuple[Path, bool]]:
        # In-place writes also change hard-linked evidence at unrelated paths.
        yield log, True
        for db in {config.db_path, projection.db_path}:
            yield db, True
            for suffix in ("-journal", "-wal", "-shm"):
                yield db.with_name(db.name + suffix), True
        for target in _save_view_targets(projection, conn):
            yield target, False
            yield target.with_name(target.name + ".tmp"), True

    deadline = time.monotonic() + HANDOFF_ARTIFACT_READ_SECONDS
    for target, in_place in targets():
        if time.monotonic() >= deadline:
            raise HandoffStopLine("HANDOFF_PREVIEW_UNAVAILABLE", "save target inspection exceeded its time budget")
        try:
            stat = target.stat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise HandoffStopLine("HANDOFF_PREVIEW_UNAVAILABLE", "could not inspect a save target") from exc
        names = identities.get((stat.st_dev, stat.st_ino), ())
        for name in names:
            cited = config.project_root / name
            if in_place or (
                cited.name.casefold() == target.name.casefold() and cited.parent.samefile(target.parent)
            ):
                affected.add(name)
        if affected == paths:
            break
    return sorted(affected)


def preview_handoff_resume(
    config: Any, snapshot: Any, *, actor: str, author_instance: str,
    payload: Mapping[str, Any], operation_key: str, expected_head: str | None,
    capture_git: bool, max_bytes: int,
) -> dict[str, Any]:
    """Size a proposed save or existing retry using the ordinary resume renderer."""
    from agent_mesh.core.events import utc_now

    _validate_render_budget(max_bytes)
    intent = _normalize_save_intent(
        payload, operation_key=operation_key, expected_head=expected_head, capture_git=capture_git
    )
    prepared = prepare_handoff_save(config, snapshot.conn, actor=actor, intent=intent)
    if isinstance(prepared, HandoffWriteResult):
        row = select_handoff(snapshot.conn, handoff_id=prepared.handoff_id)
        context = build_handoff_context(config, snapshot, row)
        basis = "existing_checkpoint"
        estimates = []
    else:
        provisional_id, content = prepared
        bound = bind_handoff_to_store(
            content, project_key=config.project_key, store_id=config.store_id,
            expected_event_seq=snapshot.event_seq, expected_tail_event_sha256=snapshot.tail_event_sha256,
        )
        affected = _save_affected_artifacts(config, snapshot.conn, content)
        if affected:
            return {
                "schema": "agent-mesh.handoff-resume-preview.v1", "maximum_bytes": max_bytes,
                "basis": "immediate_new_save", "fits": None, "size": None, "omitted": None,
                "affected_artifacts": affected,
                "estimates": ["Save may change the cited files before resume checks their freshness."],
            }
        # Operation and schema metadata are stored but never displayed by resume.
        item = {
            key: value for key, value in content.items()
            if key not in {"schema", "operation_key", "save_intent_sha256"}
        }
        seq = snapshot.event_seq + 1
        item.update(
            id=provisional_id, superseded_by="", project={"key": config.project_key, "store_id": config.store_id},
            cursor={"event_seq": seq, "event_sha256": "0" * 64},
            revision_sha256=bound["revision_sha256"], author=actor, author_instance=author_instance,
            created_utc=utc_now(),
        )
        # These digest values and the timestamp have the same encoded widths as a save.
        prospective = replace(snapshot, event_seq=seq, source_log_sha256="0" * 64)
        context = _context_for_item(config, prospective, item, "current")
        basis = "immediate_new_save"
        estimates = [
            "Generated checkpoint ID, timestamp and digests use their normal encoded widths.",
            "Assumes the next append, author, lane head, references and repository state stay as observed.",
        ]
    result = {
        "schema": "agent-mesh.handoff-resume-preview.v1", "maximum_bytes": max_bytes,
        "basis": basis, "estimates": estimates,
    }
    try:
        rendered = bounded_handoff_context(context, max_bytes=max_bytes)
    except HandoffStopLine as exc:
        if exc.code != "HANDOFF_RESUME_TOO_LARGE":
            raise
        return {**result, "fits": False, "size": None, "omitted": None,
                "diagnostic": {"code": exc.code, "detail": exc.detail}}
    return {**result, "fits": rendered["complete"], "size": rendered["size"],
            "omitted": rendered["omitted"]}


def bounded_handoff_context(
    context: Mapping[str, Any], *, max_bytes: int = MAX_HANDOFF_RENDER_BYTES
) -> dict[str, Any]:
    """Produce one bounded envelope without mutating the complete saved view."""

    _validate_render_budget(max_bytes)
    envelope = copy.deepcopy(dict(context))
    fields = (
        "unverified_notes",
        "risks",
        "assumptions",
        "open_questions",
        "verified_completed",
        "refs",
        "next_work",
        "user_steering",
        "acceptance_criteria",
        "constraints",
    )
    envelope["omitted"] = {field: 0 for field in (*fields, "linked_records", "references")}
    envelope["size"] = {
        "bytes": 0,
        "markdown_bytes": 0,
        "estimated_tokens": 0,
        "maximum_bytes": max_bytes,
        "maximum_estimated_tokens": max_bytes // 4,
    }

    def encoded_size() -> int:
        for _ in range(10):
            count = len((json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            markdown_count = len(render_handoff_markdown(envelope).encode("utf-8"))
            if count == envelope["size"]["bytes"] and markdown_count == envelope["size"]["markdown_bytes"]:
                return max(count, markdown_count)
            envelope["size"].update({
                "bytes": count,
                "markdown_bytes": markdown_count,
                "estimated_tokens": count // 4,
            })
        raise HandoffStopLine("HANDOFF_RESUME_TOO_LARGE", "resume size did not converge")

    drops = (
        [(envelope["handoff"], field) for field in fields[:6]]
        + [
            (envelope, "linked_records"),
            (envelope["freshness"], "references"),
        ]
        + [(envelope["handoff"], field) for field in fields[6:]]
    )
    while encoded_size() > max_bytes:
        for owner, field in drops:
            if owner.get(field):
                owner[field].pop()
                envelope["omitted"][field] += 1
                envelope["complete"] = False
                envelope["context_status"] = "incomplete"
                break
        else:
            raise HandoffStopLine(
                "HANDOFF_RESUME_TOO_LARGE", "required resume fields exceed the requested bound"
            )
    return envelope


def render_handoff_markdown(envelope: Mapping[str, Any]) -> str:
    """Render the same checkpoint revision as a generated, read-only view."""

    item, freshness = envelope["handoff"], envelope["freshness"]
    lines = [
        f"# Resume Work — {item['lane']}",
        "",
        "Generated read-only view of one canonical Agent Mesh checkpoint.",
        f"Handoff: {item['id']}",
        f"Revision: {item['revision_sha256']}",
        f"Project: {item['project']['key']} · Store: {item['project']['store_id']}",
        f"Store freshness: {freshness['store']}",
        f"Repository freshness: {freshness['repository']['status']}",
        f"Superseded by: {item['superseded_by'] or 'none'}",
        "",
        "## Objective",
        item["objective"],
        "",
        "## Verified completed",
        item["verified_completed_summary"],
    ]
    for claim in item["verified_completed"]:
        lines.append(
            "- "
            + claim["summary"]
            + " · Evidence: "
            + ", ".join(
                str(ref.get("public_id") or ref.get("path")) for ref in claim["evidence_refs"]
            )
        )
    for title, field in (
        ("User steering", "user_steering"),
        ("Acceptance criteria", "acceptance_criteria"),
        ("Constraints", "constraints"),
        ("Open questions", "open_questions"),
        ("Assumptions", "assumptions"),
        ("Risks", "risks"),
        ("Unverified notes", "unverified_notes"),
    ):
        if item.get(field):
            lines.extend(["", f"## {title}", *("- " + value for value in item[field])])
    actionability = envelope.get("actionability", {})
    if actionability.get("status") == "revalidation_required":
        lines.extend(
            [
                "",
                "## Actionability",
                "**Revalidation required:** linked records or captured repository state "
                "changed after this checkpoint. Do not execute the saved next action as "
                "current; inspect the changed records below first.",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "## Actionability",
                "No linked-record or captured-repository change requires revalidation. "
                "This freshness result does not prove the saved plan is still correct.",
            ]
        )
    lines.extend(
        [
            "",
            "## Exact stop line",
            item["stop_line"],
            "",
            "## Next safe action",
            item["next_safe_action"],
        ]
    )
    if item.get("next_work"):
        lines.extend(["", "## Ordered next work"])
        for index, step in enumerate(item["next_work"], 1):
            reference = step.get("backlog_ref")
            label = (
                reference["public_id"] if reference else "Unlinked: " + step["unresolved_reason"]
            )
            lines.append(f"{index}. {step['action']} · {label} · {step['reason']}")
    lines.extend(["", "## Current linked records"])
    for row in envelope["linked_records"]:
        lines.append(
            f"- {row['id']}: {row.get('title', 'Unavailable')} · {row.get('priority') or row.get('attention') or ''} · {row.get('status', 'unavailable')} · {row['freshness']}"
            + (" · Requires attention" if row.get("requires_attention") else "")
        )
    lines.extend(["", "## Reference freshness"])
    for row in freshness["references"]:
        reference = row["reference"]
        lines.append(
            f"- {reference.get('public_id') or reference.get('path')}: {row['status']} · saved {reference['revision_sha256']} · current {row['current_revision_sha256'] or 'unavailable'}"
        )
    lines.extend(["", "## Omitted counts", json.dumps(envelope["omitted"], sort_keys=True)])
    return "\n".join(lines).rstrip() + "\n"
