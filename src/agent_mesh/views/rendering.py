"""Markdown view rendering for projected agent-mesh data."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from agent_mesh.config import AgentMeshConfig, ensure_project_dirs
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.decision_schema import (
    decision_lineage_summary,
    decision_review_progress,
    normalize_decision_review_policy,
)
from agent_mesh.core.decision_invariants import build_invariant_projection
from agent_mesh.message_packet import public_message_recipients, public_message_sender
from agent_mesh.store.read_model import open_read_model
from agent_mesh.store.sqlite import body_from_message_row, connect, initialize_schema, json_loads


@dataclass(frozen=True)
class RenderedView:
    target: Path
    sha256_before: str
    sha256_after: str


class InvariantCompatibilityViewError(RuntimeError):
    """Raised when an opted-in generated rules target cannot be updated safely."""


_RULES_START_RE = re.compile(
    r"^<!-- agent-mesh current rules: start version=1 "
    r"selector=([0-9a-f]{64}) projection=([0-9a-f]{64}) event_seq=([0-9]+) -->$",
    re.MULTILINE,
)
_RULES_END = "<!-- agent-mesh current rules: end -->"


def render_all(config: AgentMeshConfig) -> list[RenderedView]:
    ensure_project_dirs(config)
    rendered: list[RenderedView] = []
    rendered.append(render_inbox(config))
    rendered.extend(render_outboxes(config))
    rendered.append(render_log(config))
    rendered.extend(render_archive(config))
    rendered.extend(render_decisions(config))
    rendered.extend(render_invariant_compatibility_view(config))
    return rendered


def render_invariant_compatibility_view(config: AgentMeshConfig) -> list[RenderedView]:
    """Render only the explicit, package-owned Markdown rules projection."""

    settings = config.decision_invariants
    if settings.markdown_mode == "off":
        return []
    with open_read_model(config) as snapshot:
        projection = build_invariant_projection(
            config,
            snapshot,
            paths=settings.selector_paths,
        )
    if projection.get("complete") is not True:
        raise InvariantCompatibilityViewError(
            "current rules are incomplete: " + "; ".join(projection.get("warnings", []))
        )
    cursor = projection["freshness"]["cursor"]
    selector_sha = str(cursor["selector_sha256"])
    projection_sha = str(cursor["projection_sha256"])
    event_seq = int(cursor["event_seq"])
    start = (
        "<!-- agent-mesh current rules: start version=1 "
        f"selector={selector_sha} projection={projection_sha} event_seq={event_seq} -->"
    )
    lines = [
        start,
        "## Agent Mesh current rules",
        "",
        "Generated read-only compatibility view. Canonical authority remains in Agent Mesh.",
        "",
    ]
    for item in projection["items"]:
        logical = item["logical_identity"]
        lines.append(
            f"- `{logical['decision_human_id']}:{logical['invariant_id']}` "
            f"[{item['tier']}; {item['effective_enforcement']}]: {item['rule']}"
        )
        lines.append(
            f"  - revision `{item['decision_revision_sha256']}`; item `{item['item_sha256']}`"
        )
        for pin in item["pinned_by"]:
            lines.append(
                f"  - pin `{pin['kind']}` `{pin['canonical_identifier']}` ({pin['resolution']})"
            )
    if not projection["items"]:
        lines.append("- _No authoritative structured rules match the configured paths._")
    lines.extend(["", _RULES_END])
    block = "\n".join(lines)

    relative = (
        settings.separate_path
        if settings.markdown_mode == "separate_file"
        else str(settings.managed_target)
    )
    target = config.project_root / relative
    existing = _safe_existing_rules_target(target)
    match = _owned_rules_block(existing)
    if match is not None and match[3] == projection_sha and match[2] == selector_sha:
        digest = hashlib.sha256(existing.encode("utf-8")).hexdigest()
        return [RenderedView(target=target, sha256_before=digest, sha256_after=digest)]
    if settings.markdown_mode == "separate_file":
        if existing and match is None:
            raise InvariantCompatibilityViewError(
                f"refusing to overwrite non-Agent-Mesh rules file: {relative}"
            )
        text = "# Agent Mesh current rules\n\n" + block + "\n"
    else:
        if not existing:
            raise InvariantCompatibilityViewError(
                f"managed rules target does not exist: {relative}"
            )
        if match is None:
            text = existing.rstrip() + "\n\n" + block + "\n"
        else:
            text = existing[: match[0]].rstrip() + "\n\n" + block
            suffix = existing[match[1] :].lstrip("\n")
            if suffix:
                text += "\n\n" + suffix
            if not text.endswith("\n"):
                text += "\n"
    return [_write_one(target, text)]


def _safe_existing_rules_target(target: Path) -> str:
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return ""
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        raise InvariantCompatibilityViewError(
            f"generated rules target is not a regular no-follow file: {target.name}"
        )
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    if not no_follow:
        raise InvariantCompatibilityViewError(
            "platform cannot safely open the generated rules target without following links"
        )
    if metadata.st_size > 2 * 1024 * 1024:
        raise InvariantCompatibilityViewError("generated rules target exceeds 2 MiB")
    descriptor = -1
    try:
        descriptor = os.open(target, os.O_RDONLY | no_follow | getattr(os, "O_CLOEXEC", 0))
        opened = os.fstat(descriptor)
        chunks: list[bytes] = []
        remaining = 2 * 1024 * 1024 + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        after = target.lstat()
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
        if identity(metadata) != identity(opened) or identity(opened) != identity(after):
            raise InvariantCompatibilityViewError(
                "generated rules target changed while being read"
            )
        if len(data) > 2 * 1024 * 1024:
            raise InvariantCompatibilityViewError("generated rules target exceeds 2 MiB")
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InvariantCompatibilityViewError(
            f"generated rules target cannot be read safely: {target.name}"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _owned_rules_block(text: str) -> tuple[int, int, str, str] | None:
    starts = list(_RULES_START_RE.finditer(text))
    end_count = text.count(_RULES_END)
    if not starts and end_count == 0:
        return None
    if len(starts) != 1 or end_count != 1:
        raise InvariantCompatibilityViewError(
            "generated rules target has malformed or ambiguous Agent Mesh markers"
        )
    end_start = text.find(_RULES_END, starts[0].end())
    if end_start < 0:
        raise InvariantCompatibilityViewError(
            "generated rules target has malformed or ambiguous Agent Mesh markers"
        )
    return (
        starts[0].start(),
        end_start + len(_RULES_END),
        starts[0].group(1),
        starts[0].group(2),
    )


def render_inbox(config: AgentMeshConfig) -> RenderedView:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        open_rows = conn.execute(
            "SELECT * FROM messages WHERE kind='request' AND status='open' "
            "ORDER BY created_utc DESC, event_seq DESC"
        ).fetchall()
        closed_rows = conn.execute(
            "SELECT * FROM messages WHERE kind='request' AND status!='open' "
            "ORDER BY COALESCE(resolved_utc, updated_utc) DESC, event_seq DESC LIMIT 100"
        ).fetchall()
        parts = ["# Inbox", "", "## Open Requests", ""]
        if open_rows:
            for row in open_rows:
                parts.extend(_request_block(conn, row))
        else:
            parts.extend(["_No open requests._", ""])
        parts.extend(["## Recent Closed Requests", ""])
        if closed_rows:
            for row in closed_rows:
                parts.extend(_request_block(conn, row))
        else:
            parts.extend(["_No recent closed requests._", ""])
        text = "\n".join(parts).rstrip() + "\n"
        targets = [config.views_dir / "inbox.md"]
        if config.compatibility_views.inbox:
            targets.append(config.compatibility_views.inbox)
        return _write_multi(targets, text)
    finally:
        conn.close()


def render_outboxes(config: AgentMeshConfig) -> list[RenderedView]:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        historical_senders = [
            row["sender"]
            for row in conn.execute(
                "SELECT DISTINCT sender FROM messages WHERE kind='response' ORDER BY sender"
            )
        ]
        senders = sorted(set(config.participants).union(historical_senders))
        rendered = []
        for sender in senders:
            rows = conn.execute(
                "SELECT * FROM messages WHERE kind='response' AND sender=? "
                "ORDER BY created_utc DESC, event_seq DESC",
                (sender,),
            ).fetchall()
            parts = [f"# Outbox: {sender}", ""]
            for row in rows:
                parts.extend(_response_block(conn, row))
            if not rows:
                parts.extend(["_No responses._", ""])
            text = "\n".join(parts).rstrip() + "\n"
            targets = [config.views_dir / f"outbox-{sender}.md"]
            compat = config.compatibility_views.outbox.get(sender)
            if compat:
                targets.append(compat)
            rendered.append(_write_multi(targets, text))
        return rendered
    finally:
        conn.close()


def render_log(config: AgentMeshConfig) -> RenderedView:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        rows = conn.execute(
            "SELECT id, kind, sender, sender_instance_id, thread_id, status, created_utc, event_seq "
            "FROM messages ORDER BY event_seq"
        ).fetchall()
        parts = ["# Message Log", ""]
        for row in rows:
            sender = public_message_sender(
                conn, str(row["sender"]), str(row["sender_instance_id"] or "")
            )
            parts.append(
                f"- {row['event_seq']}: {row['id']} ({row['kind']}) "
                f"from={sender} "
                f"thread={row['thread_id']} status={row['status']} "
                f"created={row['created_utc']}"
            )
        if not rows:
            parts.append("_No messages._")
        text = "\n".join(parts).rstrip() + "\n"
        targets = [config.views_dir / "message-log.md"]
        if config.compatibility_views.message_log:
            targets.append(config.compatibility_views.message_log)
        return _write_multi(targets, text)
    finally:
        conn.close()


def render_archive(config: AgentMeshConfig) -> list[RenderedView]:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        rows = conn.execute(
            "SELECT * FROM messages WHERE kind='request' AND status!='open' "
            "ORDER BY created_utc DESC, event_seq DESC"
        ).fetchall()
        archive_dir = config.compatibility_views.archive_dir or config.archive_dir
        target = archive_dir / "inbox-all.md"
        parts = ["# Archive: Inbox", ""]
        for row in rows:
            parts.extend(_request_block(conn, row))
        if not rows:
            parts.extend(["_No archived requests._", ""])
        return [_write_one(target, "\n".join(parts).rstrip() + "\n")]
    finally:
        conn.close()


def render_decisions(config: AgentMeshConfig) -> list[RenderedView]:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        rows = conn.execute("SELECT * FROM decisions ORDER BY human_id").fetchall()
        rendered = []
        decisions_dir = config.views_dir / "decisions"
        for row in rows:
            meta = json_loads(row["meta_json"], {})
            if not isinstance(meta, dict):
                meta = {}
            lineage = decision_lineage_summary(meta)
            supersedes = _decision_human_id(conn, row["supersedes"])
            superseded_by = _decision_human_id(conn, row["superseded_by"])
            parts = [
                f"# {row['human_id']} — {row['title']}",
                "",
                f"- tier: {row['tier']}",
                f"- tier_valid: {str(bool(row['tier_valid'])).lower()}",
                f"- status: {row['status']}",
                f"- applicability_scope: {row['applicability_scope']}",
                f"- enforcement_mode: {row['enforcement_mode']}",
                f"- owner: {row['owner'] or ''}",
            ]
            revision_sha = decision_revision_sha_from_projection(conn, row)
            review_progress = decision_review_progress(meta, revision_sha)
            parts.append(f"- revision_sha: {revision_sha}")
            if review_progress["approval_binding"] == "legacy_pre_authoring_digest":
                parts.extend(
                    [
                        f"- approved_revision_sha: {review_progress['approval_revision_sha']}",
                        "- approval_binding: legacy_pre_authoring_digest",
                    ]
                )
            if row["drift_risk"]:
                parts.append(f"- drift_risk: {row['drift_risk']}")
            if row["last_verified_utc"]:
                parts.append(f"- last_verified_utc: {row['last_verified_utc']}")
            parts.append("")
            if not row["tier_valid"]:
                parts.extend(
                    [
                        "> WARNING: Historical invalid tier. The canonical event was not rewritten.",
                        "",
                    ]
                )
            parts.append("## Lineage")
            if row["parent_human_id"]:
                parts.append(f"- parent_human_id: {row['parent_human_id']}")
            if supersedes:
                parts.append(f"- supersedes: {supersedes}")
            if superseded_by:
                parts.append(f"- superseded_by: {superseded_by}")
            parts.extend(
                [
                    f"- content_revisions: {lineage.content_revisions}",
                    f"- revisit_annotations: {lineage.revisit_annotations}",
                    "",
                    "## Applicability",
                ]
            )
            applicability_rows = conn.execute(
                "SELECT kind, pattern FROM decision_globs WHERE dec_ulid=? ORDER BY kind, pattern",
                (row["dec_ulid"],),
            ).fetchall()
            if applicability_rows:
                for item in applicability_rows:
                    parts.append(f"- {item['kind']}: `{item['pattern']}`")
            else:
                parts.append("- _No path filters._")
            parts.extend(["", "## Assumptions"])
            assumption_rows = conn.execute(
                "SELECT assumption_id, status, text, references_json "
                "FROM decision_assumptions "
                "WHERE dec_ulid=? ORDER BY rowid",
                (row["dec_ulid"],),
            ).fetchall()
            if assumption_rows:
                for item in assumption_rows:
                    suffix = ""
                    references = json_loads(item["references_json"], [])
                    if isinstance(references, list) and references:
                        suffix = " (references: " + ", ".join(
                            str(ref) for ref in references
                        ) + ")"
                    parts.append(
                        f"- assumption {item['assumption_id']} "
                        f"[{item['status']}]: {item['text']}{suffix}"
                    )
            else:
                parts.append("- _No assumptions._")
            parts.extend(["", "## Evidence"])
            evidence_rows = conn.execute(
                "SELECT evidence_kind, ref_value FROM decision_evidence "
                "WHERE dec_ulid=? ORDER BY evidence_kind, ref_value",
                (row["dec_ulid"],),
            ).fetchall()
            if evidence_rows:
                for item in evidence_rows:
                    parts.append(f"- evidence {item['evidence_kind']}: {item['ref_value']}")
            else:
                parts.append("- _No evidence._")
            parts.extend(["", "## Structured invariants"])
            invariant_rows = conn.execute(
                "SELECT invariant_id, invariant_json FROM decision_invariants "
                "WHERE dec_ulid=? ORDER BY ordinal, invariant_id",
                (row["dec_ulid"],),
            ).fetchall()
            if invariant_rows:
                for item in invariant_rows:
                    invariant = json_loads(item["invariant_json"], {})
                    parts.append(
                        f"- `{item['invariant_id']}`: {invariant.get('rule', '')}"
                    )
                    for pin in invariant.get("pinned_by", []):
                        if isinstance(pin, dict):
                            parts.append(
                                "  - pin: `"
                                + str(pin.get("kind") or "unknown")
                                + "` `"
                                + json.dumps(
                                    pin,
                                    ensure_ascii=False,
                                    sort_keys=True,
                                    separators=(",", ":"),
                                )
                                + "`"
                            )
            else:
                parts.append("- _No structured invariants._")
            parts.extend(["", "## Review Policy"])
            review_policy = normalize_decision_review_policy(
                meta.get("review_policy", {}), allow_extensions=True
            )
            if review_policy:
                parts.append(
                    "- required_reviewers: "
                    + ", ".join(review_policy["required_reviewers"])
                )
                parts.append(f"- approval_quorum: {review_policy['approval_quorum']}")
            else:
                parts.append("- _No reviewer quorum._")
            parts.extend(
                [
                    "",
                    "## Verification",
                ]
            )
            verification_rows = conn.execute(
                "SELECT command, execution_mode, expected_signal, "
                "last_verified_utc, last_outcome "
                "FROM decision_verifications WHERE dec_ulid=? ORDER BY command",
                (row["dec_ulid"],),
            ).fetchall()
            if verification_rows:
                for item in verification_rows:
                    parts.append(
                        f"- {item['last_outcome'] or 'never'} "
                        f"{item['last_verified_utc'] or ''}: `{item['command']}` "
                        f"(expected: {item['expected_signal']}; "
                        f"mode: {item['execution_mode']})"
                    )
            else:
                parts.append("- _No verification commands._")
            parts.extend(
                [
                    "",
                    "## Context",
                    str(meta.get("context", "")),
                    "",
                    "## Decision",
                    _decision_body(config, row) or str(meta.get("decision", "")),
                    "",
                ]
            )
            rendered.append(_write_one(decisions_dir / f"{row['human_id']}.md", "\n".join(parts)))
        return rendered
    finally:
        conn.close()


def _decision_human_id(conn, dec_ulid: str | None) -> str:
    if not dec_ulid:
        return ""
    row = conn.execute("SELECT human_id FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    return str(row["human_id"]) if row else "[unresolved decision]"


def locate_message(config: AgentMeshConfig, message_id: str) -> tuple[Path, int, int] | None:
    candidates = [
        config.views_dir / "inbox.md",
        config.views_dir / "message-log.md",
        config.archive_dir / "inbox-all.md",
    ]
    candidates.extend(config.views_dir.glob("outbox-*.md"))
    if config.compatibility_views.inbox:
        candidates.append(config.compatibility_views.inbox)
    if config.compatibility_views.message_log:
        candidates.append(config.compatibility_views.message_log)
    candidates.extend(config.compatibility_views.outbox.values())
    if config.compatibility_views.archive_dir:
        candidates.append(config.compatibility_views.archive_dir / "inbox-all.md")

    for path in candidates:
        found = _find_heading(path, message_id)
        if found:
            return found
    return None


def _request_block(conn, row) -> list[str]:
    body = body_from_message_row(row)
    meta = json_loads(row["meta_json"], {})
    recipients = public_message_recipients(
        conn,
        json_loads(row["recipients_json"], []),
        json_loads(row["recipient_instance_ids_json"], []),
    )
    sender = public_message_sender(
        conn, str(row["sender"]), str(row["sender_instance_id"] or "")
    )
    return _projection_marker(row, meta) + [
        f"### {row['id']}",
        f"- created_utc: {row['created_utc']}",
        f"- from: {sender}",
        f"- to: {', '.join(recipients)}",
        f"- feature: {row['feature_id']}",
        f"- workflow_origin: {row['workflow_origin'] or ''}",
        f"- status: {row['status']}",
        f"- title: {row['title']}",
        "",
        "#### Message",
        body,
        "",
        "#### Resolution",
        f"- {row['resolution'] or 'pending'}",
        "",
    ]


def _response_block(conn, row) -> list[str]:
    body = body_from_message_row(row)
    meta = json_loads(row["meta_json"], {})
    sender = public_message_sender(
        conn, str(row["sender"]), str(row["sender_instance_id"] or "")
    )
    return _projection_marker(row, meta) + [
        f"### {row['id']}",
        f"- created_utc: {row['created_utc']}",
        f"- from: {sender}",
        f"- request_id: {row['request_id']}",
        f"- summary: {row['summary']}",
        f"- workflow_origin: {row['workflow_origin'] or ''}",
        "",
        "#### Details",
        body,
        "",
    ]


def _projection_marker(row, meta: dict) -> list[str]:
    marker: dict[str, object] = {"canonical_event": row["id"]}
    source_refs = meta.get("source_context_refs")
    if isinstance(source_refs, list) and source_refs:
        first_ref = source_refs[0]
        if isinstance(first_ref, dict) and first_ref.get("channel"):
            marker["source_channel"] = first_ref["channel"]
    if meta.get("source_context_status"):
        marker["source_context_status"] = meta["source_context_status"]
    if meta.get("body_authority"):
        marker["body_authority"] = meta["body_authority"]
    if meta.get("body_fidelity"):
        marker["body_fidelity"] = meta["body_fidelity"]

    if len(marker) == 1:
        return []
    if meta.get("parent_id"):
        marker["parent_id"] = meta["parent_id"]
    fields = " ".join(f"{key}={_marker_value(value)}" for key, value in marker.items())
    return [f"<!-- agent-mesh: projection {fields} -->"]


def _marker_value(value: object) -> str:
    text = re.sub(r"\s+", "_", str(value).strip())
    return text.replace("--", "-_").replace(">", "&gt;")


def _decision_body(config: AgentMeshConfig, row) -> str:
    body_path = row["body_path"]
    if not body_path:
        return ""
    for path in (config.agent_dir / body_path, config.project_root / body_path):
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
    return ""


def _write_multi(targets: list[Path], text: str) -> RenderedView:
    first_result: RenderedView | None = None
    for target in targets:
        result = _write_one(target, text)
        if first_result is None:
            first_result = result
    assert first_result is not None
    return first_result


def _write_one(target: Path, text: str) -> RenderedView:
    before = _sha256_path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    _fsync_file(tmp)
    os.replace(tmp, target)
    _fsync_dir(target.parent)
    after = _sha256_path(target)
    return RenderedView(target=target, sha256_before=before, sha256_after=after)


def _sha256_path(path: Path) -> str:
    if not path.exists():
        return hashlib.sha256(b"").hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _find_heading(path: Path, message_id: str) -> tuple[Path, int, int] | None:
    if not path.exists():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    start = None
    for index, line in enumerate(lines, start=1):
        if line.strip() == f"### {message_id}":
            start = index
            break
    if start is None:
        return None
    end = len(lines)
    for index in range(start + 1, len(lines) + 1):
        if lines[index - 1].startswith("### "):
            end = index - 1
            break
    return path, start, end


def _fsync_file(path: Path) -> None:
    with path.open("rb") as handle:
        os.fsync(handle.fileno())


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
