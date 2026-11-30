"""Bounded read model for triaging legacy imported decision proposals."""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from agent_mesh.core.decision_applicability import (
    evaluate_decision_applicability,
    normalize_candidate_paths,
)
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.store.sqlite import json_loads, resolve_decision


DECISION_IMPORT_TRIAGE_SCHEMA = "agent-mesh.decision-import-triage.v1"
MAX_IMPORT_TRIAGE_CANDIDATES = 500
MAX_IMPORT_TRIAGE_MESSAGES = 500
MAX_IMPORT_TRIAGE_SELECTION = 50
IMPORT_BATCH_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_DECISION_CITATION_RE = re.compile(r"(?<![A-Za-z0-9])D[0-9]{3}(?:-[A-Z0-9]+)*(?![A-Za-z0-9])")


class DecisionImportTriageError(ValueError):
    """Raised when an import-triage request is invalid or exceeds its bounds."""


def normalize_import_batch_id(value: Any) -> str:
    """Validate one stable canonical import batch identifier."""

    if not isinstance(value, str):
        raise DecisionImportTriageError("import_batch_id must be a string")
    normalized = value.strip()
    if normalized != value or not IMPORT_BATCH_ID_RE.fullmatch(normalized):
        raise DecisionImportTriageError(
            "import_batch_id must be 1-128 letters, digits, dot, colon, underscore, or hyphen"
        )
    return normalized


def decision_import_provenance(row: sqlite3.Row, meta: dict[str, Any]) -> dict[str, str] | None:
    """Return canonical provenance or a labelled historical compatibility inference."""

    raw_batch = meta.get("import_batch_id")
    if isinstance(raw_batch, str) and raw_batch:
        try:
            batch_id = normalize_import_batch_id(raw_batch)
        except DecisionImportTriageError:
            return None
        return {"kind": "canonical", "import_batch_id": batch_id}
    dec_ulid = str(row["dec_ulid"])
    if dec_ulid.startswith("dec_legacy"):
        return {"kind": "compatibility_inferred", "import_batch_id": ""}
    return None


def _candidate_rows(conn: sqlite3.Connection) -> tuple[list[sqlite3.Row], int]:
    rows = conn.execute(
        "SELECT * FROM decisions WHERE status='proposed' "
        "AND (meta_json LIKE '%\"import_batch_id\"%' OR dec_ulid LIKE 'dec_legacy%') "
        "ORDER BY human_id ASC LIMIT ?",
        (MAX_IMPORT_TRIAGE_CANDIDATES + 1,),
    ).fetchall()
    candidates: list[sqlite3.Row] = []
    for row in rows:
        meta = json_loads(row["meta_json"], {})
        if isinstance(meta, dict) and decision_import_provenance(row, meta) is not None:
            candidates.append(row)
    omitted = max(0, len(candidates) - MAX_IMPORT_TRIAGE_CANDIDATES)
    return candidates[:MAX_IMPORT_TRIAGE_CANDIDATES], omitted


def _recent_citing_threads(
    conn: sqlite3.Connection,
    candidates: dict[str, sqlite3.Row],
) -> dict[str, set[str]]:
    messages = conn.execute(
        "SELECT id, thread_id, title, summary, body_preview FROM messages "
        "ORDER BY event_seq DESC, id DESC LIMIT ?",
        (MAX_IMPORT_TRIAGE_MESSAGES,),
    ).fetchall()
    if not messages:
        return {dec_ulid: set() for dec_ulid in candidates}
    message_ids = [str(row["id"]) for row in messages]
    placeholders = ",".join("?" for _ in message_ids)
    refs = conn.execute(
        f"SELECT message_id, ref_type, ref_value FROM message_refs "
        f"WHERE message_id IN ({placeholders})",
        message_ids,
    ).fetchall()
    refs_by_message: dict[str, set[str]] = {}
    for ref in refs:
        raw_value = str(ref["ref_value"] or "").strip()
        if str(ref["ref_type"] or "") == "decision":
            value = raw_value
        elif raw_value.startswith("decision:"):
            value = raw_value.partition(":")[2]
        elif _DECISION_CITATION_RE.fullmatch(raw_value):
            value = raw_value
        else:
            continue
        refs_by_message.setdefault(str(ref["message_id"]), set()).add(value)

    threads: dict[str, set[str]] = {dec_ulid: set() for dec_ulid in candidates}
    for message in messages:
        identifiers = set(refs_by_message.get(str(message["id"]), set()))
        preview = "\n".join(
            str(message[field] or "") for field in ("title", "summary", "body_preview")
        )
        identifiers.update(match.group(0) for match in _DECISION_CITATION_RE.finditer(preview))
        for identifier in identifiers:
            dec_ulid = resolve_decision(conn, identifier)
            if dec_ulid in candidates:
                threads[dec_ulid].add(str(message["thread_id"]))
    return threads


def build_decision_import_triage(
    conn: sqlite3.Connection,
    *,
    repository: dict[str, Any],
    changed_paths: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Build one bounded, mutation-free imported-proposal triage projection."""

    normalized_paths = list(normalize_candidate_paths(changed_paths))
    rows, omitted_candidates = _candidate_rows(conn)
    by_ulid = {str(row["dec_ulid"]): row for row in rows}
    citing_threads = _recent_citing_threads(conn, by_ulid)
    changed_matches: dict[str, list[str]] = {dec_ulid: [] for dec_ulid in by_ulid}
    if normalized_paths:
        _, applicable = evaluate_decision_applicability(
            conn,
            normalized_paths,
            lifecycle_statuses={"proposed"},
        )
        human_to_ulid = {str(row["human_id"]): dec_ulid for dec_ulid, row in by_ulid.items()}
        for item in applicable:
            dec_ulid = human_to_ulid.get(str(item.get("id") or ""))
            if dec_ulid is None:
                continue
            changed_matches[dec_ulid] = sorted(
                {
                    str(match["path"])
                    for match in item.get("matches", [])
                    if isinstance(match, dict) and match.get("path") is not None
                }
            )

    candidates: list[dict[str, Any]] = []
    for row in rows:
        dec_ulid = str(row["dec_ulid"])
        meta = json_loads(row["meta_json"], {})
        if not isinstance(meta, dict):
            meta = {}
        provenance = decision_import_provenance(row, meta)
        if provenance is None:  # Defensive: candidate query and parser must agree.
            continue
        affected = [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='affected' ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        scope = str(row["applicability_scope"] or "manual")
        path_metadata = (
            "present" if affected else "repository_scope" if scope == "repository" else "missing"
        )
        thread_ids = sorted(citing_threads.get(dec_ulid, set()))
        matched_paths = changed_matches.get(dec_ulid, [])
        candidates.append(
            {
                "id": str(row["human_id"]),
                "title": str(row["title"]),
                "tier": str(row["tier"]),
                "owner": str(row["owner"] or ""),
                "body_sha": str(row["body_sha"] or ""),
                "revision_sha": decision_revision_sha_from_projection(conn, row),
                "provenance": provenance,
                "applicability_scope": scope,
                "path_metadata": path_metadata,
                "affected_code_globs": affected,
                "citing_thread_count": len(thread_ids),
                "citing_thread_ids": thread_ids,
                "changed_path_match_count": len(matched_paths),
                "changed_path_matches": matched_paths,
            }
        )
    candidates.sort(
        key=lambda item: (
            -int(item["citing_thread_count"]),
            -int(item["changed_path_match_count"]),
            str(item["id"]).encode("utf-8"),
        )
    )
    return {
        "schema": DECISION_IMPORT_TRIAGE_SCHEMA,
        "privacy_class": "project_private",
        "complete": True,
        "repository": dict(repository),
        "request": {"changed_paths": normalized_paths},
        "limits": {
            "candidates": MAX_IMPORT_TRIAGE_CANDIDATES,
            "recent_messages": MAX_IMPORT_TRIAGE_MESSAGES,
            "mutation_selection": MAX_IMPORT_TRIAGE_SELECTION,
        },
        "candidate_count": len(candidates),
        "omitted_candidates": omitted_candidates,
        "candidates": candidates,
    }
