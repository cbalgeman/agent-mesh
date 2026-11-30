"""Bounded cross-register search over one verified read-model snapshot."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.hashing import canonical_json


SEARCH_SCHEMA = "agent-mesh.search-results.v1"
SEARCH_DOMAINS = (
    "messages",
    "backlog",
    "decisions",
    "handoffs",
    "rulings",
    "human-actions",
    "documents",
)
SEARCH_AVAILABLE_DOMAINS = SEARCH_DOMAINS[:-1]
DEFAULT_SEARCH_RESULTS = 20
MAX_SEARCH_RESULTS = 100
DEFAULT_SEARCH_OUTPUT_BYTES = 16 * 1024
MIN_SEARCH_OUTPUT_BYTES = 2 * 1024
MAX_SEARCH_OUTPUT_BYTES = 64 * 1024
MAX_SEARCH_QUERY_BYTES = 256
MAX_SEARCH_SNIPPET_CHARS = 240


class SearchRequestError(ValueError):
    """Raised when a search selector or output bound is invalid."""


@dataclass(frozen=True)
class _DomainSpec:
    table: str
    id_column: str
    fields: tuple[str, ...]
    snippet_fields: tuple[str, ...]
    state_column: str
    occurred_column: str
    inspect_argv: tuple[str, ...]
    workbench_view: str
    workbench_record_type: str


_SPECS = {
    "messages": _DomainSpec(
        table="messages",
        id_column="id",
        fields=(
            "id",
            "title",
            "summary",
            "body_preview",
            "sender",
            "feature_id",
            "workflow_origin",
        ),
        snippet_fields=("title", "summary", "body_preview", "id"),
        state_column="status",
        occurred_column="updated_utc",
        inspect_argv=("agent-q", "packet", "--id"),
        workbench_view="messages",
        workbench_record_type="message",
    ),
    "backlog": _DomainSpec(
        table="backlog_items",
        id_column="id",
        fields=(
            "id",
            "title",
            "summary",
            "root_cause_summary",
            "notes",
            "lane",
            "priority",
            "owner_hint",
            "architectural_category",
            "launch_scope",
            "release_phase",
            "production_state",
            "disposition",
            "refs_json",
            "meta_json",
        ),
        snippet_fields=("title", "summary", "root_cause_summary", "notes", "id"),
        state_column="status",
        occurred_column="updated_utc",
        inspect_argv=("agent-q", "backlog", "get"),
        workbench_view="backlog",
        workbench_record_type="backlog",
    ),
    "decisions": _DomainSpec(
        table="decisions",
        id_column="human_id",
        fields=("human_id", "title", "owner", "tier", "status", "meta_json"),
        snippet_fields=("title", "human_id"),
        state_column="status",
        occurred_column="proposed_utc",
        inspect_argv=("agent-q", "decisions", "show"),
        workbench_view="decisions",
        workbench_record_type="decision",
    ),
    "handoffs": _DomainSpec(
        table="handoffs",
        id_column="handoff_id",
        fields=(
            "handoff_id",
            "lane",
            "objective",
            "verified_completed_summary",
            "stop_line",
            "next_safe_action",
            "open_questions_json",
            "refs_json",
            "assumptions_json",
            "risks_json",
            "unverified_notes_json",
            "context_json",
        ),
        snippet_fields=(
            "objective",
            "verified_completed_summary",
            "stop_line",
            "next_safe_action",
            "handoff_id",
        ),
        state_column="lane",
        occurred_column="created_utc",
        inspect_argv=("agent-q", "handoff", "read"),
        workbench_view="handoffs",
        workbench_record_type="handoff",
    ),
    "rulings": _DomainSpec(
        table="agent_rulings",
        id_column="ruling_id",
        fields=(
            "ruling_id",
            "request_id",
            "question",
            "ruling",
            "author",
            "disposition",
            "lifecycle_state",
            "revisit_condition",
            "rationale",
            "expected_consequence",
            "verification",
            "assumptions_json",
            "alternatives_json",
            "evidence_refs_json",
        ),
        snippet_fields=("question", "ruling", "rationale", "ruling_id"),
        state_column="lifecycle_state",
        occurred_column="updated_utc",
        inspect_argv=("agent-q", "rulings", "show"),
        workbench_view="decisions",
        workbench_record_type="ruling",
    ),
    "human-actions": _DomainSpec(
        table="human_actions",
        id_column="action_id",
        fields=(
            "action_id",
            "recipient",
            "kind",
            "reason",
            "ask",
            "recommendation",
            "consequence",
            "state",
            "attention_code",
            "response_text",
            "local_assumptions_json",
            "evidence_refs_json",
            "blockers_json",
        ),
        snippet_fields=("ask", "reason", "recommendation", "consequence", "action_id"),
        state_column="state",
        occurred_column="updated_utc",
        inspect_argv=("agent-q", "human-actions", "show"),
        workbench_view="needs-you",
        workbench_record_type="human_action",
    ),
}


def normalize_search_domains(values: Iterable[str]) -> tuple[str, ...]:
    """Return a stable, deduplicated domain list without widening invalid input."""

    requested = tuple(values)
    if not requested:
        return SEARCH_AVAILABLE_DOMAINS
    unknown = sorted(set(requested) - set(SEARCH_DOMAINS))
    if unknown:
        raise SearchRequestError(f"unsupported search domain: {unknown[0]}")
    return tuple(domain for domain in SEARCH_DOMAINS if domain in requested)


def validate_search_request(
    *, query: str, mode: str, limit: int, max_bytes: int
) -> str:
    normalized = str(query).strip()
    if not normalized:
        raise SearchRequestError("search query must not be empty")
    if len(normalized.encode("utf-8")) > MAX_SEARCH_QUERY_BYTES:
        raise SearchRequestError(
            f"search query exceeds the {MAX_SEARCH_QUERY_BYTES}-byte bound"
        )
    if mode not in {"exact", "text"}:
        raise SearchRequestError(f"unsupported search mode: {mode}")
    if not 1 <= limit <= MAX_SEARCH_RESULTS:
        raise SearchRequestError(
            f"search result limit must be between 1 and {MAX_SEARCH_RESULTS}"
        )
    if not MIN_SEARCH_OUTPUT_BYTES <= max_bytes <= MAX_SEARCH_OUTPUT_BYTES:
        raise SearchRequestError(
            "search output byte bound must be between "
            f"{MIN_SEARCH_OUTPUT_BYTES} and {MAX_SEARCH_OUTPUT_BYTES}"
        )
    return normalized


def build_search_report(
    conn: sqlite3.Connection,
    *,
    query: str,
    mode: str,
    domains: tuple[str, ...],
    limit: int,
    max_bytes: int,
    project_key: str,
    store_id: str,
    event_seq: int,
    projection_version: str,
    read_model: str,
    document_search: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Search supported projections and return one JSON-byte-bounded report."""

    normalized = validate_search_request(
        query=query, mode=mode, limit=limit, max_bytes=max_bytes
    )
    normalized_domains = normalize_search_domains(domains)
    counts: dict[str, dict[str, Any]] = {}
    candidates: list[dict[str, Any]] = []
    for domain in normalized_domains:
        if domain == "documents":
            if document_search is not None:
                matched = int(document_search.get("matched") or 0)
                document_results = list(document_search.get("results") or [])
                counts[domain] = {
                    "available": True,
                    "matched": matched,
                    "returned": 0,
                    "omitted": matched,
                }
                if document_search.get("complete") is not True:
                    probe = document_search.get("exact_path_probe")
                    probe = probe if isinstance(probe, Mapping) else {}
                    diagnostics: list[str] = []
                    authorization_missing = probe.get("authorization_missing") is True
                    if authorization_missing:
                        diagnostics.append("exact_path_authorization_missing")
                    if type(probe.get("unavailable")) is int and probe["unavailable"] > 0:
                        diagnostics.append("exact_path_root_unavailable")
                    if type(probe.get("omitted_roots")) is int and probe["omitted_roots"] > 0:
                        diagnostics.append("exact_path_roots_omitted")
                    if matched > len(document_results):
                        diagnostics.append("document_results_omitted")
                    allowed_source_diagnostics = {
                        "registry_member_unavailable",
                        "registry_member_invalid",
                        "document_index_roots_omitted",
                        "document_index_root_unavailable",
                    }
                    source_diagnostics = document_search.get("source_diagnostics")
                    if isinstance(source_diagnostics, (tuple, list)):
                        diagnostics.extend(
                            code for code in source_diagnostics
                            if isinstance(code, str)
                            and code in allowed_source_diagnostics
                            and code not in diagnostics
                        )
                    counts[domain].update(
                        complete=False,
                        authorization_missing=authorization_missing,
                        diagnostics=diagnostics or ["document_search_incomplete"],
                    )
                candidates.extend(
                    {
                        "domain": "documents",
                        "id": str(item.get("document_id") or ""),
                        "state": str(item.get("availability") or "unknown"),
                        "occurred_utc": str(item.get("updated_utc") or ""),
                        "event_seq": 0,
                        "revision_sha256": str(
                            item.get("revision_sha256")
                            or item.get("content_sha256")
                            or ""
                        ),
                        "snippet": str(item.get("snippet") or item.get("title") or "")[:MAX_SEARCH_SNIPPET_CHARS],
                        "inspect_argv": [
                            "agent-q",
                            "search",
                            str(item.get("document_id") or ""),
                            "--domain",
                            "documents",
                            "--json",
                        ],
                        "workbench_argv": [
                            "agent-mesh",
                            "workbench",
                            "link",
                            "--repo-id",
                            store_id,
                            "--view",
                            "library",
                            "--record-type",
                            "document",
                            "--record",
                            str(item.get("document_id") or ""),
                        ],
                    }
                    for item in document_results
                    if str(item.get("document_id") or "")
                )
                continue
            counts[domain] = {
                "available": False,
                "matched": 0,
                "returned": 0,
                "omitted": 0,
                "diagnostic": (
                    "registered document search is unavailable until the document-library "
                    "registry is configured"
                ),
            }
            continue
        spec = _SPECS[domain]
        predicate, params = _search_predicate(spec.fields, normalized, mode)
        matched = int(
            conn.execute(
                f"SELECT COUNT(*) FROM {spec.table} WHERE {predicate}",  # noqa: S608
                params,
            ).fetchone()[0]
        )
        counts[domain] = {
            "available": True,
            "matched": matched,
            "returned": 0,
            "omitted": matched,
        }
        if not matched:
            continue
        if domain in {"backlog", "decisions"}:
            selected = "*"
        else:
            revision_column = "body_sha" if domain == "messages" else "revision_sha256"
            selected = ", ".join(
                dict.fromkeys(
                    (
                        spec.id_column,
                        spec.state_column,
                        spec.occurred_column,
                        "event_seq",
                        revision_column,
                        *spec.fields,
                    )
                )
            )
        rows = conn.execute(
            f"SELECT {selected} FROM {spec.table} WHERE {predicate} "  # noqa: S608
            f"ORDER BY event_seq DESC, {spec.id_column} ASC LIMIT ?",
            (*params, limit),
        ).fetchall()
        candidates.extend(
            _public_result(
                conn,
                row,
                domain=domain,
                spec=spec,
                query=normalized,
                mode=mode,
                store_id=store_id,
            )
            for row in rows
        )

    candidates.sort(
        key=lambda item: (
            -int(item["event_seq"]),
            SEARCH_DOMAINS.index(str(item["domain"])),
            str(item["id"]),
        )
    )
    report: dict[str, Any] = {
        "schema": SEARCH_SCHEMA,
        "privacy_class": "project_private",
        "complete": True,
        "project": {
            "key": project_key,
            "store_id": store_id,
            "event_seq": event_seq,
            "projection_version": projection_version,
            "read_model": read_model,
        },
        "request": {
            "query": normalized,
            "mode": mode,
            "domains": list(normalized_domains),
            "limit": limit,
            "max_bytes": max_bytes,
        },
        "counts": counts,
        "results": [],
        "truncated_by": [],
        "rendered_bytes": 0,
    }
    for candidate in candidates[:limit]:
        report["results"].append(candidate)
        counts[str(candidate["domain"])]["returned"] += 1
        counts[str(candidate["domain"])]["omitted"] -= 1
        _finalize_report(
            report,
            total_matches=sum(
                int(count["matched"])
                for count in counts.values()
                if count["available"]
            ),
            limit=limit,
        )
        if len(_encoded(report)) > max_bytes:
            report["results"].pop()
            counts[str(candidate["domain"])]["returned"] -= 1
            counts[str(candidate["domain"])]["omitted"] += 1
            break
    _finalize_report(
        report,
        total_matches=sum(
            int(count["matched"])
            for count in counts.values()
            if count["available"]
        ),
        limit=limit,
    )
    if len(_encoded(report)) > max_bytes:
        raise SearchRequestError(
            "search metadata exceeds the requested output byte bound; select fewer domains"
        )
    return report


def render_search_json(report: dict[str, Any]) -> str:
    """Render exactly the byte-bounded machine representation measured in the report."""

    _stabilize_rendered_bytes(report)
    return _encoded(report).decode("utf-8")


def render_search_text(report: dict[str, Any]) -> str:
    """Render a compact bounded digest from the same report."""

    project = report["project"]
    lines = [
        f"project {project['key']} [{project['store_id']}] at event {project['event_seq']}",
        f"{len(report['results'])} result(s); complete={str(report['complete']).lower()}",
    ]
    for item in report["results"]:
        lines.append(
            f"{item['domain']}\t{item['id']}\t{item['state']}\t{item['snippet']}"
        )
    for domain, count in report["counts"].items():
        if not count["available"]:
            lines.append(f"{domain}: unavailable: {count['diagnostic']}")
        else:
            if count.get("complete") is False:
                lines.append(f"{domain}: incomplete: {', '.join(count['diagnostics'])}")
            if count["omitted"]:
                lines.append(f"{domain}: {count['omitted']} matching result(s) omitted")
    if report["truncated_by"]:
        lines.append("truncated_by: " + ", ".join(report["truncated_by"]))
    maximum = int(report["request"]["max_bytes"])
    rendered: list[str] = []
    for line in lines:
        candidate = "\n".join((*rendered, line)) + "\n"
        if len(candidate.encode("utf-8")) > maximum:
            marker = "output truncated at byte bound\n"
            if len(("\n".join(rendered) + "\n" + marker).encode("utf-8")) <= maximum:
                rendered.append(marker.rstrip())
            break
        rendered.append(line)
    return "\n".join(rendered) + "\n"


def _search_predicate(
    fields: tuple[str, ...], query: str, mode: str
) -> tuple[str, tuple[str, ...]]:
    if mode == "exact":
        clauses = tuple(f"lower(COALESCE({field}, '')) = lower(?)" for field in fields)
    else:
        clauses = tuple(
            f"instr(lower(COALESCE({field}, '')), lower(?)) > 0" for field in fields
        )
    return "(" + " OR ".join(clauses) + ")", tuple(query for _ in fields)


def _public_result(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    domain: str,
    spec: _DomainSpec,
    query: str,
    mode: str,
    store_id: str,
) -> dict[str, Any]:
    identifier = str(row[spec.id_column])
    snippet = identifier
    for field in spec.snippet_fields:
        value = _one_line(row[field])
        if not value:
            continue
        matched = (
            value.casefold() == query.casefold()
            if mode == "exact"
            else query.casefold() in value.casefold()
        )
        if matched:
            snippet = value
            break
    if snippet == identifier:
        for field in spec.snippet_fields:
            value = _one_line(row[field])
            if value and value != identifier:
                snippet = value
                break
    return {
        "domain": domain,
        "id": identifier,
        "revision_sha256": _result_revision_sha256(conn, row, domain=domain),
        "state": _one_line(row[spec.state_column]),
        "occurred_utc": _one_line(row[spec.occurred_column]),
        "event_seq": int(row["event_seq"]),
        "snippet": snippet[:MAX_SEARCH_SNIPPET_CHARS],
        "inspect_argv": [*spec.inspect_argv, identifier],
        "workbench_argv": [
            "agent-mesh",
            "workbench",
            "link",
            "--repo-id",
            store_id,
            "--view",
            spec.workbench_view,
            "--record-type",
            spec.workbench_record_type,
            "--record",
            identifier,
        ],
    }


def _result_revision_sha256(
    conn: sqlite3.Connection, row: sqlite3.Row, *, domain: str
) -> str:
    """Return the exact digest accepted by a canonical_reference for this row."""

    if domain == "messages":
        return str(row["body_sha"])
    if domain == "decisions":
        return decision_revision_sha_from_projection(conn, row)
    if domain == "backlog":
        material = {
            key: row[key]
            for key in row.keys()
            if key not in {"event_seq", "updated_utc"}
        }
        return hashlib.sha256(
            b"agent-mesh.backlog-projection-ref.v1\0" + canonical_json(material)
        ).hexdigest()
    return str(row["revision_sha256"])


def _one_line(value: Any) -> str:
    return " ".join(
        "".join(character if character.isprintable() else " " for character in str(value or "")).split()
    )


def _finalize_report(
    report: dict[str, Any], *, total_matches: int, limit: int
) -> None:
    reasons: list[str] = []
    if total_matches > limit:
        reasons.append("row_limit")
    if any(
        count["available"] and count["omitted"]
        for count in report["counts"].values()
    ):
        if len(report["results"]) < min(total_matches, limit):
            reasons.append("byte_limit")
    if any(not count["available"] for count in report["counts"].values()):
        reasons.append("unavailable_domain")
    if any(count.get("complete") is False for count in report["counts"].values()):
        reasons.append("incomplete_domain")
    report["truncated_by"] = reasons
    report["complete"] = not reasons
    _stabilize_rendered_bytes(report)


def _stabilize_rendered_bytes(report: dict[str, Any]) -> None:
    for _ in range(8):
        size = len(_encoded(report))
        if report.get("rendered_bytes") == size:
            return
        report["rendered_bytes"] = size


def _encoded(report: dict[str, Any]) -> bytes:
    return json.dumps(report, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
