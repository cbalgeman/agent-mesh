"""Validated, token-free Workbench route construction."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping
from urllib.parse import SplitResult, parse_qsl, urlencode, urlsplit, urlunsplit


WORKBENCH_ROUTE_VERSION = 1
MAX_ROUTE_ID_BYTES = 256
MAX_ROUTE_FILTER_BYTES = 256
MAX_ROUTE_PATH_BYTES = 4096
WORKBENCH_VIEWS = (
    "settings",
    "library",
    "needs-you",
    "backlog",
    "kanban",
    "decisions",
    "messages",
    "feedback",
    "running",
    "dispatches",
    "rules",
    "handoffs",
)
WORKBENCH_RECORD_VIEWS = {
    "message": "messages",
    "backlog": "backlog",
    "decision": "decisions",
    "ruling": "decisions",
    "human_action": "needs-you",
    "handoff": "handoffs",
    "dispatch": "dispatches",
    "document": "library",
}
WORKBENCH_DETAIL_MODES = ("proposal", "review", "history", "rules", "technical")
WORKBENCH_FILTERS = (
    "message_q",
    "message_record_view",
    "message_status",
    "message_kind",
    "message_feature",
    "message_origin",
    "message_lifecycle",
    "message_hygiene",
    "backlog_q",
    "backlog_filter",
    "backlog_status",
    "backlog_lane",
    "backlog_priority",
    "backlog_owner",
    "backlog_type",
    "backlog_scope",
    "backlog_wave",
    "backlog_origin",
    "kanban_view",
    "decision_q",
    "decision_record_view",
    "decision_record_type",
    "decision_status",
    "decision_tier",
    "attention_q",
    "attention_source",
    "attention_code",
    "attention_blocker",
    "attention_new",
    "attention_project",
    "attention_recipient",
    "attention_age",
    "attention_recent",
    "attention_sort",
    "attention_scope",
    "attention_group",
    "attention_view",
    "human_action_q",
    "human_action_kind",
    "human_action_attention",
    "human_action_state",
    "human_action_scope",
    "human_action_recipient",
    "handoff_q",
    "handoff_lane",
    "handoff_work",
    "agent_activity_q",
    "agent_activity_state",
    "dispatch_q",
    "dispatch_record_view",
    "library_q",
    "library_project",
)
WORKBENCH_SORT_KEYS = {
    "messages": (
        "id",
        "created_utc",
        "status",
        "lifecycle_state",
        "lifecycle_age_seconds",
        "kind",
        "feature",
        "workflow_origin",
        "sender",
        "recipients",
        "title",
    ),
    "backlog": (
        "id",
        "updated_utc",
        "status",
        "lane",
        "priority",
        "item_type",
        "owner_hint",
        "workflow_origin",
        "launch_scope",
        "wave",
        "title",
    ),
    "decisions": (
        "record_type",
        "id",
        "decision_date",
        "status",
        "version",
        "tier",
        "owner",
        "raised_by",
        "title",
    ),
}

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_SINGLETON_PARAMS = {
    "am_v",
    "am_repo",
    "am_view",
    "am_record_type",
    "am_record",
    "am_detail",
    *(f"am_filter_{name}" for name in WORKBENCH_FILTERS),
    *(f"am_sort_{name}" for name in WORKBENCH_SORT_KEYS),
}


class WorkbenchRouteError(ValueError):
    """Raised when a Workbench route is unsafe or internally inconsistent."""


@dataclass(frozen=True)
class WorkbenchRoute:
    repo_id: str
    view: str = "needs-you"
    record_type: str = ""
    record_id: str = ""
    document_path: str = ""
    detail_mode: str = ""
    filters: dict[str, str] = field(default_factory=dict)
    sorts: dict[str, tuple[str, str]] = field(default_factory=dict)


def workbench_route_contract() -> dict[str, object]:
    """Return the allowlist embedded into the Workbench client."""

    return {
        "version": WORKBENCH_ROUTE_VERSION,
        "max_id_bytes": MAX_ROUTE_ID_BYTES,
        "max_filter_bytes": MAX_ROUTE_FILTER_BYTES,
        "max_path_bytes": MAX_ROUTE_PATH_BYTES,
        "views": list(WORKBENCH_VIEWS),
        "record_views": dict(WORKBENCH_RECORD_VIEWS),
        "detail_modes": list(WORKBENCH_DETAIL_MODES),
        "filters": list(WORKBENCH_FILTERS),
        "sort_keys": {name: list(keys) for name, keys in WORKBENCH_SORT_KEYS.items()},
    }


def build_workbench_route_url(
    base: str | Path,
    *,
    repo_id: str,
    view: str = "needs-you",
    record_type: str = "",
    record_id: str = "",
    document_path: str = "",
    detail_mode: str = "",
    filters: Mapping[str, str] | None = None,
    sorts: Mapping[str, tuple[str, str]] | None = None,
) -> str:
    """Build one clean route without retaining a fragment, token, or unknown query."""

    route = _normalize_route(
        repo_id=repo_id,
        view=view,
        record_type=record_type,
        record_id=record_id,
        document_path=document_path,
        detail_mode=detail_mode,
        filters=filters or {},
        sorts=sorts or {},
    )
    split = _validated_base(base)
    params: list[tuple[str, str]] = [
        ("am_v", str(WORKBENCH_ROUTE_VERSION)),
        ("am_repo", route.repo_id),
        ("am_view", route.view),
    ]
    if route.record_type:
        params.extend(
            (("am_record_type", route.record_type), ("am_record", route.record_id))
        )
    if route.detail_mode:
        params.append(("am_detail", route.detail_mode))
    params.extend((f"am_filter_{name}", value) for name, value in sorted(route.filters.items()))
    params.extend(
        (f"am_sort_{table}", f"{key}:{direction}")
        for table, (key, direction) in sorted(route.sorts.items())
    )
    fragment = urlencode({"am_path": route.document_path}) if route.document_path else ""
    return urlunsplit((split.scheme, split.netloc, split.path, urlencode(params), fragment))


def parse_workbench_route_url(value: str) -> WorkbenchRoute:
    """Parse and validate a route built for a Workbench bookmark or loopback page."""

    split = _validated_base(value)
    values: dict[str, str] = {}
    for key, item in parse_qsl(split.query, keep_blank_values=True):
        if key not in _SINGLETON_PARAMS:
            if key.startswith("am_") or key.casefold() in {"token", "access_token"}:
                raise WorkbenchRouteError(f"unsupported Workbench route parameter: {key}")
            continue
        if key in values:
            raise WorkbenchRouteError(f"duplicate Workbench route parameter: {key}")
        values[key] = item
    if values.get("am_v") != str(WORKBENCH_ROUTE_VERSION):
        raise WorkbenchRouteError("unsupported or missing Workbench route version")
    filters = {
        name: values[f"am_filter_{name}"]
        for name in WORKBENCH_FILTERS
        if values.get(f"am_filter_{name}")
    }
    sorts: dict[str, tuple[str, str]] = {}
    for table in WORKBENCH_SORT_KEYS:
        raw = values.get(f"am_sort_{table}", "")
        if raw:
            key, separator, direction = raw.rpartition(":")
            if not separator:
                raise WorkbenchRouteError(f"invalid sort route for {table}")
            sorts[table] = (key, direction)
    fragment_path = ""
    if split.fragment:
        fragment_items = parse_qsl(split.fragment, keep_blank_values=True)
        if len(fragment_items) != 1 or fragment_items[0][0] != "am_path":
            raise WorkbenchRouteError("unsupported Workbench route fragment")
        fragment_path = fragment_items[0][1]
    return _normalize_route(
        repo_id=values.get("am_repo", ""),
        view=values.get("am_view", "needs-you"),
        record_type=values.get("am_record_type", ""),
        record_id=values.get("am_record", ""),
        document_path=fragment_path,
        detail_mode=values.get("am_detail", ""),
        filters=filters,
        sorts=sorts,
    )


def _normalize_route(
    *,
    repo_id: str,
    view: str,
    record_type: str,
    record_id: str,
    document_path: str,
    detail_mode: str,
    filters: Mapping[str, str],
    sorts: Mapping[str, tuple[str, str]],
) -> WorkbenchRoute:
    normalized_repo = _bounded_id(repo_id, "repository")
    # Dashboard was the pre-v0.5 default. Keep old bookmarks valid while
    # making Attention the single human landing surface.
    if view == "dashboard":
        view = "needs-you"
    if view not in WORKBENCH_VIEWS:
        raise WorkbenchRouteError(f"unsupported Workbench view: {view}")
    if bool(record_type) != bool(record_id):
        raise WorkbenchRouteError("record type and record ID must be supplied together")
    if record_type:
        if record_type not in WORKBENCH_RECORD_VIEWS:
            raise WorkbenchRouteError(f"unsupported Workbench record type: {record_type}")
        normalized_record_id = _bounded_id(record_id, "record")
        if WORKBENCH_RECORD_VIEWS[record_type] != view:
            raise WorkbenchRouteError("record type does not belong to the selected view")
    else:
        normalized_record_id = ""
    normalized_document_path = str(document_path).strip()
    if normalized_document_path:
        parts = normalized_document_path.split("/")
        if (
            view != "library"
            or record_type
            or not normalized_document_path.startswith("/")
            or len(normalized_document_path.encode("utf-8")) > MAX_ROUTE_PATH_BYTES
            or any(part in {"", ".", ".."} for part in parts[1:])
            or any(ord(character) < 32 or ord(character) == 127 for character in normalized_document_path)
            or not normalized_document_path.casefold().endswith((".md", ".markdown", ".txt"))
        ):
            raise WorkbenchRouteError("invalid Workbench document path route")
    if detail_mode:
        if record_type not in {"decision", "ruling"}:
            raise WorkbenchRouteError("detail mode requires a decision or ruling route")
        if detail_mode not in WORKBENCH_DETAIL_MODES:
            raise WorkbenchRouteError(f"unsupported Workbench detail mode: {detail_mode}")
    normalized_filters: dict[str, str] = {}
    for name, value in filters.items():
        if name not in WORKBENCH_FILTERS:
            raise WorkbenchRouteError(f"unsupported Workbench route filter: {name}")
        normalized = str(value).strip()
        if len(normalized.encode("utf-8")) > MAX_ROUTE_FILTER_BYTES:
            raise WorkbenchRouteError(f"Workbench route filter is too long: {name}")
        if normalized:
            normalized_filters[name] = normalized
    normalized_sorts: dict[str, tuple[str, str]] = {}
    for table, sort in sorts.items():
        if table not in WORKBENCH_SORT_KEYS or len(sort) != 2:
            raise WorkbenchRouteError(f"unsupported Workbench sort table: {table}")
        key, direction = sort
        if key not in WORKBENCH_SORT_KEYS[table] or direction not in {"asc", "desc"}:
            raise WorkbenchRouteError(f"invalid Workbench sort for {table}")
        normalized_sorts[table] = (key, direction)
    return WorkbenchRoute(
        repo_id=normalized_repo,
        view=view,
        record_type=record_type,
        record_id=normalized_record_id,
        document_path=normalized_document_path,
        detail_mode=detail_mode,
        filters=normalized_filters,
        sorts=normalized_sorts,
    )


def _bounded_id(value: str, label: str) -> str:
    normalized = str(value).strip()
    if (
        not normalized
        or len(normalized.encode("utf-8")) > MAX_ROUTE_ID_BYTES
        or _SAFE_ID_RE.fullmatch(normalized) is None
    ):
        raise WorkbenchRouteError(f"invalid Workbench {label} identifier")
    return normalized


def _validated_base(value: str | Path) -> SplitResult:
    raw = value.resolve().as_uri() if isinstance(value, Path) else str(value)
    split = urlsplit(raw)
    if split.scheme == "file" and not split.netloc:
        return split
    if split.scheme != "http" or split.username or split.password or not split.hostname:
        raise WorkbenchRouteError("Workbench route base must be a local file or loopback HTTP URL")
    host = split.hostname.casefold()
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise WorkbenchRouteError("Workbench HTTP route base must be loopback-only")
        except ValueError as exc:
            raise WorkbenchRouteError("Workbench HTTP route base must be loopback-only") from exc
    return split
