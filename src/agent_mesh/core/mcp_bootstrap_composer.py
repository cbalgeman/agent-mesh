"""Source-only bootstrap composition for a trusted, already-bound MCP host.

This module neither registers a tool nor discovers a client, profile, or
identity. The embedding host must supply facts observed from its actual MCP
connection and callable registry, never from tool arguments or clientInfo.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_bootstrap_discovery import read_bootstrap_discovery
from agent_mesh.core.mcp_identity_reads import read_identity_status
from agent_mesh.core.mcp_work_tools import _envelope, _provenance


_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_PROFILE = {"coordination-experimental", "coordination"}


@dataclass(frozen=True)
class BootstrapHostFacts:
    """Host-attested connection facts; this is not a wire/request DTO.

    A catalog digest is supplied by the host's *actual callable registry*, not
    copied from a draft catalog. ``denied_tools=None`` means policy results are
    unknown; an empty tuple means the host verified there are none.
    """

    protocol_version: str | None
    profile: str | None
    callable_tools: tuple[str, ...] | None
    catalog_sha256: str | None
    package_version: str | None
    denied_tools: tuple[tuple[str, str], ...] | None = None


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8"))


def _host_facts_ready(facts: BootstrapHostFacts) -> bool:
    if not isinstance(facts, BootstrapHostFacts):
        return False
    if (not isinstance(facts.protocol_version, str) or
            not 1 <= len(facts.protocol_version) <= 32 or
            not isinstance(facts.package_version, str) or
            not 1 <= len(facts.package_version) <= 64 or
            not isinstance(facts.profile, str) or facts.profile not in _PROFILE or
            not isinstance(facts.catalog_sha256, str) or
            _DIGEST.fullmatch(facts.catalog_sha256) is None or
            type(facts.callable_tools) is not tuple or
            len(facts.callable_tools) > 64):
        return False
    if (any(type(name) is not str or not 1 <= len(name) <= 64
            for name in facts.callable_tools) or
            len(set(facts.callable_tools)) != len(facts.callable_tools) or
            "mesh_bootstrap" not in facts.callable_tools):
        return False
    if facts.denied_tools is not None:
        if type(facts.denied_tools) is not tuple or len(facts.denied_tools) > 64:
            return False
        for entry in facts.denied_tools:
            if (type(entry) is not tuple or len(entry) != 2 or
                    any(type(part) is not str or not 1 <= len(part) <= 64
                        for part in entry)):
                return False
        if set(facts.callable_tools) & {tool for tool, _ in facts.denied_tools}:
            return False
    return True


def _bound(request: Any) -> tuple[int, int]:
    if type(request) is not dict or set(request) - {"bounds"}:
        raise BacklogAdapterError("invalid_input")
    bounds = request.get("bounds", {})
    if type(bounds) is not dict or set(bounds) - {"limit", "max_bytes"}:
        raise BacklogAdapterError("invalid_input")
    limit = bounds.get("limit", 20)
    max_bytes = bounds.get("max_bytes", 8192)
    if (type(limit) is not int or not 1 <= limit <= 200 or
            type(max_bytes) is not int or not 1024 <= max_bytes <= 16384):
        raise BacklogAdapterError("invalid_input")
    return min(limit, 20), max_bytes


def compose_bootstrap(context, request: Any, *, facts: BootstrapHostFacts,
                      authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Compose one bounded response; run only under ``TrustedMCPHost.run``.

    Empty arrays for unsupported components are accompanied by omissions. This
    source-only service never claims complete bootstrap or execution authority.
    """
    limit, max_bytes = _bound(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    if not _host_facts_ready(facts):
        result = _envelope("mesh_bootstrap")
        result.update(status="unavailable", snapshot=_provenance(context, canonical),
            omissions=[{"component": "host_negotiation", "count": None,
                        "reason": "unavailable"}],
            diagnostics=[{"code": "component_unavailable", "component": "host_negotiation"}],
            error={"code": "source_unavailable", "message": "source unavailable"})
        return result

    identity = read_identity_status(context, {}, authorize=authorize)["result"]
    discovery = read_bootstrap_discovery(context, authorize=authorize,
                                         limit=limit, max_bytes=max_bytes)
    if discovery["status"] == "unavailable":
        result = _envelope("mesh_bootstrap")
        result.update(status="unavailable", snapshot=_provenance(context, canonical),
            omissions=discovery["omissions"], diagnostics=discovery["diagnostics"],
            error={"code": "source_unavailable", "message": "source unavailable"})
        return result

    result = _envelope("mesh_bootstrap")
    result["snapshot"] = _provenance(context, canonical)
    result["result"] = {
        "identity": identity,
        "package_version": facts.package_version,
        "protocol_version": facts.protocol_version,
        "profile": facts.profile,
        "catalog_sha256": facts.catalog_sha256,
        "available_tools": list(facts.callable_tools),
        "denied_tools": ([{"tool": tool, "reason_code": code}
                           for tool, code in facts.denied_tools]
                          if facts.denied_tools is not None else []),
        "document_schemas": [],
        "assigned_work": discovery["assigned_work"],
        "resume_handoffs": discovery["resume_handoffs"],
        "eligible_dispatch_profiles": [],
        "dispatch_subjects": [],
        "client_proofs": [],
    }
    result["omissions"] = list(discovery["omissions"])
    result["diagnostics"] = list(discovery["diagnostics"])
    missing = ["document_schemas", "eligible_dispatch_profiles",
               "dispatch_subjects", "client_proofs"]
    if facts.denied_tools is None:
        missing.append("denied_tools")
    for component in missing:
        result["omissions"].append({"component": component, "count": None,
                                    "reason": "unavailable"})
        result["diagnostics"].append({"code": "component_unavailable",
                                      "component": component})
    result["status"] = "incomplete"

    while _size(result) > max_bytes and (result["result"]["assigned_work"] or
                                          result["result"]["resume_handoffs"]):
        component = ("assigned_work" if len(result["result"]["assigned_work"]) >=
                     len(result["result"]["resume_handoffs"]) and
                     result["result"]["assigned_work"] else "resume_handoffs")
        result["result"][component].pop()
        existing = next((entry for entry in result["omissions"]
                         if entry["component"] == component and
                         entry["reason"] == "byte_limit"), None)
        if existing is None:
            result["omissions"].append({"component": component, "count": 1,
                                        "reason": "byte_limit"})
        else:
            existing["count"] += 1
    if _size(result) > max_bytes:
        unavailable = _envelope("mesh_bootstrap")
        unavailable.update(status="unavailable", snapshot=result["snapshot"],
            omissions=[{"component": "bootstrap_result", "count": None,
                        "reason": "metadata_too_large"}],
            diagnostics=[{"code": "metadata_too_large", "component": "bootstrap_result"}],
            error={"code": "source_unavailable", "message": "source unavailable"})
        return unavailable
    context.recapture_canonical(require_unchanged=True)
    return result
