"""Read-only isolated inspection/authority entry; writers and providers disabled."""

from __future__ import annotations

from typing import Any


class GovernedEntryDenied(RuntimeError):
    """A no-write identity stop line; never an ordinary preparation refusal."""


def assert_governed_identity(expected_identity_sha256: str | None = None) -> dict[str, Any]:
    """Require the memory loader's full loaded-module and identity assertion."""
    context = globals().get("__governed_context__")
    if context is None:
        raise GovernedEntryDenied("capability_denied")
    try:
        return context.attest(expected_identity_sha256)
    except Exception as error:
        raise GovernedEntryDenied("capability_denied") from error


def main(parameters: dict[str, Any]) -> dict[str, Any]:
    evidence = assert_governed_identity()
    if parameters in ({}, {"operation": "inspect"}):
        return {"schema": "agent-mesh.governed-bootstrap-inspection.v1", **evidence}
    if (set(parameters) == {"operation", "project_root", "profile_name", "frozen_authority"}
            and parameters["operation"] == "resolve_authority"
            and isinstance(parameters["project_root"], str)
            and isinstance(parameters["profile_name"], str)):
        from agent_mesh.dispatch.governing_authority import resolve_governing_authority

        authority = resolve_governing_authority(
            parameters["project_root"], parameters["profile_name"],
            frozen_authority=parameters["frozen_authority"],
        )
        return {"schema": "agent-mesh.governing-authority-inspection.v1", "authority": authority}
    raise GovernedEntryDenied("capability_denied")
