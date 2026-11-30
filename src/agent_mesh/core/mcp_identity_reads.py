"""Bound-session identity observation for the internal MCP coordination facade."""
from __future__ import annotations

from typing import Any, Callable

from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_work_tools import _envelope, _provenance


def read_identity_status(context, request: Any, *,
                         authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Expose only the trusted host's already-bound public identity witness."""
    if type(request) is not dict or request:
        raise BacklogAdapterError("invalid_input")
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain="instance", action="self_status") is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError("write_not_authorized")
    witness = context.binding.public_witness(context.snapshot)
    result = _envelope("mesh_identity_status")
    result["snapshot"] = _provenance(context, canonical)
    result["result"] = {
        "state": "active",
        "public_handle": context.binding.public_instance_handle,
        "authority_sha256": context.binding.expected_authority_sha256,
        # Registration versus reuse belongs to the trusted registrar handshake;
        # canonical identity history alone does not establish this session outcome.
        "registration_outcome": "unavailable",
        "setup_code": None,
        "session_authority": witness,
    }
    context.recapture_canonical(require_unchanged=True)
    return result
