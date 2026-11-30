"""Protected exact-instance ruling authority from one canonical MCP snapshot.

This read does not authenticate, register tools, or grant execution authority.
The host supplies the bound session, authorizer, and held canonical lock.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Callable

from agent_mesh.core.agent_rulings import (
    AgentRulingSchemaError, normalize_request_ruling_scope, utc_is_expired,
)
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_work_tools import _envelope, _failure, _provenance
from agent_mesh.store.rebuild import apply_record
from agent_mesh.store.sqlite import initialize_schema, resolve_agent_instance

_REQUEST_ID = re.compile(r"REQ-[A-Za-z0-9_-]{1,156}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _validate(request: Any) -> str:
    if type(request) is not dict or set(request) != {"request_id"}:
        raise BacklogAdapterError("invalid_input")
    request_id = request["request_id"]
    if type(request_id) is not str or not _REQUEST_ID.fullmatch(request_id):
        raise BacklogAdapterError("invalid_input")
    return request_id


def read_ruling_authority(context, request: Any, *,
                          authorize: Callable[..., bool] | None = None) -> dict[str, Any]:
    """Expose only the immutable authority of a REQ addressed to this instance.

    Missing, inaccessible, and unscoped requests are indistinguishable. A
    closed or expired request still has a historical revision, but does not
    yield available authority. This service never interprets a ruling as a
    human decision or execution grant.
    """
    request_id = _validate(request)
    context.require_active()
    context.binding.require_current(context.snapshot)
    canonical = context.recapture_canonical(require_unchanged=True)
    try:
        allowed = callable(authorize) and authorize(
            context, domain="ruling", action="authority", request_id=request_id) is True
    except Exception:
        allowed = False
    context.recapture_canonical(require_unchanged=True)
    if not allowed:
        raise BacklogAdapterError("write_not_authorized")
    provenance = _provenance(context, canonical)
    deadline = time.monotonic() + 5
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if time.monotonic() >= deadline:
                raise BacklogAdapterError("authoritative_projection_unavailable")
            apply_record(dict(record), context.config, conn=conn,
                         require_next=True, manage_transaction=False)
        row = conn.execute(
            "SELECT status, body_sha, recipient_instance_ids_json, meta_json "
            "FROM messages WHERE id=? AND kind='request'", (request_id,),
        ).fetchone()
        if row is None:
            result = _failure("mesh_ruling_authority", "not_found", "record_not_found", provenance)
        else:
            recipients = json.loads(row["recipient_instance_ids_json"] or "[]")
            meta = json.loads(row["meta_json"] or "{}")
            if type(recipients) is not list or type(meta) is not dict:
                raise BacklogAdapterError("authoritative_projection_unavailable")
            scope = meta.get("ruling_scope")
            revision = meta.get("ruling_scope_revision_sha256")
            if (recipients != [context.binding.instance_id]
                    or meta.get("ruling_scope_target_instance_id") != context.binding.instance_id
                    or type(scope) is not dict
                    or type(revision) is not str or not _SHA256.fullmatch(revision)):
                result = _failure("mesh_ruling_authority", "not_found", "record_not_found", provenance)
            else:
                try:
                    normalized = normalize_request_ruling_scope(scope)
                except AgentRulingSchemaError:
                    raise BacklogAdapterError("authoritative_projection_unavailable") from None
                target = resolve_agent_instance(conn, normalized["instance_handle"])
                if (normalized != scope
                        or target is None or target["id"] != context.binding.instance_id
                        or target["status"] != "active"
                        or type(row["body_sha"]) is not str
                        or not _SHA256.fullmatch(row["body_sha"])):
                    raise BacklogAdapterError("authoritative_projection_unavailable")
                status = row["status"]
                if status not in {"open", "closed"}:
                    raise BacklogAdapterError("authoritative_projection_unavailable")
                expired = bool(normalized.get("expires_utc") and utc_is_expired(
                    normalized["expires_utc"],
                    at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")))
                authority_state = "closed" if status == "closed" else (
                    "expired" if expired else "available")
                result = _envelope("mesh_ruling_authority")
                result["snapshot"] = provenance
                result["result"] = {
                    "request": {"kind": "canonical_reference", "domain": "request",
                                "public_id": request_id, "revision_sha256": revision},
                    "authority_revision_sha256": revision,
                    "request_status": status,
                    "authority_state": authority_state,
                    "scope": normalized if status == "open" else None,
                }
        context.recapture_canonical(require_unchanged=True)
        return result
    except BacklogAdapterError:
        raise
    except Exception:
        raise BacklogAdapterError("authoritative_projection_unavailable") from None
    finally:
        conn.close()
