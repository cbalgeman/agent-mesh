"""Optional stdio MCP adapter for private product-feedback drafts.

Importing this module does not require the optional MCP SDK. ``create_server``
loads the SDK only when explicitly invoked. Without internal configured callbacks
the adapter is draft-only. Configured delivery still cannot mint confirmation;
only the separately authenticated Workbench bridge can authorize an exact draft.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import sys
from typing import Annotated, Any, Callable, Literal

from agent_mesh.product_feedback.payload import SCHEMA, FeedbackError
from agent_mesh.product_feedback.store import Destination, DraftStore


PRIVACY_NOTICE = (
    "Send this report privately to Agent Mesh maintainers through our feedback service "
    "and GitHub. No GitHub account is needed. Your text may identify you; remove anything "
    "you do not want to share. This will not create a public issue. This is not a "
    "guarantee of anonymity. The relay host receives network metadata and GitHub receives "
    "the relay request and report content."
)

_DRAFT_ONLY_REVIEW_ACTION = (
    "Open the authenticated Agent Mesh Workbench feedback preview for this exact draft. "
    "The trusted confirmation bridge is not available in this build."
)
_CONFIGURED_REVIEW_ACTION = (
    "Open the authenticated Agent Mesh Workbench feedback panel. The human selects this "
    "saved draft from the picker, reviews it, and chooses Send privately."
)
_DISABLED_MESSAGE = (
    "Agent Mesh maintainer feedback MCP is disabled: no enabled private configuration "
    "was found. Create the reviewed private configuration with mode 0600; no destination "
    "is chosen automatically."
)
_RETENTION_PURGE_INTERVAL_SECONDS = 60


def _error(code: str, message: str, **fields: object) -> dict[str, object]:
    return {"ok": False, **fields, "error": {"code": code, "message": message}}


def _review_locator(draft_id: str) -> dict[str, str]:
    """Typed local selection hint; contains no session or submission capability."""
    return {
        "type": "agent_mesh_workbench_product_feedback_review",
        "draft_id": draft_id,
        "surface": "feedback",
    }


def _local_status(store: DraftStore, local_id: str) -> dict[str, object]:
    try:
        status = store.status(local_id)
    except FeedbackError:
        return _error(
            "submission_unavailable",
            "No available local feedback record matches this handle.",
            submission_id=local_id,
            local_state="unavailable",
            status_scope="local_only",
        )
    except Exception:
        return _error(
            "local_store_unavailable",
            "The private local feedback store is unavailable.",
            submission_id=local_id,
            local_state="unavailable",
            status_scope="local_only",
        )

    result: dict[str, object] = {
        "ok": True,
        "submission_id": local_id,
        "local_state": status["state"],
        "status_scope": "local_only",
        "remote_status": "not_queried",
    }
    for field in ("attempts", "expires_at", "revoked"):
        if field in status:
            result[field] = status[field]
    return result


def _configuration_error(config_guard: Callable[[], bool] | None) -> dict[str, object] | None:
    if config_guard is None:
        return None
    try:
        current = config_guard()
    except Exception:
        current = False
    if current is True:
        return None
    return _error(
        "feedback_configuration_changed",
        "Feedback configuration changed or became unavailable; restart the MCP server.",
    )


def _submit_error(code: str, draft_id: str, review_action: str) -> dict[str, object]:
    if code == "confirmation_required":
        return _error(
            code,
            review_action,
            draft_id=draft_id,
            state="confirmation_required",
            review_action=review_action,
        )
    messages = {
        "submission_not_available": "This feedback draft is not available for submission.",
        "attempt_limit": "This feedback draft has reached its delivery-attempt limit.",
        "draft_unavailable": "No available local feedback draft matches this handle.",
        "destination_changed": "The configured feedback destination changed; review a new draft.",
        "draft_changed": "The feedback draft changed; review it again before submission.",
    }
    if code in messages:
        return _error(code, messages[code], draft_id=draft_id)
    return _error(
        "submission_unavailable",
        "The feedback submission could not be started; nothing was reported as received.",
        draft_id=draft_id,
    )


def create_server(
    store: DraftStore,
    destination: Destination,
    *,
    submitter: Callable[[str], dict[str, object]] | None = None,
    status_reader: Callable[[str], dict[str, object]] | None = None,
    config_guard: Callable[[], bool] | None = None,
    operator: str | None = None,
) -> Any:
    """Create the optional MCP 2.x stdio server over a trusted local configuration.

    The factory intentionally accepts already-constructed local dependencies. MCP tool
    arguments cannot choose a store, destination, human actor, approval, or endpoint.
    """

    if submitter is not None and not callable(submitter):
        raise TypeError("submitter must be callable")
    if status_reader is not None and not callable(status_reader):
        raise TypeError("status_reader must be callable")
    if config_guard is not None and not callable(config_guard):
        raise TypeError("config_guard must be callable")
    if submitter is not None and (
        type(operator) is not str or not operator.strip() or len(operator) > 120
    ):
        raise ValueError("configured submitter requires an operator")

    try:
        import anyio
        from mcp.server.mcpserver import MCPServer
        from pydantic import Field
    except ModuleNotFoundError as exc:  # pragma: no cover - exercised without the extra
        raise RuntimeError(
            "The optional MCP SDK is not installed; install the Agent Mesh MCP extra."
        ) from exc

    configured_delivery = submitter is not None
    configured_status = status_reader is not None
    review_action = (
        _CONFIGURED_REVIEW_ACTION if configured_delivery else _DRAFT_ONLY_REVIEW_ACTION
    )
    @asynccontextmanager
    async def retention_lifespan(_server):
        # Expired rows are logically unavailable at their deadline even while this
        # process is offline. Physical cleanup resumes on the next startup and every
        # minute while this stdio process remains alive.
        store.purge()

        async def periodic_purge() -> None:
            while True:
                await anyio.sleep(_RETENTION_PURGE_INTERVAL_SECONDS)
                try:
                    store.purge()
                except Exception:
                    # Retry at the next bounded interval without logging private data,
                    # exception text, payloads, or capabilities.
                    pass

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(periodic_purge)
            try:
                yield None
            finally:
                tasks.cancel_scope.cancel()

    server = MCPServer(
        name="agent-mesh-product-feedback",
        title="Agent Mesh maintainer feedback",
        description=(
            "Prepare, submit, and explicitly check configured private feedback."
            if configured_delivery
            else "Prepare and inspect private local feedback drafts."
        ),
        instructions=(
            "Preparing is local-only. A configured submission can send only after a "
            "human confirms the exact draft in the authenticated Workbench preview."
            if configured_delivery
            else "Preparing is local-only. Submission is unavailable in this draft-only "
            "server; human confirmation cannot be supplied through MCP."
        ),
        lifespan=retention_lifespan,
    )

    category_type = Literal["bug", "usability", "feature", "other"]
    description_type = Annotated[
        str, Field(strict=True, min_length=1, max_length=4_000)
    ]
    version_type = Annotated[str, Field(strict=True, min_length=1, max_length=64)] | None
    local_id_type = Annotated[
        str,
        Field(
            strict=True,
            min_length=32,
            max_length=32,
            pattern=r"^[0-9a-f]{32}$",
        ),
    ]

    def feedback_prepare(
        category, description, package_version=None
    ) -> dict[str, object]:
        unavailable = _configuration_error(config_guard)
        if unavailable is not None:
            return unavailable
        payload = {"schema": SCHEMA, "category": category, "description": description}
        if package_version is not None:
            payload["package_version"] = package_version
        try:
            prepared = store.prepare(payload, destination)
        except FeedbackError:
            return _error(
                "invalid_feedback",
                "The feedback fields are invalid or exceed the supported limits.",
            )
        except Exception:
            return _error(
                "local_store_unavailable",
                "The private local feedback store is unavailable; nothing was sent.",
            )
        return {
            "ok": True,
            "draft_id": prepared["draft_id"],
            "state": prepared["state"],
            "payload": prepared["payload"],
            "payload_sha256": prepared["payload_sha256"],
            "destination": {
                "origin": destination.origin,
                "config_revision": destination.revision,
            },
            "privacy": {
                "notice_revision": destination.notice_revision,
                "notice": PRIVACY_NOTICE,
                "unsent_local_retention_days": 7,
                "sent_local_retention_days": 90,
                "sent_local_retention_anchor": "first_local_send_attempt",
                "hosted_report_retention_days": 90,
                "hosted_report_retention_anchor": "relay_acceptance",
                "hosted_report_deletion_deadline_scope": "relay_and_private_github_issue",
                "deletion_deadline_failure_handling": (
                    "If deletion cannot be confirmed by the deadline, new intake stops, "
                    "the operator is alerted, and bounded non-content cleanup evidence is "
                    "retained until resolution; complete erasure is not claimed."
                ),
                "operator_controlled_backup_after_primary_deletion_days": 30,
                "backup_retention_scope": "operator_controlled_only",
                "github_provider_copy_retention": (
                    "No matching universal deadline is verified for GitHub-controlled "
                    "backups, legal retention, notifications, or third-party copies."
                ),
                "transient_abuse_metadata_hours": 1,
                "recipient": "private GitHub maintainer inbox",
                "github_controlled_backup_deadline_verified": False,
                "capability_loss_makes_removal_unrecoverable": True,
            },
            "operator": operator,
            "expires_at": prepared["expires_at"],
            "next_action": review_action,
            "review": _review_locator(prepared["draft_id"]),
        }

    feedback_prepare.__annotations__ = {
        "category": category_type,
        "description": description_type,
        "package_version": version_type,
        "return": dict[str, object],
    }
    server.add_tool(
        feedback_prepare,
        name="feedback_prepare",
        description=(
            "Validate and save a private local feedback draft. This performs no network "
            "request and does not authorize submission."
        ),
        structured_output=True,
    )

    def feedback_submit(draft_id) -> dict[str, object]:
        unavailable = _configuration_error(config_guard)
        if unavailable is not None:
            return unavailable
        local = _local_status(store, draft_id)
        if not local["ok"]:
            return local
        if local["local_state"] == "expired":
            return _error(
                "submission_expired",
                "This local feedback draft has expired; prepare a new draft.",
                draft_id=draft_id,
                state="expired",
            )
        if local["local_state"] in {"received", "delivery_unknown", "rejected"}:
            return {
                "ok": local["local_state"] == "received",
                "draft_id": draft_id,
                "state": local["local_state"],
            }
        if submitter is not None:
            unavailable = _configuration_error(config_guard)
            if unavailable is not None:
                return unavailable
            try:
                submitted = submitter(draft_id)
            except FeedbackError as exc:
                result = _submit_error(str(exc), draft_id, review_action)
                if str(exc) == "confirmation_required":
                    result["review"] = _review_locator(draft_id)
                return result
            except Exception:
                return _submit_error("submission_unavailable", draft_id, review_action)
            if (
                type(submitted) is not dict
                or set(submitted) != {"draft_id", "state"}
                or submitted.get("draft_id") != draft_id
                or submitted.get("state")
                not in {"received", "delivery_unknown", "rejected"}
            ):
                return _submit_error("submission_unavailable", draft_id, review_action)
            return {
                "ok": submitted["state"] == "received",
                "draft_id": draft_id,
                "state": submitted["state"],
            }
        return _error(
            "trusted_confirmation_integration_unavailable",
            review_action,
            draft_id=draft_id,
            state="confirmation_required",
            review_action=review_action,
            review=_review_locator(draft_id),
        )

    feedback_submit.__annotations__ = {
        "draft_id": local_id_type,
        "return": dict[str, object],
    }
    server.add_tool(
        feedback_submit,
        name="feedback_submit",
        description=(
            "Explicitly send an existing draft after authenticated human confirmation."
            if configured_delivery
            else "Request submission of an existing draft. This draft-only server sends "
            "nothing and returns trusted-confirmation integration guidance."
        ),
        structured_output=True,
    )

    def feedback_status(submission_id) -> dict[str, object]:
        unavailable = _configuration_error(config_guard)
        if unavailable is not None:
            return unavailable
        local = _local_status(store, submission_id)
        if not local["ok"] or status_reader is None:
            return local
        if local.get("attempts") == 0:
            local["remote_status"] = "not_submitted"
            return local
        unavailable = _configuration_error(config_guard)
        if unavailable is not None:
            return unavailable
        try:
            remote = status_reader(submission_id)
        except Exception:
            remote = {"state": "unavailable"}
        remote_state = remote.get("state") if type(remote) is dict else None
        if remote_state not in {"received", "triaged", "closed", "unavailable"}:
            remote_state = "unavailable"
        # A configured trusted status callback may atomically reconcile a crashed
        # sending operation. Refresh local state after it returns; never infer a
        # transition from elapsed time or from a tool-supplied value.
        refreshed = _local_status(store, submission_id)
        if refreshed["ok"]:
            local = refreshed
        local["status_scope"] = "remote"
        local["remote_status"] = remote_state
        return local

    feedback_status.__annotations__ = {
        "submission_id": local_id_type,
        "return": dict[str, object],
    }
    server.add_tool(
        feedback_status,
        name="feedback_status",
        description=(
            "Explicitly retrieve bounded local and remote status for a submitted handle."
            if configured_status
            else "Read bounded local state for a feedback handle. This does not contact "
            "the maintainer service or claim a remote delivery status."
        ),
        structured_output=True,
    )

    # MCP 2.2.0's function adapter otherwise ignores unexpected arguments and omits
    # ``additionalProperties: false`` from its advertised schema. D041 requires a
    # closed tool surface: an apparent ``approved``/``actor``/``endpoint`` argument
    # must be rejected, not silently discarded. The SDK extra is pinned because this
    # uses its registered Tool metadata until it offers a public strict-arguments flag.
    for tool_name in ("feedback_prepare", "feedback_submit", "feedback_status"):
        tool = server._tool_manager.get_tool(tool_name)
        if tool is None:  # pragma: no cover - registration invariant
            raise RuntimeError(f"MCP tool registration failed: {tool_name}")
        tool.fn_metadata.arg_model.model_config.update(
            extra="forbid", hide_input_in_errors=True
        )
        tool.fn_metadata.arg_model.model_rebuild(force=True)
        tool.parameters = tool.fn_metadata.arg_model.model_json_schema(by_alias=True)

    return server


def main() -> int:
    """Run only from an explicit private configuration; never choose a destination."""

    if len(sys.argv) != 1:
        print("Agent Mesh maintainer feedback MCP does not accept CLI arguments.", file=sys.stderr)
        return 2
    from agent_mesh.product_feedback.configuration import load_configuration
    from agent_mesh.product_feedback.delivery import HttpsTransport, submit_once

    try:
        configured = load_configuration()
        if configured is None:
            print(_DISABLED_MESSAGE, file=sys.stderr)
            return 2
        store = configured.open_store()
    except FeedbackError:
        print(
            "Agent Mesh maintainer feedback MCP is disabled: the private configuration "
            "or draft store is invalid.",
            file=sys.stderr,
        )
        return 2

    destination = configured.destination
    transport = HttpsTransport(destination)

    def configuration_is_current() -> bool:
        return load_configuration() == configured

    def configured_submit(draft_id: str) -> dict[str, object]:
        return submit_once(store, draft_id, destination, transport)

    def configured_status(submission_id: str) -> dict[str, object]:
        credentials = store.status_credentials(submission_id, destination)
        remote = transport.status(credentials)
        if remote.get("state") in {"received", "triaged", "closed"}:
            store.reconcile_remote_acknowledgment(
                submission_id,
                destination,
                credentials,
                str(remote["state"]),
            )
        return remote

    try:
        server = create_server(
            store,
            destination,
            submitter=configured_submit,
            status_reader=configured_status,
            config_guard=configuration_is_current,
            operator=configured.operator,
        )
    except (FeedbackError, RuntimeError):
        print(
            "Agent Mesh maintainer feedback MCP is disabled: the optional MCP runtime "
            "or trusted configuration is unavailable.",
            file=sys.stderr,
        )
        return 2
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised as a subprocess
    raise SystemExit(main())
