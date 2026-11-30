"""Internal D043 work-tool envelopes. No SDK, registration, or transport activation.

Host, binding, and ordinary-write authorizer are protected constructor wiring;
none can be supplied through tool arguments. This bounded facade implements
selected catalog reads and ordinary writes. It never infers no commitment from an exception.
"""
from __future__ import annotations

from contextlib import ExitStack
from typing import Any, Callable
import re

from agent_mesh.core import mcp_backlog, mcp_backlog_mutations, mcp_decision_mutations, mcp_handoff_mutations, mcp_human_action_mutations, mcp_human_action_maintenance_mutations, mcp_mail_mutations, mcp_review_flag_mutations, mcp_ruling_mutations, mcp_work_referral
from agent_mesh.core.mcp_backlog import BacklogAdapterError
from agent_mesh.core.mcp_mail_mutations import MailMutationError
from agent_mesh.core.mcp_review_flag_mutations import ReviewFlagMutationError
from agent_mesh.core.mcp_work_referral import WorkReferralError
from agent_mesh.core.mcp_decision_mutations import DecisionMutationError
from agent_mesh.core.mcp_handoff_mutations import HandoffMutationError
from agent_mesh.core.mcp_human_action_mutations import HumanActionMutationError
from agent_mesh.core.mcp_human_action_maintenance_mutations import MaintenanceMutationError
from agent_mesh.core.mcp_ruling_mutations import RulingMutationError
from agent_mesh.core.mcp_host import HostBoundaryError, TrustedMCPHost
from agent_mesh.core.mcp_operations import OperationError
from agent_mesh.core.mcp_session import SessionAuthorityError, SessionBinding
from agent_mesh.store.rebuild import PROJECTION_VERSION


_STATUS_ACTIONS = {
    "backlog": {"create", "update", "link", "refer"}, "request": {"create", "close", "reopen"},
    "response": {"record"}, "decision": {"propose", "revise"}, "review": {"flag"},
    "ruling": {"record", "revise", "withdraw"},
    "human_action": {"create", "revise", "withdraw", "reopen", "curate",
                     "maintain_revise", "maintain_withdraw"},
    "dispatch": {"start", "cancel", "retry"}, "handoff": {"save"},
}
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")


def _envelope(tool: str) -> dict[str, Any]:
    return {"schema": "agent-mesh.mcp-result.v1", "tool": tool, "status": "complete",
            "snapshot": None, "omissions": [], "diagnostics": [], "recovery": None,
            "receipt": None, "error": None, "result": None}


def _failure(tool, status, code, snapshot=None):
    result = _envelope(tool)
    result.update(status=status, snapshot=snapshot, error={"code": code, "message": code.replace("_", " ")})
    if status == "unavailable":
        result["omissions"] = [{"component": "operation_evidence", "count": None, "reason": "unavailable"}]
        result["recovery"] = {"kind": "reconnect", "reconcile_operation_key": None}
    elif code == "authority_changed":
        result["recovery"] = {"kind": "operator_setup", "code": "rebind_session"}
    return result


def _diagnose(tool, exc, snapshot=None):
    # Only closed known exception codes are inspected; arbitrary text is never returned.
    code = str(exc)
    if isinstance(exc, (BacklogAdapterError, MailMutationError, DecisionMutationError,
                        HandoffMutationError, HumanActionMutationError, MaintenanceMutationError,
                        ReviewFlagMutationError, RulingMutationError,
                        WorkReferralError, OperationError)):
        mapping = {"invalid_input": ("invalid", "invalid_input"),
                   "invalid_operation_key": ("invalid", "invalid_input"),
                   "invalid_operation_input": ("invalid", "invalid_input"),
                   "unsupported_operation": ("unsupported", "unsupported_operation"),
                   "contract_write_disabled": ("unsupported", "contract_write_disabled"),
                   "write_not_authorized": ("denied", "access_denied"),
                   "transition_not_authorized": ("denied", "access_denied"),
                   "attention_not_authorized": ("denied", "pinned_attention"),
                   "owner_unavailable": ("invalid", "stale_subject"),
                   "revision_conflict": ("invalid", "stale_subject"),
                   "operation_conflict": ("conflict", "operation_conflict"),
                   "lane_ambiguous": ("conflict", "operation_conflict"),
                   "response_mode_conflict": ("conflict", "operation_conflict"),
                   "transition_conflict": ("conflict", "operation_conflict"),
                   "request_closed": ("invalid", "stale_subject"),
                   "authority_changed": ("invalid", "stale_subject"),
                   "response_not_authorized": ("denied", "access_denied"),
                   "recipient_unavailable": ("not_found", "record_not_found"),
                   "record_not_found": ("not_found", "record_not_found"),
                   "artifact_limit_exceeded": ("invalid", "invalid_input"),
                   "stale_artifact": ("invalid", "stale_artifact"),
                   "access_denied": ("denied", "access_denied"),
                   "source_unavailable": ("unavailable", "source_unavailable"),
                   "reference_unavailable": ("unavailable", "source_unavailable"),
                   "git_snapshot_unavailable": ("unavailable", "source_unavailable"),
                   "authoritative_projection_unavailable": ("unavailable", "source_unavailable")}
        status, public_code = mapping.get(code, ("unavailable", "reconciliation_required"))
        if status == "not_found" and snapshot is None:
            status, public_code = "unavailable", "source_unavailable"
        return _failure(tool, status, public_code, snapshot)
    if isinstance(exc, SessionAuthorityError) and code == "session_invalidated":
        return _failure(tool, "denied", "authority_changed", snapshot)
    return _failure(tool, "unavailable", "reconciliation_required", snapshot)


def _provenance(context, canonical):
    return {"project_key": context.binding.project_key, "store_id": context.binding.store_id,
            "projection_version": PROJECTION_VERSION,
            "source_log_sha256": canonical.source_log_sha256, "event_seq": canonical.event_seq,
            "read_model": "verified_canonical_prefix"}


class MCPWorkTools:
    """Synchronous internal facade; close prevents subsequent calls in this host."""

    def __init__(self, host: TrustedMCPHost, binding: SessionBinding, *,
                 authorize: Callable[..., bool] | None = None,
                 bootstrap_facts: Callable[[], Any] | None = None):
        self._host = host
        self._binding = binding
        self._authorize = authorize
        self._bootstrap_facts = bootstrap_facts
        self._closed = False

    def close(self) -> None:
        self._closed = True

    def work_create(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_work_create", request)

    def work_context(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_work_context import read_work_context
        return self._read("mesh_work_context", request, read_work_context)

    def changes(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_change_reads import read_changes
        return self._read("mesh_changes", request, read_changes)

    def preflight(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_discovery_reads import read_preflight
        return self._read("mesh_preflight", request, read_preflight)

    def identity_status(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_identity_reads import read_identity_status
        return self._read("mesh_identity_status", request, read_identity_status)

    def bootstrap(self, request: Any) -> dict[str, Any]:
        """Compose only from host-supplied facts; never take authority from input."""
        from agent_mesh.core.mcp_bootstrap_composer import compose_bootstrap

        def read(context, payload, *, authorize):
            facts = self._bootstrap_facts() if self._bootstrap_facts else None
            return compose_bootstrap(context, payload, facts=facts,
                                     authorize=authorize)

        return self._read("mesh_bootstrap", request, read)

    def search(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_search_reads import read_search
        return self._read("mesh_search", request, read_search)

    def handoff_resume(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_handoff_reads import read_handoff_resume
        return self._read("mesh_handoff_resume", request, read_handoff_resume)

    def human_action_context(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_human_action_reads import read_human_action_context
        return self._read("mesh_human_action_context", request, read_human_action_context)

    def human_action_create(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_create", request)

    def human_action_revise(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_revise", request)

    def human_action_withdraw(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_withdraw", request)

    def human_action_reopen(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_reopen", request)

    def human_action_curate(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_curate", request)

    def human_action_maintain_revise(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_maintain_revise", request)

    def human_action_maintain_withdraw(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_human_action_maintain_withdraw", request)

    def handoff_save(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_handoff_save", request)

    def ruling_authority(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_ruling_reads import read_ruling_authority
        return self._read("mesh_ruling_authority", request, read_ruling_authority)

    def ruling_record(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_ruling_record", request)

    def ruling_revise(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_ruling_revise", request)

    def ruling_withdraw(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_ruling_withdraw", request)

    def review_gate(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_review_gate_reads import read_review_gate
        return self._read("mesh_review_gate", request, read_review_gate)

    def review_flag(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_review_flag", request)

    def read(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_exact_read import read_exact
        return self._read("mesh_read", request, read_exact)

    def work_outcomes(self, request: Any) -> dict[str, Any]:
        from agent_mesh.core.mcp_work_reads import read_work_outcomes
        return self._read("mesh_work_outcomes", request, read_work_outcomes)

    def _read(self, tool: str, request: Any, reader: Callable[..., dict[str, Any]]) -> dict[str, Any]:
        if self._closed:
            return _failure(tool, "unavailable", "source_unavailable")

        def callback(context):
            provenance = None
            try:
                provenance = _provenance(context, context.recapture_canonical(require_unchanged=True))
                return reader(context, request, authorize=self._authorize)
            except (BacklogAdapterError, MailMutationError, DecisionMutationError,
                    HandoffMutationError, OperationError) as exc:
                try:
                    context.recapture_canonical(require_unchanged=True)
                except Exception:
                    return _failure(tool, "unavailable", "reconciliation_required", provenance)
                return _diagnose(tool, exc, provenance)
            except Exception:
                return _failure(tool, "unavailable", "reconciliation_required", provenance)
        try:
            return self._host.run(self._binding, callback)
        except Exception as exc:
            return _diagnose(tool, exc)

    def work_update(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_work_update", request)

    def work_refer(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_work_refer", request)

    def request_create(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_request_create", request)

    def request_update(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_request_update", request)

    def response_record(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_response_record", request)

    def decision_propose(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_decision_propose", request)

    def decision_revise(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_decision_revise", request)

    def operation_status(self, request: Any) -> dict[str, Any]:
        return self._run("mesh_operation_status", request)

    def _run(self, tool: str, request: Any) -> dict[str, Any]:
        if self._closed:
            return _failure(tool, "unavailable", "source_unavailable")
        status_read = tool == "mesh_operation_status"
        if type(request) is not dict:
            return _failure(tool, "invalid", "invalid_input")
        if status_read:
            if (set(request) != {"domain", "action", "operation_key"}
                    or any(type(value) is not str or not value for value in request.values())):
                return _failure(tool, "invalid", "invalid_input")
            if (request["action"] not in _STATUS_ACTIONS.get(request["domain"], set())
                    or len(request["action"]) > 64 or not _KEY.fullmatch(request["operation_key"])):
                return _failure(tool, "invalid", "invalid_input")
            supported = ((request["domain"] == "backlog"
                          and request["action"] in {"create", "update", "link", "refer"})
                         or (request["domain"], request["action"]) in {
                             ("request", "create"), ("request", "close"),
                             ("request", "reopen"),
                             ("response", "record"),
                             ("decision", "propose"), ("decision", "revise"),
                             ("ruling", "record"), ("ruling", "revise"),
                             ("ruling", "withdraw"),
                             ("human_action", "create"), ("human_action", "revise"),
                             ("human_action", "withdraw"), ("human_action", "reopen"),
                             ("human_action", "curate"),
                             ("human_action", "maintain_revise"),
                             ("human_action", "maintain_withdraw"),
                             ("review", "flag"),
                             ("handoff", "save")})
            if not supported:
                return _failure(tool, "unsupported", "unsupported_operation")

        maintenance_guard = None

        def callback(context):
            provenance = None
            try:
                before = context.recapture_canonical(require_unchanged=True)
                provenance = _provenance(context, before)
                if status_read:
                    if request["domain"] in {"request", "response"}:
                        receipt = mcp_mail_mutations.resolve_mail_operation(context,
                            request["domain"], request["action"], request["operation_key"])
                    elif request["domain"] == "decision":
                        receipt = mcp_decision_mutations.resolve_decision_operation(context,
                            request["action"], request["operation_key"])
                    elif request["domain"] == "ruling":
                        receipt = mcp_ruling_mutations.resolve_ruling_operation(context,
                            request["action"], request["operation_key"])
                    elif request["domain"] == "human_action":
                        if request["action"] in {"maintain_revise", "maintain_withdraw"}:
                            receipt = mcp_human_action_maintenance_mutations.resolve_maintenance_operation(
                                context, request["action"], request["operation_key"])
                        else:
                            receipt = mcp_human_action_mutations.resolve_human_action_operation(
                                context, request["action"], request["operation_key"])
                    elif request["domain"] == "review":
                        receipt = mcp_review_flag_mutations.resolve_review_flag_operation(
                            context, request["operation_key"])
                    elif request["domain"] == "handoff":
                        receipt = mcp_handoff_mutations.resolve_handoff_operation(
                            context, request["operation_key"])
                    elif request["action"] == "refer":
                        receipt = mcp_work_referral.resolve_work_referral_operation(
                            context, request["operation_key"])
                    elif request["action"] == "link":
                        receipt = mcp_backlog.resolve_backlog_link_operation(
                            context, operation_key=request["operation_key"])
                    else:
                        receipt = mcp_backlog_mutations.resolve_backlog_work_operation(
                            context, request["action"], request["operation_key"])
                elif tool == "mesh_work_create":
                    receipt = mcp_backlog_mutations.create_backlog_work(context, request, authorize=self._authorize)
                elif tool == "mesh_work_update":
                    if request.get("action") == "set_fields":
                        receipt = mcp_backlog_mutations.update_backlog_work(context, request, authorize=self._authorize)
                    else:
                        receipt = mcp_backlog.add_backlog_reference(context, request, authorize=self._authorize)
                elif tool == "mesh_work_refer":
                    receipt = mcp_work_referral.refer_work(context, request, authorize=self._authorize)
                elif tool == "mesh_request_create":
                    receipt = mcp_mail_mutations.create_request(context, request, authorize=self._authorize)
                elif tool == "mesh_request_update":
                    receipt = mcp_mail_mutations.update_request(context, request, authorize=self._authorize)
                elif tool == "mesh_response_record":
                    receipt = mcp_mail_mutations.record_response(context, request, authorize=self._authorize)
                elif tool == "mesh_decision_propose":
                    receipt = mcp_decision_mutations.propose_decision(context, request, authorize=self._authorize)
                elif tool == "mesh_decision_revise":
                    receipt = mcp_decision_mutations.revise_decision(context, request, authorize=self._authorize)
                elif tool == "mesh_ruling_record":
                    receipt = mcp_ruling_mutations.record_ruling(context, request, authorize=self._authorize)
                elif tool == "mesh_ruling_revise":
                    receipt = mcp_ruling_mutations.revise_ruling(context, request, authorize=self._authorize)
                elif tool == "mesh_ruling_withdraw":
                    receipt = mcp_ruling_mutations.withdraw_ruling(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_create":
                    receipt = mcp_human_action_mutations.create_human_action(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_revise":
                    receipt = mcp_human_action_mutations.revise_human_action(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_withdraw":
                    receipt = mcp_human_action_mutations.withdraw_human_action(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_reopen":
                    receipt = mcp_human_action_mutations.reopen_human_action(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_curate":
                    receipt = mcp_human_action_mutations.curate_human_action(context, request, authorize=self._authorize)
                elif tool == "mesh_human_action_maintain_revise":
                    receipt = mcp_human_action_maintenance_mutations.maintain_revise_human_action(
                        context, request, authorize=self._authorize,
                        maintenance_guard=maintenance_guard)
                elif tool == "mesh_human_action_maintain_withdraw":
                    receipt = mcp_human_action_maintenance_mutations.maintain_withdraw_human_action(
                        context, request, authorize=self._authorize,
                        maintenance_guard=maintenance_guard)
                elif tool == "mesh_review_flag":
                    receipt = mcp_review_flag_mutations.flag_review_assurance(context, request, authorize=self._authorize)
                elif tool == "mesh_handoff_save":
                    receipt = mcp_handoff_mutations.save_handoff(context, request, authorize=self._authorize)
                else:
                    raise MailMutationError("unsupported_operation")
                # Write provenance must include the appended outcome. Evidence-only
                # recapture permits a pending projection journal without recovery.
                after = context.recapture_canonical(require_unchanged=status_read,
                    allow_pending_journal=not status_read)
                result = _envelope(tool)
                result["snapshot"] = _provenance(context, after)
                if status_read:
                    result["result"] = {"state": receipt["commit_state"] if receipt else "not_found",
                        "normalized_input_sha256": receipt["normalized_input_sha256"] if receipt else None,
                        "operation_receipt": receipt}
                else:
                    result["receipt"] = receipt
                if receipt and receipt["derived_state"] == "unavailable":
                    result["status"] = "incomplete"
                    result["omissions"] = [{"component": "derived_state", "count": None, "reason": "unavailable"}]
                    if (receipt.get("domain") == "backlog"
                            and receipt.get("action") == "refer"
                            and receipt.get("referral", {}).get("state") == "intent_recorded"):
                        result["recovery"] = {"kind": "same_key_retry",
                            "tool": "mesh_work_refer",
                            "operation_key": receipt["operation_key"]}
                    else:
                        result["recovery"] = {"kind": "operator_setup", "code": "repair_store"}
                return result
            except (BacklogAdapterError, MailMutationError, DecisionMutationError,
                    HandoffMutationError, HumanActionMutationError,
                    ReviewFlagMutationError, RulingMutationError,
                    WorkReferralError, OperationError) as exc:
                # Ordinary rejection is justified only while the original admitted
                # boundary still holds. An authorizer/service can fail after append.
                try:
                    context.recapture_canonical(require_unchanged=True)
                except Exception:
                    return _failure(tool, "unavailable", "reconciliation_required", provenance)
                return _diagnose(tool, exc, provenance)
            except SessionAuthorityError:
                return _failure(tool, "unavailable", "reconciliation_required", provenance)
            except Exception:
                return _failure(tool, "unavailable", "reconciliation_required", provenance)
        try:
            with ExitStack() as maintenance_stack:
                if tool in {"mesh_human_action_maintain_revise", "mesh_human_action_maintain_withdraw"}:
                    # The host takes the project lock before callback. Acquire
                    # managed ownership first, and keep it through append. If
                    # unavailable, callback may only return an exact old receipt.
                    from agent_mesh.core.human_action_maintenance_writer import (
                        maintenance_writer_append_guard,
                    )
                    action = "maintain_revise" if tool.endswith("maintain_revise") else "maintain_withdraw"
                    validated = mcp_human_action_maintenance_mutations._validate(request, action)
                    try:
                        maintenance_guard = maintenance_stack.enter_context(
                            maintenance_writer_append_guard(
                                self._host._load_config(),
                                kind="human_action_maintain_revised" if action == "maintain_revise"
                                else "human_action_maintain_withdrawn",
                                actor=self._binding.participant,
                                operation_key=mcp_human_action_maintenance_mutations._persistence_key(
                                    self._binding, action, validated["operation_key"]),
                            )
                        )
                    except Exception:
                        # Never create a new event without the lease. Exact
                        # committed retries remain available as historical reads.
                        maintenance_guard = None
                return self._host.run(self._binding, callback)
        except (HostBoundaryError, SessionAuthorityError) as exc:
            return _diagnose(tool, exc)
        except Exception:
            return _failure(tool, "unavailable", "reconciliation_required")
