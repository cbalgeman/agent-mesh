"""agent-q CLI — read side."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import time
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, cast

from agent_mesh import __version__, document_library
from agent_mesh.config import AgentMeshConfig, ConfigError, load_config
from agent_mesh.core.agent_instances import (
    INSTANCE_ID_RE,
    RESERVED_INSTANCE_ENV_VARS,
    AgentInstanceError,
    bind_agent_instance,
    resolve_authoring_actor,
    reset_agent_instance,
    selected_agent_instance,
)
from agent_mesh.core.agent_notifications import (
    DEFAULT_AGENT_NOTIFICATION_BYTES,
    DEFAULT_AGENT_NOTIFICATION_LIMIT,
    AgentNotificationError,
    build_agent_instance_wait_report,
    build_agent_outcome_notification_list,
    validate_wait_reply_requests,
)
from agent_mesh.core.attention import rank_attention_items
from agent_mesh.core.decision_schema import (
    DECISION_FILE_EVIDENCE_KINDS,
    DecisionBodyIntegrityError,
    DecisionVerificationError,
    VERIFICATION_EXECUTABLE_STATUSES,
    VERIFICATION_EXECUTION_MODE_ARGV,
    VERIFICATION_EXECUTION_MODE_LEGACY_ARGV,
    VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1,
    decision_completeness_issues,
    decision_file_evidence_detail,
    decision_lineage_summary,
    decision_review_progress,
    decision_verification_from_projection,
    normalize_decision_review_policy,
    read_verified_decision_body,
)
from agent_mesh.core.decision_projection import (
    decision_globs_from_projection,
    decision_revision_sha_from_projection,
)
from agent_mesh.core.decision_applicability import (
    DecisionPathError,
    evaluate_decision_applicability,
    normalize_candidate_paths,
)
from agent_mesh.core.decision_context import (
    DECISION_CONTEXT_SCHEMA,
    MAX_DECISION_CONTEXT_JSON_BYTES as DEFAULT_MAX_DECISION_CONTEXT_JSON_BYTES,
    build_decision_context,
    render_bounded_decision_context_json,
)
from agent_mesh.core.contract_documents import (
    UnsupportedContractDocuments, contract_text_request, retrieve_contract_text,
    unavailable_contract_text, render_contract_text_json, MAX_CONTRACT_TEXT_BYTES,
)
from agent_mesh.core.decision_invariants import (
    MAX_INVARIANT_PROJECTION_BYTES,
    MAX_INVARIANTS,
    DecisionInvariantError,
    build_invariant_projection,
    build_unavailable_invariant_projection,
    invariant_activation_acceptance_issues,
    invariant_resolution_issues,
    resolve_safe_verification_definition,
    verification_definition_sha256,
    normalize_invariant_selector,
    validate_invariant_projection_limits,
)
from agent_mesh.core.decision_digest import DecisionDigestOverflow, render_decision_digest
from agent_mesh.core.events import Event, EventProtocolError, append_event, generate_event_id
from agent_mesh.core.human_actions import (
    ATTENTION_LABELS,
    HumanActionSchemaError,
    build_human_action_cursor,
    compare_human_action_cursors,
    human_action_contract_capabilities,
    human_action_event_reason,
    human_action_reference_freshness,
)
from agent_mesh.core.human_action_writer import HumanActionWriterError
from agent_mesh.core.human_contact import (
    HumanContactError,
    load_human_contact_status,
)
from agent_mesh.core.ids import new_public_message_id, new_ulid
from agent_mesh.core.instance_registry import preflight_dispatch_registrar
from agent_mesh.core.git_changes import (
    GitChangeMode,
    GitChangeUnavailable,
)
from agent_mesh.core.handoff import (
    MAX_HANDOFF_RENDER_BYTES,
    HandoffStopLine,
)
from agent_mesh.core.handoff_context import (
    bounded_handoff_context,
    build_handoff_context,
    handoff_store_freshness,
    list_handoff_rows,
    public_handoff_row,
    render_handoff_markdown,
    select_handoff,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.work_outcomes import (
    DEFAULT_WORK_OUTCOME_LIMIT,
    MAX_WORK_OUTCOME_LIMIT,
    WorkOutcomeQueryError,
    build_work_outcome_export,
)
from agent_mesh.core.assurance import (
    AssuranceResolutionError,
    ReviewResponseError,
    append_assurance_lifecycle_transition,
    assurance_lifecycle_for_response,
    parse_review_response,
    resolve_artifact_subject,
    resolve_current_change_set_subject,
    resolve_decision_subject,
    resolve_typed_artifact_ref,
    validate_typed_artifact_refs,
)
from agent_mesh.core.dispatch_schema import (
    assurance_policy_revision,
    classify_review_independence,
)
from agent_mesh.core.workflow_origin import WORKFLOW_ORIGINS
from agent_mesh.core.external_recovery_plan import (
    ExternalRecoveryPlanError,
    build_external_recovery_plan_report,
)
from agent_mesh.core.chain import verify_chain
from agent_mesh.dispatch.process_io import run_bounded_process
from agent_mesh.core.context_delivery import (
    MAX_CONTEXT_BOOTSTRAP_SECONDS,
    MAX_CONTEXT_SNAPSHOT_BYTES,
    MAX_CONTEXT_SNAPSHOT_EVENTS,
    ContextDeliveryRequestError,
    build_handoff_invariant_rehydration,
    build_context_bootstrap,
    build_unavailable_context_bootstrap,
    load_builtin_lifecycle_mapping,
    load_delivery_report,
    load_lifecycle_mapping,
    load_prior_cursor,
    render_bounded_context_bootstrap_json,
)
from agent_mesh.core.lock import LockHandle, acquire, force_unlock
from agent_mesh.core.recovery import RecoveryStopLine, recover
from agent_mesh.core.reference_context import (
    BoundedReferenceText,
    MAX_REFERENCE_CONTEXT_OCCURRENCES,
    MAX_REFERENCE_CONTEXT_TEXT_BYTES,
    MAX_REFERENCE_SNAPSHOT_BYTES,
    MAX_REFERENCE_SNAPSHOT_EVENTS,
    MAX_REFERENCE_SNAPSHOT_SECONDS,
    build_reference_context,
    build_unavailable_reference_context,
    render_bounded_reference_context_json,
)
from agent_mesh.core.reference_syntax import (
    ReferenceOccurrence,
    explicit_reference_occurrences,
    extract_reference_occurrences,
)
from agent_mesh.core.request_lifecycle import (
    REQUEST_HYGIENE_VIEWS,
    REQUEST_LIFECYCLE_STATES,
    RequestLifecycleError,
    request_lifecycle_report,
)
from agent_mesh.core.search import (
    DEFAULT_SEARCH_OUTPUT_BYTES,
    DEFAULT_SEARCH_RESULTS,
    MAX_SEARCH_OUTPUT_BYTES,
    MAX_SEARCH_RESULTS,
    MIN_SEARCH_OUTPUT_BYTES,
    SEARCH_DOMAINS,
    SearchRequestError,
    build_search_report,
    normalize_search_domains,
    render_search_json,
    render_search_text,
)
from agent_mesh.message_packet import (
    build_message_packet,
    public_instance_handle_for_id,
    public_message_recipients,
    public_message_sender,
)
from agent_mesh.project_registry import (
    ProjectRegistryError,
    list_library_project_membership_bounded,
)
from agent_mesh.core.source_recovery import (
    SourceRecoveryError,
    SourceSpec,
    build_recovery_ledger,
    load_requested_ids,
)
from agent_mesh.core.source_recovery_audit import (
    SourceRecoveryAuditError,
    build_source_recovery_audit_manifest,
)
from agent_mesh.core.source_recovery_promotion import (
    SourceRecoveryPromotionError,
    build_source_recovery_promotion_plan,
)
from agent_mesh.store.rebuild import (
    BacklogStopLine,
    AgentInstanceStopLine,
    DecisionStopLine,
    DispatchStopLine,
    diagnose_decision_replay,
    read_event_records,
    rebuild_all,
)
from agent_mesh.store.sqlite import (
    body_from_message_row,
    connect,
    initialize_schema,
    json_loads,
    resolve_agent_instance,
    resolve_decision,
    resolve_dispatch_run,
    resolve_message,
)
from agent_mesh.store.read_model import (
    ReadModelUnavailable,
    capture_event_snapshot,
    open_read_model,
)
from agent_mesh.views import locate_message, render_all
from agent_mesh.adapters.base import AdapterSpec
from agent_mesh.dispatch import extract_response_candidate, plan_for, to_message
from agent_mesh.dispatch.adapters import AgentRuntimeAdapter, DispatchHost
from agent_mesh.dispatch.execution import (
    DispatchLockReacquireError,
    cancel_managed_run,
    execute_launch_plan,
    recover_interrupted_managed_run,
    reconcile_expired_policy_attempt,
)
from agent_mesh.dispatch.emitter import emit_retry_exhausted
from agent_mesh.core.assurance import (
    evaluate_review_assurance,
    evaluate_transition_assurance,
)
from agent_mesh.dispatch.policy import (
    DispatchPolicySnapshot,
    append_dispatch_policy,
    build_dispatch_policy,
    current_dispatch_outcome,
)
from agent_mesh.dispatch.review_response import review_response_instructions
from agent_mesh.dispatch.profiles import (
    RuntimePreflightResult,
    preflight_runtime_profile,
    runtime_profile_revision,
)
from agent_mesh.dispatch.runtime import AgentProcessLauncher, CodexAppServerError
from agent_mesh.dispatch.runtime_registry import (
    RuntimeAdapterRegistry,
    RuntimeDriverContext,
    built_in_runtime_registry,
    runtime_registry_for_profile,
)
from agent_mesh.dispatch.types import Message

MAX_DECISION_CONTEXT_JSON_BYTES = DEFAULT_MAX_DECISION_CONTEXT_JSON_BYTES
MAX_DECISION_CONTEXT_TEXT_BYTES = 16 * 1024
DEFAULT_AGENT_RULING_QUERY_BYTES = 8 * 1024
MIN_AGENT_RULING_QUERY_BYTES = 1024
MAX_AGENT_RULING_QUERY_BYTES = 32 * 1024
DEFAULT_HUMAN_ACTION_QUERY_BYTES = 8 * 1024
MIN_HUMAN_ACTION_QUERY_BYTES = 1024
MAX_HUMAN_ACTION_QUERY_BYTES = 32 * 1024
DEFAULT_AUTHORED_PENDING_BYTES = 32 * 1024
DEFAULT_AUTHORED_SHOW_BYTES = 128 * 1024
DEFAULT_WORK_OUTCOME_QUERY_BYTES = 128 * 1024
MIN_WORK_OUTCOME_QUERY_BYTES = 4 * 1024
MAX_WORK_OUTCOME_QUERY_BYTES = 1024 * 1024
MAX_AGENT_WAIT_SECONDS = 3600.0
MAX_DECISION_HOOK_REQUEST_BYTES = 256 * 1024
MAX_REFERENCE_INPUT_BYTES = 2 * 1024 * 1024
MAX_REFERENCE_FILE_BYTES = 1024 * 1024
MAX_REFERENCE_FILES = 1_000
MAX_REFERENCE_PATH_BYTES = 4_096
MAX_DECISION_QUERY_SOURCE_BYTES = 64 * 1024 * 1024
MAX_DECISION_QUERY_EVENTS = 50_000
MAX_DECISION_QUERY_SECONDS = 30.0
MAX_DECISION_LIST_RESULTS = 500
MAX_DECISION_BODY_OUTPUT_BYTES = 512 * 1024
DECISION_HOOK_REQUEST_SCHEMA = "agent-mesh.decision-hook-request.v1"
DECISION_HOOK_BOUNDARIES = frozenset({"edit", "write"})


class DecisionHookRequestError(ValueError):
    """Raised when the provider-neutral hook request is malformed."""


def _decision_list_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 1 <= limit <= MAX_DECISION_LIST_RESULTS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_DECISION_LIST_RESULTS}")
    return limit


def _add_human_action_query_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--recipient", required=True)
    parser.add_argument(
        "--state", choices=("pending", "resolved", "withdrawn"), default="pending"
    )
    parser.add_argument(
        "--kind", choices=("information", "choice", "review", "action", "approval")
    )
    parser.add_argument("--attention", choices=("triage", "A0", "A1", "A2", "A3", "A4"))
    parser.add_argument("--work", action="append", default=[])
    parser.add_argument("--lane", action="append", default=[])
    parser.add_argument("--source", action="append", default=[])
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument(
        "--max-bytes", type=int, default=DEFAULT_HUMAN_ACTION_QUERY_BYTES
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--format", choices=("full", "digest", "ranked-digest"), default="full",
        help=("digest gives a 100-character ask; ranked-digest adds effective tier "
              "and scoped 1-based position (pending only)"),
    )


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    explicit_instance = getattr(args, "instance", None) or ""
    if INSTANCE_ID_RE.fullmatch(selected_agent_instance(explicit_instance)):
        print(
            "agent-q: raw AI instance IDs are diagnostic-only; use the instance handle",
            file=sys.stderr,
        )
        return 2
    instance_token = bind_agent_instance(getattr(args, "instance", None))
    try:
        return int(args.func(args))
    except HumanActionWriterError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"schema": "agent-mesh.human-action-writer-error.v1",
                              "ok": False, "code": exc.code, "detail": exc.detail}, sort_keys=True))
        else:
            print(f"agent-q human-actions writer: {exc}", file=sys.stderr)
        return 2
    except (
        AgentInstanceError,
        AgentNotificationError,
        AssuranceResolutionError,
        ConfigError,
        EventProtocolError,
        HumanContactError,
        RequestLifecycleError,
        SearchRequestError,
    ) as exc:
        print(f"agent-q: {exc}", file=sys.stderr)
        return 2
    except DecisionHookRequestError as exc:
        print(f"agent-q decisions hook: invalid request: {exc}", file=sys.stderr)
        return 2
    except UnsupportedContractDocuments as exc:
        print(f"agent-q: contract context unavailable: {exc}", file=sys.stderr)
        return 3
    except GitChangeUnavailable as exc:
        print(f"agent-q: Git change subject unavailable: {exc}", file=sys.stderr)
        return 2
    except ContextDeliveryRequestError as exc:
        print(f"agent-q context bootstrap: invalid request: {exc}", file=sys.stderr)
        return 2
    except DecisionPathError as exc:
        print(f"agent-q: invalid decision path: {exc}", file=sys.stderr)
        return 2
    except ReadModelUnavailable as exc:
        decision_context_json = getattr(args, "func", None) is cmd_decisions_hook or (
            getattr(args, "func", None) is cmd_decisions_preflight and getattr(args, "json", False)
        )
        if getattr(args, "func", None) is cmd_context_bootstrap:
            result = build_unavailable_context_bootstrap(str(exc))
            rendered, _ = render_bounded_context_bootstrap_json(
                result,
                pretty=getattr(args, "pretty", False),
            )
            print(rendered)
        elif decision_context_json:
            paths = list(
                getattr(
                    args,
                    "_decision_context_paths",
                    getattr(args, "path", []),
                )
            )
            print(
                json.dumps(
                    {
                        "schema": DECISION_CONTEXT_SCHEMA,
                        "privacy_class": "project_private",
                        "context_status": "unavailable",
                        "complete": False,
                        "repository": None,
                        "request": {
                            "boundary": getattr(args, "_decision_context_boundary", "task"),
                            "path_count": len(paths),
                            "paths": [],
                        },
                        "decisions": [],
                        "diagnostics": [str(exc)[:1000]],
                    },
                    sort_keys=True,
                )
            )
        else:
            print(f"agent-q: read model unavailable: {exc}", file=sys.stderr)
        return 3
    except (AgentInstanceStopLine, BacklogStopLine, DecisionStopLine, DispatchStopLine) as exc:
        print(f"agent-q: {exc.code}: {exc.detail}", file=sys.stderr)
        return 1
    except RecoveryStopLine as exc:
        print(f"agent-q: {exc.code}", file=sys.stderr)
        return 1
    except (
        SourceRecoveryError,
        SourceRecoveryAuditError,
        SourceRecoveryPromotionError,
        ExternalRecoveryPlanError,
    ) as exc:
        command = getattr(locals().get("args", None), "command", "recover-sources")
        print(f"agent-q {command}: {exc}", file=sys.stderr)
        return 1
    finally:
        reset_agent_instance(instance_token)


def _rebuild_all_locked(config):
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        return rebuild_all(config)
    finally:
        lock_handle.release()


def _render_all_locked(config):
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        rebuild_all(config)
        return render_all(config)
    finally:
        lock_handle.release()


def _authoring_actor(config, *, explicit_actor: str | None = None) -> str:
    return resolve_authoring_actor(
        read_event_records(config.events_path),
        default_actor=config.default_sender,
        explicit_actor=explicit_actor,
        configured_participants=config.participants,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-q",
        description="Read, find, inspect, resume, and recover canonical Agent Mesh state.",
        epilog=(
            "Start: agent-q context bootstrap --pretty | Find: agent-q search TEXT | "
            "Inspect: agent-q packet --id REQ-ID | Resume: agent-q handoff resume --lane LANE "
            "--json | Recover: agent-q recover"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--instance",
        help="authoring AI instance handle for read commands that append outcomes",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    list_cmd = sub.add_parser("list", help="list projected messages with exact filters")
    list_cmd.add_argument("--status")
    list_cmd.add_argument("--to")
    list_cmd.add_argument("--to-instance")
    list_cmd.add_argument("--origin", choices=WORKFLOW_ORIGINS)
    list_cmd.add_argument("--json", action="store_true")
    list_cmd.set_defaults(func=cmd_list)

    locate = sub.add_parser("locate", help="locate one canonical message and its view hint")
    locate.add_argument("message_id")
    locate.set_defaults(func=cmd_locate)

    body = sub.add_parser("body", help="read one message body by exact public ID")
    body.add_argument("--id", required=True, dest="message_id")
    body.set_defaults(func=cmd_body)

    packet = sub.add_parser("packet", help="read bounded context for one message thread")
    packet.add_argument("--id", required=True, dest="message_id")
    packet.add_argument("--max-body-chars", type=int, default=20_000)
    packet.add_argument("--max-thread-body-chars", type=int, default=2_000)
    packet.add_argument("--max-thread-messages", type=int, default=12)
    packet.add_argument("--warn-tokens", type=int, default=12_000)
    packet.add_argument(
        "--contract-documents-v1", action="store_true",
        help="request packet v2 with bounded contract-document v1 metadata (no text)",
    )
    packet.set_defaults(func=cmd_packet)

    thread = sub.add_parser("thread", help="list the canonical thread containing one message")
    thread.add_argument("message_id")
    thread.set_defaults(func=cmd_thread)

    trace = sub.add_parser("trace", help="trace one message's provenance and causal links")
    trace.add_argument("message_id")
    trace.add_argument("--show-source", action="store_true")
    trace.set_defaults(func=cmd_trace)

    render = sub.add_parser("render", help="regenerate human-readable derived views")
    render.add_argument("--all", action="store_true")
    render.set_defaults(func=cmd_render)

    rebuild = sub.add_parser("rebuild", help="rebuild derived projections from canonical events")
    rebuild.add_argument("--all", action="store_true")
    rebuild.set_defaults(func=cmd_rebuild)

    recover_cmd = sub.add_parser("recover", help="repair interrupted append and dispatch state")
    recover_cmd.add_argument("--force-unlock", action="store_true")
    recover_cmd.add_argument("--resolve-event")
    recover_cmd.add_argument("--resolve-decision")
    recover_cmd.add_argument("--resolve-dispatch")
    recover_cmd.set_defaults(func=cmd_recover)

    recover_sources = sub.add_parser(
        "recover-sources", help="build a bounded ledger from explicit provider histories"
    )
    recover_sources.add_argument("--ids-file", required=True, type=Path)
    recover_sources.add_argument("--source", required=True, action="append", type=Path)
    recover_sources.add_argument(
        "--source-kind",
        action="append",
        choices=("claude_code_history", "codex_history"),
        help=(
            "source-channel kind override. One value applies to all sources; "
            "one per --source pairs by order; omit to infer per path"
        ),
    )
    recover_sources.add_argument("--output", type=Path)
    recover_sources.add_argument("--pretty", action="store_true")
    recover_sources.set_defaults(func=cmd_recover_sources)

    audit_recovered = sub.add_parser(
        "audit-recovered-sources", help="audit a recovered-source ledger before promotion"
    )
    audit_recovered.add_argument("--ledger", required=True, type=Path)
    audit_recovered.add_argument("--output", required=True, type=Path)
    audit_recovered.add_argument("--pretty", action="store_true")
    audit_recovered.add_argument("--max-alternatives", type=int, default=3)
    audit_recovered.set_defaults(func=cmd_audit_recovered_sources)

    plan_promotions = sub.add_parser(
        "plan-source-promotions", help="plan selective durable promotion of reviewed sources"
    )
    plan_promotions.add_argument("--promotion-review", required=True, type=Path)
    plan_promotions.add_argument("--output", required=True, type=Path)
    plan_promotions.add_argument("--pretty", action="store_true")
    plan_promotions.set_defaults(func=cmd_plan_source_promotions)

    external_recovery = sub.add_parser(
        "report-external-recovery-plan", help="report bounded external recovery work"
    )
    external_recovery.add_argument("--plan", required=True, type=Path)
    external_recovery.add_argument("--output", required=True, type=Path)
    external_recovery.add_argument("--pretty", action="store_true")
    external_recovery.set_defaults(func=cmd_report_external_recovery_plan)

    verify = sub.add_parser("verify-chain", help="verify the canonical append-only hash chain")
    verify.add_argument("events_path", nargs="?")
    verify.set_defaults(func=cmd_verify_chain)

    status = sub.add_parser("status", help="show canonical projection health and counts")
    status.add_argument("--writes", action="store_true")
    status.set_defaults(func=cmd_status)

    search = sub.add_parser(
        "search",
        help="find exact or full-text matches across bounded canonical registers",
        description=(
            "Search one verified current-project snapshot. Results are bounded by both row "
            "and rendered-byte limits; unavailable domains are reported, not treated as empty."
        ),
    )
    search.add_argument("query", help="non-empty exact value or text fragment")
    search.add_argument(
        "--domain",
        action="append",
        choices=SEARCH_DOMAINS,
        default=[],
        help="register to search; may repeat (default: every currently available register)",
    )
    search.add_argument(
        "--mode",
        choices=("exact", "text"),
        default="text",
        help="whole-field equality or case-insensitive literal substring search",
    )
    search.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_SEARCH_RESULTS,
        help=f"maximum returned rows across all domains (1-{MAX_SEARCH_RESULTS})",
    )
    search.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_SEARCH_OUTPUT_BYTES,
        help=(
            "maximum rendered output bytes "
            f"({MIN_SEARCH_OUTPUT_BYTES}-{MAX_SEARCH_OUTPUT_BYTES})"
        ),
    )
    search.add_argument("--json", action="store_true", help="emit the versioned full envelope")
    search.set_defaults(func=cmd_search)

    requests = sub.add_parser(
        "requests", help="inspect truthful request lifecycle and hygiene state"
    )
    request_sub = requests.add_subparsers(dest="request_command", required=True)
    request_lifecycle = request_sub.add_parser(
        "lifecycle",
        help="query bounded waiting, response-recorded, and closed request state",
    )
    request_lifecycle.add_argument("--state", choices=REQUEST_LIFECYCLE_STATES)
    request_lifecycle.add_argument("--hygiene", choices=REQUEST_HYGIENE_VIEWS)
    request_lifecycle.add_argument("--query", default="")
    request_lifecycle.add_argument("--minimum-age-days", type=int, default=0)
    request_lifecycle.add_argument("--include-snoozed", action="store_true")
    request_lifecycle.add_argument("--limit", type=int, default=100)
    request_lifecycle.add_argument("--json", action="store_true")
    request_lifecycle.set_defaults(func=cmd_requests_lifecycle)

    events = sub.add_parser("events", help="list canonical events with exact filters")
    events.add_argument("--kind")
    events.add_argument("--thread")
    events.add_argument("--actor-instance")
    events.add_argument("--json", action="store_true")
    events.set_defaults(func=cmd_events)

    backlog = sub.add_parser("backlog", help="inspect backlog items and their event history")
    backlog_sub = backlog.add_subparsers(dest="backlog_command", required=True)
    backlog_list = backlog_sub.add_parser("list", help="list backlog items with exact filters")
    backlog_list.add_argument("--status")
    backlog_list.add_argument("--lane")
    backlog_list.add_argument("--owner-instance")
    backlog_list.add_argument("--origin", choices=WORKFLOW_ORIGINS)
    backlog_list.add_argument("--limit", type=_decision_list_limit, default=100)
    backlog_list.add_argument("--json", action="store_true")
    backlog_list.set_defaults(func=cmd_backlog_list)
    backlog_get = backlog_sub.add_parser(
        "get",
        help="inspect one backlog item by exact ID (show is an alias)",
    )
    backlog_show = backlog_sub.add_parser(
        "show",
        help="alias for backlog get",
    )
    for backlog_item in (backlog_get, backlog_show):
        backlog_item.add_argument("item_id", nargs="?")
        backlog_item.add_argument("--id", dest="item_id_option")
        backlog_item.add_argument("--json", action="store_true")
        backlog_item.set_defaults(func=cmd_backlog_get)
    backlog_events = backlog_sub.add_parser("events", help="list events for one backlog item")
    backlog_events.add_argument("item_id")
    backlog_events.set_defaults(func=cmd_backlog_events)

    outcomes = sub.add_parser(
        "outcomes", help="inspect version-bound evidence for one exact work item"
    )
    outcomes_sub = outcomes.add_subparsers(dest="outcomes_command", required=True)
    outcomes_show = outcomes_sub.add_parser(
        "show", help="export exact linked evidence for one backlog item"
    )
    outcomes_show.add_argument("work_id")
    outcomes_show.add_argument(
        "--limit", type=int, default=DEFAULT_WORK_OUTCOME_LIMIT
    )
    outcomes_show.add_argument(
        "--max-bytes", type=int, default=DEFAULT_WORK_OUTCOME_QUERY_BYTES
    )
    outcomes_show.add_argument("--json", action="store_true")
    outcomes_show.set_defaults(func=cmd_outcomes_show)

    context = sub.add_parser("context", help="discover bounded startup and freshness context")
    context_sub = context.add_subparsers(dest="context_command", required=True)
    context_bootstrap = context_sub.add_parser(
        "bootstrap",
        help="emit provider-neutral startup context and an ordered command sequence",
        description=("Emit a bounded mutation-free canonical bootstrap and freshness cursor."),
    )
    context_bootstrap.add_argument("--prior-cursor", type=Path)
    delivery_source = context_bootstrap.add_mutually_exclusive_group()
    delivery_source.add_argument(
        "--mapping",
        type=Path,
        help="optional static lifecycle mapping; schema conformance is not installed support",
    )
    delivery_source.add_argument(
        "--report",
        type=Path,
        help="optional closed harness self-report; self-report cannot claim verified state",
    )
    delivery_source.add_argument(
        "--builtin-mapping",
        choices=("claude", "codex-hermes", "generic-local"),
        help="wheel-available schema-only lifecycle mapping",
    )
    context_bootstrap.add_argument(
        "--full",
        action="store_true",
        help="include the complete byte-stable protocol discovery manual",
    )
    context_bootstrap.add_argument("--pretty", action="store_true")
    context_bootstrap.set_defaults(func=cmd_context_bootstrap)
    context_rehydrate = context_sub.add_parser(
        "rehydrate",
        help="emit compact context from one exact checkpoint and rule scope",
        description=(
            "Select one canonical checkpoint and emit only its objective, stop line, "
            "current rule lines, active references, freshness, omissions, and follow-up argv."
        ),
    )
    handoff_selector = context_rehydrate.add_mutually_exclusive_group(required=True)
    handoff_selector.add_argument("--handoff")
    handoff_selector.add_argument("--lane")
    handoff_selector.add_argument("--work")
    context_rehydrate.add_argument(
        "--path",
        action="append",
        default=[],
        help="exact planned path; repeat to override the checkpoint lane/work rule scope",
    )
    context_rehydrate.add_argument("--pretty", action="store_true")
    context_rehydrate.set_defaults(func=cmd_context_rehydrate)

    refs = sub.add_parser("refs", help="resolve typed canonical references in one snapshot")
    refs_sub = refs.add_subparsers(dest="refs_command", required=True)
    refs_resolve = refs_sub.add_parser(
        "resolve",
        help="resolve exact references without repository-wide guessing",
        description=(
            "Resolve explicit or extracted references against one verified canonical snapshot."
        ),
    )
    refs_resolve.add_argument("references", nargs="*")
    refs_resolve.add_argument("--stdin", action="store_true", dest="read_stdin")
    refs_resolve.add_argument("--file", action="append", type=Path, default=[])
    refs_resolve.add_argument("--json", action="store_true")
    refs_resolve.add_argument(
        "--diagnostics",
        action="store_true",
        help="include internal storage identifiers for troubleshooting",
    )
    refs_resolve.set_defaults(func=cmd_refs_resolve)

    instances = sub.add_parser("instances", help="inspect durable public AI-agent instances")
    instance_sub = instances.add_subparsers(dest="instances_command", required=True)
    instance_list = instance_sub.add_parser("list", help="list instances with exact filters")
    instance_list.add_argument("--participant")
    instance_list.add_argument("--status", choices=("active", "terminal", "retired"))
    instance_list.add_argument("--json", action="store_true")
    instance_list.add_argument("--diagnostic", action="store_true")
    instance_list.set_defaults(func=cmd_instances_list)
    instance_show = instance_sub.add_parser("show", help="inspect one public instance handle")
    instance_show.add_argument("identifier")
    instance_show.add_argument("--diagnostic", action="store_true")
    instance_show.set_defaults(func=cmd_instances_show)

    notifications = sub.add_parser(
        "notifications", help="inspect exact-instance outcome notifications"
    )
    notification_sub = notifications.add_subparsers(
        dest="notification_command", required=True
    )
    notification_list = notification_sub.add_parser(
        "list", help="list bounded outcome notifications for one active instance"
    )
    notification_list.add_argument("--to-instance", required=True)
    notification_list.add_argument("--after-event-seq", type=int, default=0)
    notification_list.add_argument(
        "--limit", type=int, default=DEFAULT_AGENT_NOTIFICATION_LIMIT
    )
    notification_list.add_argument(
        "--max-bytes", type=int, default=DEFAULT_AGENT_NOTIFICATION_BYTES
    )
    notification_list.add_argument("--json", action="store_true")
    notification_list.set_defaults(func=cmd_notifications_list)
    notification_drain = notification_sub.add_parser(
        "drain", help="read a from-zero exact-instance outcome inventory"
    )
    notification_drain.add_argument("--limit", type=int, default=DEFAULT_AGENT_NOTIFICATION_LIMIT)
    notification_drain.add_argument("--max-bytes", type=int, default=DEFAULT_AGENT_NOTIFICATION_BYTES)
    notification_drain.add_argument("--cursor-json")
    notification_drain.add_argument("--json", action="store_true")
    notification_drain.set_defaults(func=cmd_notifications_drain)
    notification_show = notification_sub.add_parser(
        "show", help="read one exact-instance outcome notification"
    )
    notification_show.add_argument("notification_id")
    notification_show.add_argument("--expected-event-seq", type=int)
    notification_show.add_argument("--snapshot-json")
    notification_show.add_argument("--max-bytes", type=int, default=DEFAULT_AGENT_NOTIFICATION_BYTES)
    notification_show.add_argument("--json", action="store_true")
    notification_show.set_defaults(func=cmd_notifications_show)

    wait = sub.add_parser(
        "wait", help="wait read-only for exact-instance requests, replies, or outcomes"
    )
    wait.add_argument("--for-instance", required=True)
    wait.add_argument("--replies-to", action="append", default=[])
    wait.add_argument("--after-event-seq", type=int)
    wait.add_argument("--timeout", type=float, default=60.0)
    wait.add_argument("--limit", type=int, default=DEFAULT_AGENT_NOTIFICATION_LIMIT)
    wait.add_argument(
        "--max-bytes", type=int, default=DEFAULT_AGENT_NOTIFICATION_BYTES
    )
    wait.add_argument("--json", action="store_true")
    wait.set_defaults(func=cmd_wait)

    human_contact = sub.add_parser(
        "human-contact", help="inspect exact-participant human contact availability"
    )
    human_contact_sub = human_contact.add_subparsers(
        dest="human_contact_command", required=True
    )
    human_contact_status = human_contact_sub.add_parser(
        "status", help="read one bounded machine-local contact conclusion"
    )
    human_contact_status.add_argument("--participant", required=True)
    human_contact_status.add_argument("--json", action="store_true")
    human_contact_status.set_defaults(func=cmd_human_contact_status)

    rulings = sub.add_parser("rulings", help="inspect bounded agent operational rulings")
    ruling_sub = rulings.add_subparsers(dest="ruling_command", required=True)
    ruling_list = ruling_sub.add_parser("list", help="list rulings with authority filters")
    ruling_list.add_argument("--request")
    ruling_list.add_argument("--state", choices=("active", "withdrawn"))
    ruling_list.add_argument(
        "--disposition",
        choices=(
            "advice_only",
            "action_already_completed",
            "action_requires_separate_mandate",
        ),
    )
    ruling_list.add_argument("--requires-attention", action="store_true")
    ruling_list.add_argument("--limit", type=int, default=10)
    ruling_list.add_argument(
        "--max-bytes", type=int, default=DEFAULT_AGENT_RULING_QUERY_BYTES
    )
    ruling_list.add_argument("--json", action="store_true")
    ruling_list.set_defaults(func=cmd_rulings_list)
    ruling_show = ruling_sub.add_parser("show", help="inspect one ruling by exact ID")
    ruling_show.add_argument("ruling_id")
    ruling_show.add_argument("--history", action="store_true")
    ruling_show.add_argument(
        "--max-bytes", type=int, default=DEFAULT_AGENT_RULING_QUERY_BYTES
    )
    ruling_show.add_argument("--json", action="store_true")
    ruling_show.set_defaults(func=cmd_rulings_show)
    ruling_authority = ruling_sub.add_parser(
        "authority", help="inspect ruling authority attached to one open request"
    )
    ruling_authority.add_argument("request_id")
    ruling_authority.add_argument("--json", action="store_true")
    ruling_authority.set_defaults(func=cmd_rulings_authority)

    human_actions = sub.add_parser(
        "human-actions", help="inspect the configured Needs You action queue"
    )
    human_action_sub = human_actions.add_subparsers(
        dest="human_actions_command", required=True
    )
    human_action_list = human_action_sub.add_parser(
        "list", help="list bounded human actions with exact filters"
    )
    _add_human_action_query_arguments(human_action_list)
    human_action_list.set_defaults(func=cmd_human_actions_list, context_mode=False)
    human_action_context = human_action_sub.add_parser(
        "context", help="read bounded context for selected human actions"
    )
    _add_human_action_query_arguments(human_action_context)
    human_action_context.add_argument(
        "--changed-since-json",
        help="validated prior cursor JSON for a deterministic changed-since read",
    )
    human_action_context.set_defaults(func=cmd_human_actions_list, context_mode=True)
    human_action_show = human_action_sub.add_parser(
        "show", help="inspect one human action by exact ID"
    )
    human_action_show.add_argument("action_id")
    human_action_show.add_argument("--history", action="store_true")
    human_action_show.add_argument(
        "--max-bytes", type=int, default=DEFAULT_HUMAN_ACTION_QUERY_BYTES
    )
    human_action_show.add_argument("--json", action="store_true")
    human_action_show.set_defaults(func=cmd_human_actions_show)
    authored_pending = human_action_sub.add_parser(
        "authored-pending", help="drain pending actions authored by this bound AI instance"
    )
    authored_pending.add_argument("--limit", type=int, default=20)
    authored_pending.add_argument("--max-bytes", type=int, default=DEFAULT_AUTHORED_PENDING_BYTES)
    authored_pending.add_argument("--cursor-json")
    authored_pending.add_argument("--json", action="store_true")
    authored_pending.set_defaults(func=cmd_human_actions_authored_pending)
    authored_show = human_action_sub.add_parser(
        "authored-show", help="read one exact action authored by this bound AI instance"
    )
    authored_show.add_argument("action_id")
    authored_show.add_argument("--expected-revision-sha256")
    authored_show.add_argument("--snapshot-json")
    authored_show.add_argument("--max-bytes", type=int, default=DEFAULT_AUTHORED_SHOW_BYTES)
    authored_show.add_argument("--json", action="store_true")
    authored_show.set_defaults(func=cmd_human_actions_authored_show)
    human_action_config = human_action_sub.add_parser(
        "config", help="show the current human-action configuration"
    )
    human_action_config.add_argument("--json", action="store_true")
    human_action_config.set_defaults(func=cmd_human_actions_config)
    human_action_writer_status = human_action_sub.add_parser(
        "writer-status", help="read this project's exact v2/v3 writer admission status"
    )
    human_action_writer_status.add_argument("--json", action="store_true")
    human_action_writer_status.add_argument("--scope-file", type=Path)
    human_action_writer_status.add_argument("--fixture-file", type=Path)
    human_action_writer_status.add_argument("--governing-repo", type=Path)
    human_action_writer_status.add_argument(
        "--refresh-evidence", action="store_true",
        help="run bounded read-only installed-reader and managed-load checks",
    )
    human_action_writer_status.set_defaults(func=cmd_human_actions_writer_status)
    human_action_writer_preview = human_action_sub.add_parser(
        "writer-preview", help="read a bounded, non-activating writer change preview"
    )
    human_action_writer_preview.add_argument("--by", required=True)
    human_action_writer_preview.add_argument("--state", choices=("enabled", "disabled"), required=True)
    human_action_writer_preview.add_argument("--reason", required=True)
    human_action_writer_preview.add_argument("--json", action="store_true")
    human_action_writer_preview.add_argument("--scope-file", type=Path)
    human_action_writer_preview.add_argument("--governing-repo", type=Path)
    human_action_writer_preview.add_argument("--fixture-file", type=Path)
    human_action_writer_preview.add_argument(
        "--experience-session", type=Path,
        help="explicit selector for an already-authorized disposable Safari fixture tab",
    )
    human_action_writer_preview.set_defaults(func=cmd_human_actions_writer_preview)

    handoff = sub.add_parser("handoff", help="find and resume bounded canonical checkpoints")
    handoff_sub = handoff.add_subparsers(dest="handoff_command", required=True)
    handoff_list = handoff_sub.add_parser(
        "list", help="list handoffs for an exact lane or work ID"
    )
    handoff_list.add_argument("--lane", action="append", default=[])
    handoff_list.add_argument("--work", action="append", default=[])
    handoff_list.add_argument("--limit", type=int, default=10)
    handoff_list.add_argument("--json", action="store_true")
    handoff_list.set_defaults(func=cmd_handoff_list)
    handoff_read = handoff_sub.add_parser("read", help="read one handoff by exact ID")
    handoff_read.add_argument("handoff_id")
    handoff_read.add_argument("--max-bytes", type=int, default=MAX_HANDOFF_RENDER_BYTES)
    handoff_read.add_argument("--json", action="store_true")
    handoff_read.set_defaults(func=cmd_handoff_read)
    handoff_resume = handoff_sub.add_parser("resume", help="resume one current lane/work checkpoint or exact saved ID")
    handoff_resume.add_argument("handoff_id", nargs="?", default="")
    handoff_resume.add_argument("--lane", default="")
    handoff_resume.add_argument("--work", default="")
    handoff_resume.add_argument("--max-bytes", type=int, default=MAX_HANDOFF_RENDER_BYTES)
    handoff_resume.add_argument("--json", action="store_true")
    handoff_resume.set_defaults(func=cmd_handoff_resume)

    decisions = sub.add_parser("decisions", help="inspect decision lifecycle and applicability")
    decision_sub = decisions.add_subparsers(dest="decision_command", required=True)
    dec_list = decision_sub.add_parser("list", help="list decisions with exact filters")
    dec_list.add_argument("--status")
    tier_filter = dec_list.add_mutually_exclusive_group()
    tier_filter.add_argument("--tier")
    tier_filter.add_argument(
        "--invalid-tier",
        action="store_true",
        help="show preserved historical decisions outside the canonical tier vocabulary",
    )
    dec_list.add_argument("--scope")
    dec_list.add_argument("--owner")
    dec_list.add_argument(
        "--incomplete",
        action="store_true",
        help="show only decisions that are incomplete under the current contract",
    )
    dec_list.add_argument(
        "--limit",
        type=_decision_list_limit,
        default=MAX_DECISION_LIST_RESULTS,
        help=f"maximum rows to print (1-{MAX_DECISION_LIST_RESULTS})",
    )
    dec_list.set_defaults(func=cmd_decisions_list)

    show = decision_sub.add_parser("show", help="inspect one decision by exact ID")
    show.add_argument("identifier")
    show.add_argument("--references", action="store_true")
    show.add_argument("--evidence", action="store_true")
    show.add_argument("--assumptions", action="store_true")
    show.add_argument("--invariants", action="store_true")
    show.add_argument(
        "--body",
        action="store_true",
        help="include the integrity-checked canonical Markdown body",
    )
    show.add_argument(
        "--diagnostics",
        action="store_true",
        help="include internal storage identifiers for troubleshooting",
    )
    show.add_argument("--json", action="store_true", help="emit a versioned detail envelope")
    show.set_defaults(func=cmd_decisions_show)

    log = decision_sub.add_parser("log", help="list canonical events for one decision")
    log.add_argument("identifier")
    log.set_defaults(func=cmd_decisions_log)

    search = decision_sub.add_parser("search", help="search decision IDs, titles, and summaries")
    search.add_argument("query")
    search.set_defaults(func=cmd_decisions_search)

    diagnose = decision_sub.add_parser(
        "diagnose",
        help="diagnose the first decision replay failure without mutating state",
        description=(
            "Replay the canonical log in memory and report the first decision stop-line. "
            "This command never edits or quarantines canonical events."
        ),
    )
    diagnose.set_defaults(func=cmd_decisions_diagnose)

    at = decision_sub.add_parser("at", help="find decisions applicable to one repository path")
    at.add_argument("path")
    at.set_defaults(func=cmd_decisions_at)

    bundle = decision_sub.add_parser(
        "bundle", help="compose a bounded read-only governing-document bundle",
    )
    bundle.add_argument("--repo", required=True)
    bundle.add_argument("--store-id", required=True)
    bundle.add_argument("--path", action="append", default=[])
    bundle.add_argument("--message-ref")
    bundle.add_argument("--review-decision")
    bundle.add_argument("--review-revision-sha256")
    bundle.add_argument("--include-text", action="store_true")
    bundle.add_argument("--json", action="store_true", required=True)
    bundle.set_defaults(func=cmd_decisions_bundle)

    contract_text = decision_sub.add_parser(
        "contract-text", help="retrieve one exact revision-bound contract as JSON",
    )
    for selector in ("repo", "store-id", "decision", "decision-revision-sha256", "path", "sha256"):
        contract_text.add_argument("--" + selector, required=True)
    contract_text.add_argument("--max-bytes", type=int, default=MAX_CONTRACT_TEXT_BYTES)
    contract_text.add_argument("--json", action="store_true", required=True)
    contract_text.set_defaults(func=cmd_decisions_contract_text)

    preflight = decision_sub.add_parser(
        "preflight",
        help="return bounded decision context for planned paths",
        description="Return applicable current decisions without mutating projection state.",
    )
    preflight.add_argument("--path", action="append", default=[])
    preflight_output = preflight.add_mutually_exclusive_group()
    preflight_output.add_argument("--json", action="store_true")
    preflight_output.add_argument(
        "--digest",
        action="store_true",
        help="render compact path-scoped guidance while retaining --json for machines",
    )
    preflight.add_argument("--include-proposed", action="store_true")
    preflight.add_argument(
        "--contract-documents-v1", action="store_true",
        help="request decision-context v2 contract metadata; requires --json",
    )
    preflight.add_argument(
        "--diagnostics",
        action="store_true",
        help="include internal storage identifiers for troubleshooting",
    )
    preflight.set_defaults(func=cmd_decisions_preflight)

    rules = decision_sub.add_parser(
        "rules",
        help="project structured in-force invariants for exact selectors",
        description="Return bounded structured invariants from one exact selector.",
    )
    rule_selector = rules.add_mutually_exclusive_group(required=True)
    rule_selector.add_argument("--path", action="append")
    rule_selector.add_argument("--decision")
    rule_selector.add_argument("--work")
    rule_selector.add_argument("--lane")
    rules.add_argument("--include-proposed", action="store_true")
    rules.add_argument("--changed-since", type=Path)
    rules.add_argument("--max-items", type=int, default=MAX_INVARIANTS)
    rules.add_argument("--max-bytes", type=int, default=MAX_INVARIANT_PROJECTION_BYTES)
    rules.add_argument("--json", action="store_true")
    rules.set_defaults(func=cmd_decisions_rules)

    hook = decision_sub.add_parser(
        "hook",
        help="serve provider-neutral decision preflight over bounded stdin JSON",
        description=(
            "Read one provider-neutral edit/write request from stdin and return "
            "applicable decisions as bounded JSON without mutating projection state."
        ),
    )
    hook.set_defaults(func=cmd_decisions_hook)

    verify_dec = decision_sub.add_parser(
        "verify",
        help="run accepted argv-only decision verification definitions",
        description=(
            "Execute human-approved verification definitions as explicit argv. "
            "Shell interpolation, pipes, redirection, expansion, and command chaining are disabled."
        ),
    )
    verify_dec.add_argument("identifier")
    verify_dec.set_defaults(func=cmd_decisions_verify)

    dispatches = sub.add_parser("dispatches", help="inspect and operate managed dispatch runs")
    dispatch_sub = dispatches.add_subparsers(dest="dispatch_command", required=True)
    disp_list = dispatch_sub.add_parser("list", help="list dispatch policies and runs")
    disp_list.add_argument("--status")
    disp_list.add_argument("--agent")
    disp_list.add_argument("--json", action="store_true")
    disp_list.set_defaults(func=cmd_dispatches_list)
    disp_show = dispatch_sub.add_parser("show", help="inspect one dispatch policy or run")
    disp_show.add_argument("identifier")
    disp_show.set_defaults(func=cmd_dispatches_show)
    disp_log = dispatch_sub.add_parser("log", help="list canonical events for one dispatch")
    disp_log.add_argument("identifier")
    disp_log.set_defaults(func=cmd_dispatches_log)
    disp_status = dispatch_sub.add_parser("status", help="summarize managed dispatch status")
    disp_status.set_defaults(func=cmd_dispatches_status)
    disp_verify = dispatch_sub.add_parser("verify", help="verify dispatch projection invariants")
    disp_verify.set_defaults(func=cmd_dispatches_verify)
    disp_gate = dispatch_sub.add_parser(
        "gate",
        help="evaluate one response and review-assurance gate",
        description=(
            "Evaluate the current response-slot and review.v1 assurance gate for one "
            "frozen dispatch policy without writing canonical state."
        ),
    )
    disp_gate.add_argument("--policy", default="")
    disp_gate.add_argument(
        "--boundary-kind",
        choices=("decision", "path", "backlog_transition", "release"),
    )
    disp_gate.add_argument("--boundary-key")
    disp_gate.add_argument("--json", action="store_true")
    disp_gate.add_argument("--diagnostics", action="store_true")
    disp_gate.set_defaults(func=cmd_dispatches_gate)
    disp_preflight = dispatch_sub.add_parser(
        "preflight", help="check one target runtime profile without launching"
    )
    disp_preflight.add_argument("--target", required=True)
    disp_preflight.add_argument("--profile")
    disp_preflight.set_defaults(func=cmd_dispatches_preflight)
    disp_run = dispatch_sub.add_parser(
        "run",
        help="launch one bounded managed dispatch and record its outcome",
        description=(
            "Create or select one REQ, freeze dispatch.v1, prove runtime capabilities, "
            "launch a managed attempt, and post its bounded RES outcome."
        ),
    )
    disp_run.add_argument("--live", action="store_true")
    disp_run.add_argument("--target", required=True)
    disp_run.add_argument("--profile")
    disp_run.add_argument("--actor")
    request_source = disp_run.add_mutually_exclusive_group(required=True)
    request_source.add_argument("--message")
    request_source.add_argument("--title")
    request_source.add_argument(
        "--policy", help="retry the next attempt under an existing frozen dispatch.v1 policy"
    )
    disp_run.add_argument("--body")
    disp_run.add_argument(
        "--workstream",
        help=(
            "stable human-facing workstream for a new REQ; reuse the same value "
            "to resume supported provider context"
        ),
    )
    disp_run.add_argument(
        "--continue-response",
        help=(
            "public RES identifier from a completed managed dispatch; create a linked "
            "follow-up REQ and reuse its managed context"
        ),
    )
    disp_run.add_argument("--purpose", default="review")
    disp_run.add_argument("--role", default="reviewer")
    disp_run.add_argument("--max-attempts", type=int, default=1)
    subject = disp_run.add_mutually_exclusive_group()
    subject.add_argument("--subject-decision")
    subject.add_argument("--subject-artifact")
    subject.add_argument("--subject-change-mode", choices=("pr", "staged", "worktree", "full"))
    disp_run.add_argument("--subject-change-base")
    disp_run.add_argument(
        "--coverage-kind",
        choices=("decision", "path", "backlog_transition", "release"),
    )
    disp_run.add_argument("--coverage-key")
    disp_run.add_argument("--timeout-seconds", type=int, default=3600)
    disp_run.set_defaults(func=cmd_dispatches_run)
    disp_cancel = dispatch_sub.add_parser(
        "cancel",
        help="cancel one active managed run",
        description=(
            "Terminalize one active managed run as cancelled. A late process result is discarded."
        ),
    )
    disp_cancel.add_argument("--run", required=True)
    disp_cancel.add_argument("--actor")
    disp_cancel.set_defaults(func=cmd_dispatches_cancel)
    disp_assure = dispatch_sub.add_parser(
        "assure",
        help="derive bounded review assurance from a closed response",
        description=(
            "Derive bounded review.v1 evidence from the closed envelope in the current "
            "dispatcher-bound RES. No verdict fields are accepted from the operator."
        ),
    )
    disp_assure.add_argument("--policy", required=True)
    disp_assure.add_argument("--actor")
    disp_assure.set_defaults(func=cmd_dispatches_assure)
    disp_assurance = dispatch_sub.add_parser(
        "assurance",
        help="show current reliance state for one review response",
        description="Show current review reliance state using a public RES reference.",
    )
    disp_assurance.add_argument("--response", required=True)
    disp_assurance.add_argument("--json", action="store_true")
    disp_assurance.add_argument("--diagnostics", action="store_true")
    disp_assurance.set_defaults(func=cmd_dispatches_assurance)
    disp_flag = dispatch_sub.add_parser(
        "flag-assurance",
        help="exclude one contested assurance from gate satisfaction",
        description=(
            "Exclude a materially contested review assurance from gate satisfaction. "
            "The immutable RES remains in history."
        ),
    )
    disp_flag.add_argument("--response", required=True)
    disp_flag.add_argument("--expected-version", required=True, type=int)
    disp_flag.add_argument("--reason-code", required=True)
    disp_flag.add_argument("--note", required=True)
    disp_flag.add_argument("--actor")
    disp_flag.set_defaults(func=cmd_dispatches_flag_assurance)
    disp_retire = dispatch_sub.add_parser(
        "retire-assurance",
        help="permanently retire one human-reviewed flagged assurance",
        description=(
            "Permanently retire one flagged assurance. The actor must belong to the "
            "configured direct-human authority."
        ),
    )
    disp_retire.add_argument("--response", required=True)
    disp_retire.add_argument("--expected-version", required=True, type=int)
    disp_retire.add_argument("--reason-code", required=True)
    disp_retire.add_argument("--note", required=True)
    disp_retire.add_argument("--actor", required=True)
    disp_retire.set_defaults(func=cmd_dispatches_retire_assurance)
    disp_once = dispatch_sub.add_parser("once", help="run one selected queued message")
    disp_once.add_argument("--live", action="store_true")
    disp_once.add_argument("--target", required=True)
    disp_once.add_argument("--profile")
    disp_once.add_argument("--message", required=True)
    disp_once.add_argument("--timeout-seconds", type=int, default=3600)
    disp_once.add_argument("--post-response", action="store_true")
    disp_once.set_defaults(func=cmd_dispatches_once)
    disp_worker = dispatch_sub.add_parser("worker", help="run a bounded dispatch worker batch")
    disp_worker.add_argument("--live", action="store_true")
    disp_worker.add_argument("--target", required=True)
    disp_worker.add_argument("--profile")
    disp_worker.add_argument("--max-runs", type=int, default=1)
    disp_worker.add_argument("--timeout-seconds", type=int, default=3600)
    disp_worker.add_argument("--message", action="append", default=[])
    disp_worker.add_argument("--after-event-seq", type=int, default=None)
    disp_worker.add_argument("--post-response", action="store_true")
    disp_worker.set_defaults(func=cmd_dispatches_worker)

    drivers = sub.add_parser("drivers", help="inspect configured runtime drivers")
    driver_sub = drivers.add_subparsers(dest="driver_command", required=True)
    driver_check = driver_sub.add_parser(
        "check",
        help="run one configured driver's no-model preflight",
        description=(
            "Run the configured driver's no-model-prompt preflight. Agent Mesh appends no "
            "events, but a project-local driver is unsandboxed project code."
        ),
    )
    driver_check.add_argument("--target", required=True)
    driver_check.add_argument("--profile")
    driver_check.set_defaults(func=cmd_drivers_check)
    return parser


def cmd_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        sql = "SELECT * FROM messages WHERE kind='request'"
        params: list[str] = []
        if args.status:
            sql += " AND status=?"
            params.append(args.status)
        if args.to:
            sql += " AND recipients_json LIKE ?"
            params.append(f"%{args.to}%")
        if args.to_instance:
            if INSTANCE_ID_RE.fullmatch(args.to_instance):
                raise ConfigError(
                    "raw AI instance IDs are diagnostic-only; use the instance handle"
                )
            instance = resolve_agent_instance(conn, args.to_instance)
            if instance is None:
                raise ConfigError(f"AGENT_INSTANCE_UNKNOWN: {args.to_instance}")
            sql += " AND recipient_instance_ids_json LIKE ?"
            params.append(f'%"{instance["id"]}"%')
        if args.origin:
            sql += " AND workflow_origin=?"
            params.append(args.origin)
        sql += " ORDER BY created_utc DESC, event_seq DESC"
        rows = conn.execute(sql, params).fetchall()
        if args.json:
            rendered = []
            for row in rows:
                item = {
                    "id": row["id"],
                    "kind": row["kind"],
                    "thread_id": row["thread_id"],
                    "request_id": row["request_id"],
                    "parent_id": row["parent_id"],
                    "sender": public_message_sender(
                        conn,
                        str(row["sender"]),
                        str(row["sender_instance_id"] or ""),
                    ),
                    "recipients": public_message_recipients(
                        conn,
                        json_loads(row["recipients_json"], []),
                        json_loads(row["recipient_instance_ids_json"], []),
                    ),
                    "feature": row["feature_id"],
                    "workflow_origin": row["workflow_origin"],
                    "title": row["title"],
                    "summary": row["summary"],
                    "body_preview": row["body_preview"],
                    "status": row["status"],
                    "resolution": row["resolution"],
                    "created_utc": row["created_utc"],
                    "updated_utc": row["updated_utc"],
                    "event_seq": row["event_seq"],
                }
                rendered.append(item)
            print(json.dumps(rendered, indent=2))
        else:
            for row in rows:
                sender = public_message_sender(
                    conn,
                    str(row["sender"]),
                    str(row["sender_instance_id"] or ""),
                )
                print(
                    f"{row['id']}\t{row['status']}\t{sender}\t"
                    f"{row['title']}\t"
                    f"{row['workflow_origin'] or ''}"
                )
    return 0


def cmd_locate(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        row = resolve_message(snapshot.conn, args.message_id)
        if row is None or row["kind"] not in {"request", "response"}:
            print(f"agent-q locate: not found: {args.message_id}", file=sys.stderr)
            return 1
        found = locate_message(config, args.message_id)
        if not found:
            for line_number, record in enumerate(snapshot.records, start=1):
                if (
                    record.get("kind") in {"req_created", "res_posted"}
                    and record.get("entity_id") == args.message_id
                ):
                    found = (config.events_path, line_number, line_number)
                    break
    if not found:
        print(f"agent-q locate: not found: {args.message_id}", file=sys.stderr)
        return 1
    path, start, end = found
    print(f"{path}:{start}-{end}")
    return 0


def cmd_body(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        row = resolve_message(conn, args.message_id)
        if row is None:
            print(f"agent-q body: not found: {args.message_id}", file=sys.stderr)
            return 1
        print(
            body_from_message_row(row),
            end="" if body_from_message_row(row).endswith("\n") else "\n",
        )
    return 0


def cmd_packet(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        row = resolve_message(conn, args.message_id)
        if row is None:
            print(f"agent-q packet: not found: {args.message_id}", file=sys.stderr)
            return 1
        packet = build_message_packet(
            conn,
            row,
            max_body_chars=args.max_body_chars,
            max_thread_body_chars=args.max_thread_body_chars,
            max_thread_messages=args.max_thread_messages,
            warn_tokens=args.warn_tokens,
            project_root=config.project_root,
            store_id=config.store_id,
            contract_documents_v1=getattr(args, "contract_documents_v1", False),
        )
    if packet["size"]["est_tokens"] > args.warn_tokens:
        print(
            f"agent-q packet: warning: estimated packet size {packet['size']['est_tokens']} "
            f"tokens exceeds --warn-tokens={args.warn_tokens}",
            file=sys.stderr,
        )
    print(json.dumps(packet, indent=2, sort_keys=True))
    return 3 if packet.get("complete") is False else 0


def cmd_thread(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        root = resolve_message(conn, args.message_id)
        if root is None:
            print(f"agent-q thread: not found: {args.message_id}", file=sys.stderr)
            return 1
        thread_id = str(root["thread_id"])
        rows = conn.execute(
            "SELECT * FROM messages WHERE thread_id=? ORDER BY created_utc ASC, event_seq ASC",
            (thread_id,),
        ).fetchall()
        for row in rows:
            parent = row["parent_id"] or "-"
            label = row["title"] if row["kind"] == "request" else row["summary"]
            print(
                f"{row['id']}\t{row['kind']}\tparent={parent}\tfrom={row['sender']}\t{label or ''}"
            )
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        row = resolve_message(conn, args.message_id)
        if row is None:
            print(f"agent-q trace: not found: {args.message_id}", file=sys.stderr)
            return 1
        parent = row["parent_id"] or "-"
        request = row["request_id"] or "-"
        label = row["title"] if row["kind"] == "request" else row["summary"]
        print(f"{row['id']}\t{row['kind']}\tthread={row['thread_id']}\tparent={parent}")
        print(f"request_id: {request}")
        print(f"sender: {row['sender']}")
        print(f"created_utc: {row['created_utc']}")
        if label:
            print(f"label: {label}")
        if args.show_source:
            _print_source_trace(conn, row["id"])
    return 0


def _print_source_trace(conn, message_id: str) -> None:
    row = conn.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
    print(f"body_authority: {row['body_authority'] or 'unknown'}")
    print(f"body_fidelity: {row['body_fidelity'] or '(unspecified)'}")

    selection = conn.execute(
        "SELECT * FROM message_source_selection WHERE message_id=?", (message_id,)
    ).fetchone()
    if selection is None:
        print("source_selection: none")
    else:
        requires_review = "true" if selection["requires_review"] else "false"
        print(
            "source_selection: "
            f"mode={selection['mode']} confidence={selection['confidence']:.3g} "
            f"selected_by={selection['selected_by']} requires_review={requires_review}"
        )
        if selection["requires_review"]:
            print("warning: source_selection requires_review=true")

    refs = conn.execute(
        "SELECT * FROM message_source_context_refs WHERE message_id=? ORDER BY ref_index",
        (message_id,),
    ).fetchall()
    if not refs:
        print("source_context_refs: none")
    else:
        print("source_context_refs:")
        for ref in refs:
            print(
                f"- [{ref['ref_index']}] channel={ref['channel'] or '-'} "
                f"source_id={ref['source_id'] or '-'} "
                f"source_event_id={ref['source_event_id'] or '-'} "
                f"source_kind={ref['source_kind'] or '-'} role={ref['role'] or '-'} "
                f"confidence={_format_optional_confidence(ref['confidence'])} "
                f"uri={ref['source_uri'] or '-'}"
            )

    edges = conn.execute(
        "SELECT * FROM message_causal_edges WHERE message_id=? ORDER BY edge_index",
        (message_id,),
    ).fetchall()
    if not edges:
        print("causal_edges: none")
    else:
        print("causal_edges:")
        for edge in edges:
            print(
                f"- [{edge['edge_index']}] {edge['relation']}: "
                f"{edge['from_ref'] or '-'} -> {edge['to_ref'] or '-'} "
                f"confidence={_format_optional_confidence(edge['confidence'])}"
            )


def _format_optional_confidence(value) -> str:
    if value is None:
        return "-"
    return f"{float(value):.3g}"


def cmd_render(args: argparse.Namespace) -> int:
    config = load_config()
    rendered = _render_all_locked(config)
    for item in rendered:
        print(f"rendered {item.target}")
    _ = args
    return 0


def cmd_rebuild(args: argparse.Namespace) -> int:
    config = load_config()
    lock = acquire(config.agent_dir / ".mail-lock")
    try:
        result = rebuild_all(config)
        render_all(config)
    finally:
        lock.release()
    print(f"rebuilt {result.event_count} events")
    _ = args
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    config = load_config()
    if args.resolve_dispatch:
        from agent_mesh.workbench_service import (
            WorkbenchServiceError,
            workbench_dispatch_recovery,
        )

        actor = _authoring_actor(config)
        try:
            with workbench_dispatch_recovery(config, args.resolve_dispatch) as recovery_lease:
                lock = acquire(config.agent_dir / ".mail-lock")
                try:
                    changed = recover_interrupted_managed_run(
                        config,
                        run_id=args.resolve_dispatch,
                        actor=actor,
                        lock_acquired=True,
                    )
                    rebuild_all(config)
                    render_all(config)
                    recovery_lease.complete()
                finally:
                    lock.release()
        except (ValueError, WorkbenchServiceError) as exc:
            print(f"agent-q recover: {exc}", file=sys.stderr)
            return 2
        print(
            f"dispatch recovery: run={args.resolve_dispatch} "
            f"canonical_changed={str(changed).lower()} marker_retired=true"
        )
        return 0
    forced_unlock = bool(getattr(args, "force_unlock", False))
    if forced_unlock:
        force_unlock(config.agent_dir / ".mail-lock", operator_action=True)
    lock = acquire(config.agent_dir / ".mail-lock")
    try:
        report = recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        render_all(config)
    finally:
        lock.release()
    print(
        "recover: "
        f"auto_recovered={report.auto_recovered} "
        f"discarded_intents={report.discarded_intents} "
        f"replayed_committed={report.replayed_committed} "
        f"forced_unlock={str(forced_unlock).lower()}"
    )
    return 0


def cmd_recover_sources(args: argparse.Namespace) -> int:
    ids = load_requested_ids(args.ids_file)
    if not ids:
        print(
            f"agent-q recover-sources: no REQ-/RES- ids found in {args.ids_file}",
            file=sys.stderr,
        )
        return 1
    source_kinds = args.source_kind or []
    if len(source_kinds) > 1 and len(source_kinds) != len(args.source):
        print(
            "agent-q recover-sources: use either one --source-kind for all sources "
            "or one --source-kind per --source",
            file=sys.stderr,
        )
        return 1
    sources = [
        SourceSpec(
            path=path,
            source_kind=(
                source_kinds[index]
                if len(source_kinds) == len(args.source)
                else (source_kinds[0] if source_kinds else None)
            ),
        )
        for index, path in enumerate(args.source)
    ]
    ledger = build_recovery_ledger(ids, sources)
    indent = 2 if args.pretty else None
    payload = json.dumps(ledger, indent=indent, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0


def cmd_audit_recovered_sources(args: argparse.Namespace) -> int:
    manifest = build_source_recovery_audit_manifest(
        args.ledger,
        max_alternatives=args.max_alternatives,
    )
    indent = 2 if args.pretty else None
    payload = json.dumps(manifest, indent=indent, sort_keys=True)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    except OSError as exc:
        raise SourceRecoveryAuditError(
            f"could not write output {args.output}: {exc.strerror or exc}"
        ) from exc
    return 0


def cmd_plan_source_promotions(args: argparse.Namespace) -> int:
    manifest = build_source_recovery_promotion_plan(args.promotion_review)
    indent = 2 if args.pretty else None
    payload = json.dumps(manifest, indent=indent, sort_keys=True)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    except OSError as exc:
        raise SourceRecoveryPromotionError(
            f"could not write output {args.output}: {exc.strerror or exc}"
        ) from exc
    return 0


def cmd_report_external_recovery_plan(args: argparse.Namespace) -> int:
    report = build_external_recovery_plan_report(args.plan)
    indent = 2 if args.pretty else None
    payload = json.dumps(report, indent=indent, sort_keys=True)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")
    except OSError as exc:
        raise ExternalRecoveryPlanError(
            f"could not write output {args.output}: {exc.strerror or exc}"
        ) from exc
    return 0


def cmd_verify_chain(args: argparse.Namespace) -> int:
    events_path = Path(args.events_path) if args.events_path else Path(".agent-mesh/events.jsonl")
    result = verify_chain(events_path)
    if not result.ok:
        print(f"agent-q verify-chain: {result.error}", file=sys.stderr)
        return 1
    print(f"verify-chain: OK ({result.verified} events)")
    return 0


def cmd_context_bootstrap(args: argparse.Namespace) -> int:
    config = load_config()
    prior_cursor = load_prior_cursor(args.prior_cursor) if args.prior_cursor else None
    context_delivery = None
    if args.mapping:
        context_delivery = load_lifecycle_mapping(args.mapping)
    elif args.report:
        context_delivery = load_delivery_report(args.report)
    elif args.builtin_mapping:
        context_delivery = load_builtin_lifecycle_mapping(args.builtin_mapping)
    deadline = time.monotonic() + MAX_CONTEXT_BOOTSTRAP_SECONDS
    snapshot = capture_event_snapshot(
        config,
        max_bytes=MAX_CONTEXT_SNAPSHOT_BYTES,
        max_events=MAX_CONTEXT_SNAPSHOT_EVENTS,
        deadline_monotonic=deadline,
    )
    result = build_context_bootstrap(
        config,
        snapshot,
        deadline_monotonic=deadline,
        prior_cursor=prior_cursor,
        context_delivery=context_delivery,
        include_protocols=bool(args.full),
    )
    rendered, complete = render_bounded_context_bootstrap_json(
        result,
        pretty=args.pretty,
    )
    print(rendered)
    return 0 if complete else 3


def cmd_context_rehydrate(args: argparse.Namespace) -> int:
    config = load_config()
    try:
        with open_read_model(
            config,
            max_bytes=MAX_CONTEXT_SNAPSHOT_BYTES,
            max_events=MAX_CONTEXT_SNAPSHOT_EVENTS,
            deadline_monotonic=time.monotonic() + MAX_CONTEXT_BOOTSTRAP_SECONDS,
        ) as snapshot:
            row = select_handoff(
                snapshot.conn,
                handoff_id=args.handoff or "",
                lane=args.lane or "",
                work=args.work or "",
            )
            packet = build_handoff_invariant_rehydration(
                config,
                snapshot,
                row,
                paths=args.path,
                work=args.work or "",
                lane=args.lane or "",
            )
    except HandoffStopLine as exc:
        print(f"agent-q context rehydrate: {exc}", file=sys.stderr)
        return 2 if exc.code != "HANDOFF_NOT_FOUND" else 1
    except ContextDeliveryRequestError as exc:
        print(f"agent-q context rehydrate: context unavailable: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(packet, indent=2 if args.pretty else None, sort_keys=True))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        last_seq = snapshot.event_seq
        open_count = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE kind='request' AND status='open'"
        ).fetchone()[0]
    print(f"project: {config.project_root}")
    print(f"last_event_seq: {last_seq}")
    print(f"open_requests: {open_count}")
    if args.writes:
        print(f"lock_present: {(config.agent_dir / '.mail-lock').exists()}")
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    config = load_config()
    domains = normalize_search_domains(args.domain)
    document_search = None
    if "documents" in domains:
        try:
            membership = list_library_project_membership_bounded(
                max_entries=document_library.MAX_ROOTS,
                deadline=time.monotonic() + 8.0,
            )
            document_search = document_library.search_documents(
                args.query,
                projects=list(membership.rows),
                limit=args.limit,
                mode=args.mode,
                for_agent=True,
                agent_project_id=config.store_id,
            )
            diagnostics: list[str] = []
            for member in membership.rows:
                if member.id != config.store_id:
                    continue
                if member.membership_state == "unavailable":
                    diagnostics.append("registry_member_unavailable")
                elif member.membership_state == "invalid":
                    diagnostics.append("registry_member_invalid")
            index_scope = document_search.get("index_scope")
            if isinstance(index_scope, Mapping):
                if index_scope.get("roots_complete") is False:
                    diagnostics.append("document_index_roots_omitted")
                roots = index_scope.get("roots")
                if isinstance(roots, (list, tuple)) and any(
                    isinstance(root, Mapping) and root.get("status") != "active"
                    for root in roots
                ):
                    diagnostics.append("document_index_root_unavailable")
            if diagnostics:
                document_search = {
                    **document_search,
                    "complete": False,
                    "source_diagnostics": diagnostics,
                }
        except (document_library.DocumentLibraryError, ProjectRegistryError, OSError):
            document_search = None
    with open_read_model(
        config,
        max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
        max_events=MAX_DECISION_QUERY_EVENTS,
        deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
    ) as snapshot:
        report = build_search_report(
            snapshot.conn,
            query=args.query,
            mode=args.mode,
            domains=domains,
            limit=args.limit,
            max_bytes=args.max_bytes,
            project_key=config.project_key,
            store_id=config.store_id,
            event_seq=snapshot.event_seq,
            projection_version=snapshot.projection_version,
            read_model=snapshot.read_model,
            document_search=document_search,
        )
    if args.json:
        print(render_search_json(report))
    else:
        sys.stdout.write(render_search_text(report))
    return 3 if any(
        not item["available"] or item.get("complete") is False
        for item in report["counts"].values()
    ) else 0


def cmd_requests_lifecycle(args: argparse.Namespace) -> int:
    """Read a bounded lifecycle report without appending events or calling a model."""

    config = load_config()
    with open_read_model(config) as snapshot:
        report = request_lifecycle_report(
            snapshot.conn,
            state=args.state or "",
            hygiene=args.hygiene or "",
            query=args.query,
            minimum_age_days=args.minimum_age_days,
            include_snoozed=args.include_snoozed,
            limit=args.limit,
        )
        report["repository"] = {
            "store_id": config.store_id,
            "event_seq": snapshot.event_seq,
            "projection_version": snapshot.projection_version,
        }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["complete"] else 3
    counts = report["counts"]
    hygiene_counts = report["hygiene_counts"]
    print(
        "requests: "
        f"waiting_for_response={counts['waiting_for_response']} "
        f"response_recorded={counts['response_recorded']} closed={counts['closed']}"
    )
    print(
        "response_hygiene: "
        f"needs_review={hygiene_counts['needs_review']} "
        f"kept_open={hygiene_counts['kept_open']} snoozed={hygiene_counts['snoozed']}"
    )
    for item in report["items"]:
        print(
            f"{item['request_id']}\t{item['lifecycle_state']}\t"
            f"{item['hygiene_view']}\t{item['age_bucket']}\t{item['title']}"
        )
    if report["omitted"]:
        print(f"omitted: {report['omitted']}")
    for diagnostic in report["diagnostics"]:
        print(f"diagnostic: {diagnostic}", file=sys.stderr)
    return 0 if report["complete"] else 3


def cmd_instances_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        sql = "SELECT * FROM agent_instances WHERE 1=1"
        params: list[str] = []
        if args.participant:
            sql += " AND participant=?"
            params.append(args.participant)
        if args.status:
            sql += " AND status=?"
            params.append(args.status)
        sql += " ORDER BY created_event_seq, id"
        rows = conn.execute(sql, params).fetchall()
        if args.json:
            if args.diagnostic:
                payload = [{key: row[key] for key in row.keys()} for row in rows]
            else:
                payload = [_public_instance_row(row) for row in rows]
            print(json.dumps(payload, indent=2))
        else:
            for row in rows:
                if args.diagnostic:
                    print(
                        f"{row['id']}\t{row['label']}\t{row['status']}\t"
                        f"{row['participant']}\t{row['provider']}\t{row['workstream'] or ''}"
                    )
                else:
                    print(
                        f"{row['label']}\t{row['status']}\t{row['provider']}\t"
                        f"resumable={str(bool(row['resumable'])).lower()}\t"
                        f"binding={row['last_binding_source'] or ''}"
                    )
    return 0


def _public_instance_row(row) -> dict[str, object]:
    return {
        "handle": row["label"],
        "status": row["status"],
        "provider": row["provider"],
        "workstream": row["workstream"] or "",
        "runtime_profile": row["runtime_profile"] or "",
        "resumable": bool(row["resumable"]),
        "adapter_trust": row["adapter_trust"],
        "binding_source": row["last_binding_source"] or "",
        "terminal_outcome": row["terminal_outcome"] or "",
    }


def cmd_instances_show(args: argparse.Namespace) -> int:
    config = load_config()
    if INSTANCE_ID_RE.fullmatch(args.identifier) and not args.diagnostic:
        print(
            "agent-q instances show: raw AI instance IDs require --diagnostic",
            file=sys.stderr,
        )
        return 2
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        row = resolve_agent_instance(conn, args.identifier)
        if row is None:
            print(f"agent-q instances show: not found: {args.identifier}", file=sys.stderr)
            return 1
        aliases = conn.execute(
            "SELECT label, is_primary FROM agent_instance_aliases WHERE instance_id=? "
            "ORDER BY is_primary DESC, label",
            (row["id"],),
        ).fetchall()
        if args.diagnostic:
            print(f"id: {row['id']}")
        print(f"handle: {row['label']}")
        print(f"status: {row['status']}")
        print(f"provider: {row['provider']}")
        print(f"workstream: {row['workstream'] or ''}")
        print(f"runtime_profile: {row['runtime_profile'] or ''}")
        print(f"resumable: {str(bool(row['resumable'])).lower()}")
        print(f"adapter_trust: {row['adapter_trust']}")
        print(f"binding_source: {row['last_binding_source'] or ''}")
        print(f"created_utc: {row['created_utc']}")
        print(f"last_seen_utc: {row['last_seen_utc'] or ''}")
        print(f"retired_utc: {row['retired_utc'] or ''}")
        if args.diagnostic:
            print(f"participant: {row['participant']}")
            print(f"external_session_ref_digest: {row['external_session_ref_digest'] or ''}")
            print("aliases: " + ", ".join(str(alias["label"]) for alias in aliases))
    return 0


def _resolve_active_notification_instance(
    conn: sqlite3.Connection, identifier: str
) -> sqlite3.Row:
    normalized = str(identifier or "").strip()
    if INSTANCE_ID_RE.fullmatch(normalized):
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INVALID",
            "raw AI instance IDs are diagnostic-only; use the instance handle",
        )
    row = resolve_agent_instance(conn, normalized)
    if row is None:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_UNKNOWN", normalized or "missing instance handle"
        )
    if str(row["status"]) != "active":
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_TARGET_INACTIVE",
            f"{row['label']} is not an active instance",
        )
    return row


def _render_notification_report(report: Mapping[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(canonical_json(report).decode("utf-8"))
        return
    status = str(report.get("status") or "")
    if status:
        print(f"status: {status}")
    request = cast(Mapping[str, Any], report["request"])
    cursor = cast(Mapping[str, Any], report["cursor"])
    print(f"target_instance: {request['target_instance']}")
    print(
        f"cursor_event_seq: {cursor['event_seq']}\t"
        f"total={report['total']}\tomitted={report['omitted']}\t"
        f"complete={str(bool(report['complete'])).lower()}"
    )
    for item_value in cast(list[dict[str, Any]], report["items"]):
        kind = str(item_value.get("kind") or "outcome_notification")
        if kind == "request":
            print(
                f"{item_value['event_seq']}\trequest\t{item_value['id']}\t"
                f"{item_value['status']}\t{item_value['sender']}\t{item_value['title']}"
            )
        elif kind == "response":
            print(
                f"{item_value['event_seq']}\tresponse\t{item_value['id']}\t"
                f"request={item_value['request_id']}\t{item_value['sender']}\t"
                f"{item_value['summary']}"
            )
        else:
            notification = cast(
                Mapping[str, Any], item_value.get("notification", item_value)
            )
            source = cast(Mapping[str, Any], notification["source"])
            print(
                f"{item_value['event_seq']}\toutcome_notification\t"
                f"{notification['notification_id']}\t{source['public_id']}\t"
                f"{source['outcome']}\t{notification['state']}/"
                f"{notification['reason_code']}"
            )


def cmd_notifications_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        target = _resolve_active_notification_instance(
            snapshot.conn, args.to_instance
        )
        report = build_agent_outcome_notification_list(
            snapshot.conn,
            target_instance_id=str(target["id"]),
            target_instance_handle=str(target["label"]),
            after_event_seq=args.after_event_seq,
            limit=args.limit,
            max_bytes=args.max_bytes,
            store_id=config.store_id,
            repository_event_seq=snapshot.event_seq,
            source_log_sha256=snapshot.source_log_sha256,
        )
    _render_notification_report(report, as_json=args.json)
    return 0


def cmd_notifications_drain(args: argparse.Namespace) -> int:
    from agent_mesh.core.agent_notification_reads import build_notification_drain

    config = load_config()
    with open_read_model(config) as snapshot:
        result = build_notification_drain(
            config, snapshot, selected_agent_instance(), limit=args.limit,
            max_bytes=args.max_bytes, cursor_json=args.cursor_json,
        )
    return _write_authored_read_result(result)


def cmd_notifications_show(args: argparse.Namespace) -> int:
    from agent_mesh.core.agent_notification_reads import build_notification_show

    config = load_config()
    with open_read_model(config) as snapshot:
        result = build_notification_show(
            config, snapshot, selected_agent_instance(), args.notification_id,
            expected_event_seq=args.expected_event_seq, snapshot_json=args.snapshot_json,
            max_bytes=args.max_bytes,
        )
    return _write_authored_read_result(result)


def _human_contact_now() -> datetime:
    return datetime.now(timezone.utc)


def cmd_human_contact_status(args: argparse.Namespace) -> int:
    """Return a pull-only D027 conclusion without exposing schedule data."""

    config = load_config()
    participant = str(args.participant or "").strip()
    if participant not in config.participants:
        raise HumanContactError(
            "HUMAN_CONTACT_PARTICIPANT_UNKNOWN",
            "participant is not configured in this project",
        )
    with open_read_model(config) as snapshot:
        configuration = snapshot.conn.execute(
            "SELECT enabled, recipients_json FROM human_action_configuration "
            "WHERE singleton_id=1"
        ).fetchone()
        eligible = bool(configuration and configuration["enabled"]) and participant in set(
            json_loads(configuration["recipients_json"], [])
        )
    try:
        from agent_mesh.workbench_service import (
            WorkbenchServiceError,
            workbench_authority_root,
        )

        authority_root = workbench_authority_root()
    except WorkbenchServiceError as exc:
        raise HumanContactError(
            "HUMAN_CONTACT_AUTHORITY_UNAVAILABLE",
            "machine-local Workbench authority is unavailable",
        ) from exc
    result = load_human_contact_status(
        authority_root,
        store_id=config.store_id,
        participant=participant,
        eligible_recipient=eligible,
        at=_human_contact_now(),
    )
    if args.json:
        print(canonical_json(result).decode("utf-8"))
    else:
        print(result["context_line"])
    return 0


def cmd_wait(args: argparse.Namespace) -> int:
    if not 0 <= args.timeout <= MAX_AGENT_WAIT_SECONDS:
        raise AgentNotificationError(
            "AGENT_NOTIFICATION_QUERY_INVALID",
            f"timeout must be between 0 and {int(MAX_AGENT_WAIT_SECONDS)} seconds",
        )
    config = load_config()
    deadline = time.monotonic() + args.timeout
    target_instance_id = ""
    after_event_seq = args.after_event_seq

    while True:
        with open_read_model(config) as snapshot:
            if not target_instance_id:
                target = _resolve_active_notification_instance(
                    snapshot.conn, args.for_instance
                )
                target_instance_id = str(target["id"])
                validate_wait_reply_requests(snapshot.conn, args.replies_to)
                if after_event_seq is None:
                    after_event_seq = snapshot.event_seq
            else:
                target = snapshot.conn.execute(
                    "SELECT * FROM agent_instances WHERE id=?",
                    (target_instance_id,),
                ).fetchone()
                if target is None or str(target["status"]) != "active":
                    raise AgentNotificationError(
                        "AGENT_NOTIFICATION_TARGET_INACTIVE",
                        f"{args.for_instance} is not an active instance",
                    )
            report = build_agent_instance_wait_report(
                snapshot.conn,
                target_instance_id=target_instance_id,
                target_instance_handle=str(target["label"]),
                reply_request_ids=args.replies_to,
                after_event_seq=cast(int, after_event_seq),
                limit=args.limit,
                max_bytes=args.max_bytes,
                store_id=config.store_id,
                repository_event_seq=snapshot.event_seq,
                source_log_sha256=snapshot.source_log_sha256,
            )
        if int(report["total"]) > 0:
            _render_notification_report(report, as_json=args.json)
            return 0
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            report["status"] = "timeout"
            _render_notification_report(report, as_json=args.json)
            return 4
        time.sleep(min(0.1, remaining))


def _public_ruling_row(row) -> dict[str, Any]:
    return {
        "id": str(row["ruling_id"]),
        "schema": str(row["contract_version"]),
        "author": str(row["author"]),
        "author_instance": str(row["author_handle"] or ""),
        "request_id": str(row["request_id"]),
        "question": str(row["question"]),
        "ruling": str(row["ruling"]),
        "targets": json.loads(str(row["targets_json"])),
        "reversibility": str(row["reversibility"]),
        "disposition": str(row["disposition"]),
        "assumptions": json.loads(str(row["assumptions_json"])),
        "assumptions_none": bool(row["assumptions_none"]),
        "authority_basis": json.loads(str(row["authority_basis_json"])),
        "work_ref": json.loads(str(row["work_ref_json"])),
        "revisit_condition": str(row["revisit_condition"] or ""),
        "alternatives_considered": json.loads(str(row["alternatives_json"])),
        "rationale": str(row["rationale"] or ""),
        "expected_consequence": str(row["expected_consequence"] or ""),
        "verification": str(row["verification"] or ""),
        "evidence_refs": json.loads(str(row["evidence_refs_json"])),
        "revision_sha256": str(row["revision_sha256"]),
        "revision_number": int(row["revision_number"]),
        "lifecycle_state": str(row["lifecycle_state"]),
        "requires_attention": bool(row["requires_attention"]),
        "acknowledged_utc": str(row["acknowledged_utc"] or ""),
        "challenged_utc": str(row["challenged_utc"] or ""),
        "created_utc": str(row["created_utc"]),
        "updated_utc": str(row["updated_utc"]),
    }


def _valid_ruling_query_bytes(value: int) -> bool:
    return MIN_AGENT_RULING_QUERY_BYTES <= value <= MAX_AGENT_RULING_QUERY_BYTES


def _ruling_json_text(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True)


def _ruling_json_fits(value: Any, *, max_bytes: int) -> bool:
    return len((_ruling_json_text(value) + "\n").encode("utf-8")) <= max_bytes


def cmd_rulings_list(args: argparse.Namespace) -> int:
    if args.limit < 1 or args.limit > 20:
        print("agent-q rulings list: --limit must be from 1 to 20", file=sys.stderr)
        return 2
    if not _valid_ruling_query_bytes(args.max_bytes):
        print(
            "agent-q rulings list: --max-bytes must be from "
            f"{MIN_AGENT_RULING_QUERY_BYTES} to {MAX_AGENT_RULING_QUERY_BYTES}",
            file=sys.stderr,
        )
        return 2
    config = load_config()
    with open_read_model(config) as snapshot:
        base_sql = (
            "SELECT r.*, a.label AS author_handle FROM agent_rulings r "
            "LEFT JOIN agent_instances a ON a.id=r.author_instance_id WHERE 1=1"
        )
        count_sql = "SELECT COUNT(*) FROM agent_rulings r WHERE 1=1"
        params: list[Any] = []
        if args.request:
            base_sql += " AND r.request_id=?"
            count_sql += " AND r.request_id=?"
            params.append(args.request)
        if args.state:
            base_sql += " AND r.lifecycle_state=?"
            count_sql += " AND r.lifecycle_state=?"
            params.append(args.state)
        if args.disposition:
            base_sql += " AND r.disposition=?"
            count_sql += " AND r.disposition=?"
            params.append(args.disposition)
        if args.requires_attention:
            base_sql += " AND r.requires_attention=1"
            count_sql += " AND r.requires_attention=1"
        total_rows = int(snapshot.conn.execute(count_sql, params).fetchone()[0])
        sql = base_sql + " ORDER BY r.event_seq DESC, r.ruling_id LIMIT ?"
        rows = snapshot.conn.execute(sql, [*params, args.limit]).fetchall()
        projected = [_public_ruling_row(row) for row in rows]
        if args.json:
            envelope = {
                "schema": "agent-mesh.agent-ruling-list.v1",
                "complete": total_rows <= args.limit,
                "context_status": "complete" if total_rows <= args.limit else "incomplete",
                "diagnostics": [],
                "omitted": {
                    "row_limit": max(0, total_rows - args.limit),
                    "byte_limit": 0,
                },
                "repository": {
                    "store_id": config.store_id,
                    "event_seq": snapshot.event_seq,
                    "source_log_sha256": snapshot.source_log_sha256,
                },
                "request": {
                    "request_id": args.request or "",
                    "limit": args.limit,
                    "max_bytes": args.max_bytes,
                },
                "items": projected,
            }
            if total_rows > args.limit:
                envelope["diagnostics"].append(
                    f"{total_rows - args.limit} matching ruling(s) omitted by row limit"
                )
            while envelope["items"] and not _ruling_json_fits(
                envelope, max_bytes=args.max_bytes
            ):
                envelope["items"].pop()
                envelope["omitted"]["byte_limit"] += 1
            if envelope["omitted"]["byte_limit"]:
                envelope["complete"] = False
                envelope["context_status"] = "incomplete"
                envelope["diagnostics"].append(
                    f"{envelope['omitted']['byte_limit']} selected ruling(s) omitted "
                    "by byte limit; narrow the query or increase --max-bytes"
                )
            if not _ruling_json_fits(envelope, max_bytes=args.max_bytes):
                print(
                    "agent-q rulings list: metadata exceeds --max-bytes",
                    file=sys.stderr,
                )
                return 3
            print(_ruling_json_text(envelope))
            return 0 if envelope["complete"] else 3
        else:
            rendered_lines: list[str] = []
            for item in projected:
                attention = "attention" if item["requires_attention"] else "current"
                line = (
                    f"{item['id']}\t{item['lifecycle_state']}\t{attention}\t"
                    f"{item['disposition']}\t{item['author_instance']}\t"
                    f"{item['question']}"
                )
                candidate = "\n".join([*rendered_lines, line]) + "\n"
                if len(candidate.encode("utf-8")) > args.max_bytes:
                    break
                rendered_lines.append(line)
            print("\n".join(rendered_lines))
            omitted = total_rows - len(rendered_lines)
            if omitted:
                print(
                    f"agent-q rulings list: {omitted} matching ruling(s) omitted by "
                    "row or byte limit; use --json for diagnostics",
                    file=sys.stderr,
                )
                return 3
    return 0


def cmd_rulings_show(args: argparse.Namespace) -> int:
    if not _valid_ruling_query_bytes(args.max_bytes):
        print(
            "agent-q rulings show: --max-bytes must be from "
            f"{MIN_AGENT_RULING_QUERY_BYTES} to {MAX_AGENT_RULING_QUERY_BYTES}",
            file=sys.stderr,
        )
        return 2
    config = load_config()
    with open_read_model(config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT r.*, a.label AS author_handle FROM agent_rulings r "
            "LEFT JOIN agent_instances a ON a.id=r.author_instance_id "
            "WHERE r.ruling_id=?",
            (args.ruling_id,),
        ).fetchone()
        if row is None:
            print(f"agent-q rulings show: not found: {args.ruling_id}", file=sys.stderr)
            return 1
        payload = _public_ruling_row(row)
        if args.history:
            history_rows = snapshot.conn.execute(
                "SELECT e.event_kind, e.target_revision, e.actor, "
                "COALESCE(a.label, '') AS actor_handle, e.reason, e.occurred_utc "
                "FROM agent_ruling_events e LEFT JOIN agent_instances a "
                "ON a.id=e.actor_instance_id WHERE e.ruling_id=? "
                "ORDER BY e.event_seq",
                (args.ruling_id,),
            ).fetchall()
            payload["history"] = [
                {
                    "event": str(item["event_kind"]),
                    "revision_sha256": str(item["target_revision"]),
                    "actor": str(item["actor"]),
                    "actor_instance": str(item["actor_handle"]),
                    "reason": str(item["reason"] or ""),
                    "occurred_utc": str(item["occurred_utc"]),
                }
                for item in history_rows
            ]
        if args.json:
            if not _ruling_json_fits(payload, max_bytes=args.max_bytes):
                diagnostic = {
                    "schema": "agent-mesh.agent-ruling-show.v1",
                    "complete": False,
                    "context_status": "incomplete",
                    "diagnostics": [
                        "exact ruling exceeds the byte limit; increase --max-bytes"
                    ],
                    "request": {
                        "ruling_id": args.ruling_id,
                        "history": bool(args.history),
                        "max_bytes": args.max_bytes,
                    },
                    "item": {
                        "id": payload["id"],
                        "revision_sha256": payload["revision_sha256"],
                    },
                }
                print(_ruling_json_text(diagnostic))
                return 3
            print(_ruling_json_text(payload))
        else:
            lines = [
                f"{payload['id']}",
                f"question: {payload['question']}",
                f"ruling: {payload['ruling']}",
                f"disposition: {payload['disposition']}",
                f"reversibility: {payload['reversibility']}",
                f"state: {payload['lifecycle_state']}",
                f"requires_attention: {str(payload['requires_attention']).lower()}",
                f"author: {payload['author_instance']}",
                f"request: {payload['request_id']}",
                f"revision_sha256: {payload['revision_sha256']}",
            ]
            for assumption in payload["assumptions"]:
                lines.append(f"assumption: {assumption}")
            if payload["assumptions_none"]:
                lines.append("assumptions: none declared")
            if payload["revisit_condition"]:
                lines.append(f"revisit_condition: {payload['revisit_condition']}")
            for event in payload.get("history", []):
                lines.append(
                    f"history: {event['occurred_utc']}\t{event['event']}\t"
                    f"{event['actor_instance'] or event['actor']}\t{event['reason']}"
                )
            rendered = "\n".join(lines) + "\n"
            if len(rendered.encode("utf-8")) > args.max_bytes:
                print(f"{payload['id']}\nrevision_sha256: {payload['revision_sha256']}")
                print(
                    "agent-q rulings show: exact ruling exceeds the byte limit; "
                    "increase --max-bytes",
                    file=sys.stderr,
                )
                return 3
            print(rendered, end="")
    return 0


def cmd_rulings_authority(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT status, meta_json FROM messages WHERE id=? AND kind='request'",
            (args.request_id,),
        ).fetchone()
        if row is None:
            print(
                f"agent-q rulings authority: request not found: {args.request_id}",
                file=sys.stderr,
            )
            return 1
        meta = json.loads(str(row["meta_json"] or "{}"))
        scope = meta.get("ruling_scope")
        revision = str(meta.get("ruling_scope_revision_sha256") or "")
        if not isinstance(scope, dict) or not revision:
            print(
                f"agent-q rulings authority: request has no ruling scope: {args.request_id}",
                file=sys.stderr,
            )
            return 1
        payload = {
            "schema": "agent-mesh.open-request-ruling-authority.v1",
            "request_id": args.request_id,
            "request_status": str(row["status"]),
            "authority_revision_sha256": revision,
            "scope": scope,
            "repository": {
                "store_id": config.store_id,
                "event_seq": snapshot.event_seq,
                "source_log_sha256": snapshot.source_log_sha256,
            },
        }
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"request: {args.request_id}")
            print(f"request_status: {payload['request_status']}")
            print(f"authority_revision_sha256: {revision}")
            print(f"instance: {scope['instance_handle']}")
            print("allowed_dispositions: " + ", ".join(scope["allowed_dispositions"]))
            for target in scope["targets"]:
                print("target: " + json.dumps(target, sort_keys=True, separators=(",", ":")))
            if scope.get("expires_utc"):
                print(f"expires_utc: {scope['expires_utc']}")
    return 0


def _public_human_action_row(conn, row, *, include_ask_evidence: bool = True) -> dict[str, Any]:
    source_ref = json.loads(str(row["source_ref_json"]))
    attention_code = str(row["attention_code"] or "")
    assumptions = [
        _human_action_assumption_projection(conn, item)
        for item in json.loads(str(row["assumption_refs_json"]))
    ]
    result = {
        "id": str(row["action_id"]),
        "schema": str(row["contract_version"]),
        "recipient": str(row["recipient"]),
        "kind": str(row["kind"]),
        "reason": str(row["reason"]),
        "ask": str(row["ask"]),
        "recommendation": str(row["recommendation"] or ""),
        "choice_options": json.loads(str(row["choice_options_json"])),
        "questions": json.loads(str(row["questions_json"])),
        "recommended_choice_id": str(row["recommended_choice_id"] or ""),
        "consequence": str(row["consequence"]),
        "source_ref": source_ref,
        "source_freshness": _human_action_reference_freshness(conn, source_ref),
        "assumption_refs": assumptions,
        "local_assumptions": json.loads(str(row["local_assumptions_json"])),
        "evidence_refs": json.loads(str(row["evidence_refs_json"])),
        "blockers": json.loads(str(row["blockers_json"])),
        "urgency": json.loads(str(row["urgency_json"])),
        "configuration_revision_sha256": str(row["configuration_revision"]),
        "revision_sha256": str(row["revision_sha256"]),
        "revision_number": int(row["revision_number"]),
        "state": str(row["state"]),
        "resolution_ref": (
            json.loads(str(row["resolution_ref_json"]))
            if row["resolution_ref_json"]
            else None
        ),
        "resolved_by": str(row["resolved_by"] or ""),
        "resolved_utc": str(row["resolved_utc"] or ""),
        "response_origin": str(row["response_origin"] or ""),
        "response_text": str(row["response_text"] or ""),
        "response_ref": (
            json.loads(str(row["response_ref_json"]))
            if row["response_ref_json"]
            else None
        ),
        "selected_choice_id": str(row["selected_choice_id"] or ""),
        "selected_choice": (
            json.loads(str(row["selected_choice_json"]))
            if row["selected_choice_json"]
            else None
        ),
        "selected_answers": (
            json.loads(str(row["selected_answers_json"]))
            if row["selected_answers_json"] else []
        ),
        "attention": {
            "code": attention_code or None,
            "label": ATTENTION_LABELS.get(attention_code, "Needs triage"),
            "reason": str(row["attention_reason"] or ""),
            "origin": str(row["attention_origin"] or "unranked"),
            "actor": str(row["attention_actor"] or ""),
            "actor_instance": str(row["attention_actor_handle"] or ""),
            "relative_order": int(row["relative_order"]),
            "curation_revision_sha256": str(row["curation_revision_sha256"]),
            "human_pinned": bool(row["human_pinned"]),
        },
        "author": str(row["author"]),
        "author_instance": str(row["author_handle"] or ""),
        "created_utc": str(row["created_utc"]),
        "updated_utc": str(row["updated_utc"]),
    }
    if include_ask_evidence and str(row["contract_version"]) == "agent-mesh.human-action.v3":
        from agent_mesh.core.human_action_evidence import projected_evidence_metadata
        result.update(projected_evidence_metadata(row))
    return result


def _human_action_digest_item(item: Mapping[str, Any], *, versioned: bool = False) -> dict[str, Any]:
    """Return the bounded list shape; exact detail remains available through show."""

    ask = " ".join(str(item.get("ask") or "").split())
    if len(ask) > 100:
        ask = ask[:99] + "…"
    attention = item.get("attention")
    if not isinstance(attention, Mapping):
        attention = {}
    result = {
        "id": str(item.get("id") or ""),
        "kind": str(item.get("kind") or ""),
        "code": str(attention.get("code") or "Needs triage"),
        "pinned": bool(attention.get("human_pinned")),
        "ask": ask,
    }
    # Both digest versions have exact historical shapes. Scoped placement uses
    # a separate opt-in schema, never additive fields in this default digest.
    if versioned:
        result["schema"] = str(item.get("schema") or "")
        result["question_count"] = len(item.get("questions") or [])
        result["exact_read"] = f"agent-q human-actions show {result['id']} --json"
    return result


def _human_action_ranked_digest_item(item: Mapping[str, Any]) -> dict[str, Any]:
    """Compact pending placement, derived from the existing pre-limit ranking."""
    return {
        **_human_action_digest_item(item, versioned=True),
        "effective_code": item["attention"]["effective_code"],
        "position_within_tier": item["attention"]["position_within_tier"],
    }


def _human_action_assumption_projection(conn, value: Any) -> dict[str, Any]:
    result = dict(value) if isinstance(value, dict) else {}
    decision_id = str(result.get("decision_id") or "")
    dec_ulid = resolve_decision(conn, decision_id)
    if dec_ulid is None:
        result["status"] = "missing"
        return result
    decision = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    if decision is None:
        result["status"] = "missing"
        return result
    current_revision = decision_revision_sha_from_projection(conn, decision)
    if current_revision != str(result.get("revision_sha256") or ""):
        result["status"] = "stale_revision"
        return result
    assumption = conn.execute(
        "SELECT text, status FROM decision_assumptions WHERE dec_ulid=? AND assumption_id=?",
        (dec_ulid, str(result.get("assumption_id") or "")),
    ).fetchone()
    if assumption is None:
        result["status"] = "missing"
        return result
    result.update(
        {
            "status": str(assumption["status"]),
            "text": str(assumption["text"]),
        }
    )
    return result


def _human_action_reference_freshness(conn, reference: Any) -> dict[str, str]:
    return human_action_reference_freshness(conn, reference)


def _human_action_query_rows(conn, args: argparse.Namespace) -> tuple[list[Any], bool]:
    sql = (
        "SELECT h.*, author.label AS author_handle, curator.label AS attention_actor_handle "
        "FROM human_actions h "
        "LEFT JOIN agent_instances author ON author.id=h.author_instance_id "
        "LEFT JOIN agent_instances curator ON curator.id=h.attention_actor_instance_id "
        "WHERE h.recipient=? AND h.state=?"
    )
    params: list[Any] = [args.recipient, args.state]
    if args.kind:
        sql += " AND h.kind=?"
        params.append(args.kind)
    if args.attention == "triage":
        sql += " AND h.attention_code IS NULL"
    elif args.attention:
        sql += " AND h.attention_code=?"
        params.append(args.attention)
    if args.state == "pending":
        # Keep the bounded candidate prefix in attention_sort_key order too;
        # sorting only after LIMIT would lose positively positioned actions.
        sql += (
            " ORDER BY h.human_pinned DESC, "
            "CASE h.attention_code WHEN 'A0' THEN 0 WHEN 'A1' THEN 1 "
            "WHEN 'A3' THEN 3 WHEN 'A4' THEN 4 ELSE 2 END, "
            "CASE WHEN h.human_pinned=0 AND h.relative_order<=0 THEN 1 ELSE 0 END, "
            "h.relative_order, h.created_utc, h.action_id LIMIT 501"
        )
    else:
        sql += (
            " ORDER BY h.human_pinned DESC, "
            "CASE h.attention_code WHEN 'A0' THEN 0 WHEN 'A1' THEN 2 "
            "WHEN 'A2' THEN 3 WHEN 'A3' THEN 4 WHEN 'A4' THEN 5 ELSE 1 END, "
            "h.relative_order, h.created_utc, h.action_id LIMIT 501"
        )
    rows = list(conn.execute(sql, params).fetchall())
    scan_incomplete = len(rows) > 500
    rows = rows[:500]
    selected = [row for row in rows if _human_action_matches_selectors(conn, row, args)]
    return selected, scan_incomplete


def _human_action_matches_selectors(conn, row, args: argparse.Namespace) -> bool:
    source = json.loads(str(row["source_ref_json"]))
    blockers = json.loads(str(row["blockers_json"]))
    evidence = json.loads(str(row["evidence_refs_json"]))
    refs = [source]
    refs.extend(
        item.get("blocked_ref", {}) for item in blockers if isinstance(item, dict)
    )
    refs.extend(item for item in evidence if isinstance(item, dict))
    public_ids = {
        str(item.get("public_id") or "")
        for item in refs
        if isinstance(item, dict) and item.get("kind") == "canonical_reference"
    }
    if args.work and not public_ids.intersection(args.work):
        return False
    if args.source:
        source_id = str(source.get("public_id") or "") if isinstance(source, dict) else ""
        if source_id not in set(args.source):
            return False
    if args.lane:
        if not public_ids:
            return False
        placeholders = ",".join("?" for _ in public_ids)
        lanes = {
            str(item["lane"] or "")
            for item in conn.execute(
                f"SELECT lane FROM backlog_items WHERE id IN ({placeholders})",
                tuple(sorted(public_ids)),
            )
        }
        if not lanes.intersection(args.lane):
            return False
    return True


def _human_action_query_cursor(snapshot, config, args, items: list[dict[str, Any]]) -> dict[str, Any]:
    selector = {
        "recipient": args.recipient,
        "state": args.state,
        "kind": args.kind or "",
        "attention": args.attention or "",
        "work": sorted(set(args.work)),
        "lane": sorted(set(args.lane)),
        "source": sorted(set(args.source)),
    }
    return build_human_action_cursor(
        store_id=config.store_id,
        event_seq=snapshot.event_seq,
        source_log_sha256=snapshot.source_log_sha256,
        tail_event_sha256=snapshot.tail_event_sha256,
        selector=selector,
        items=items,
    )


def _human_action_changed_since(snapshot, current: dict[str, Any], raw: str) -> str:
    try:
        prior = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("changed-since cursor is not valid JSON") from exc
    try:
        prior_seq = prior.get("event_seq") if isinstance(prior, dict) else None
        successor = (
            snapshot.records[prior_seq]
            if isinstance(prior_seq, int)
            and not isinstance(prior_seq, bool)
            and 0 < prior_seq < len(snapshot.records)
            else None
        )
        return compare_human_action_cursors(
            prior,
            current,
            successor_prev_event_hash=(
                str(successor.get("prev_event_hash") or "") if successor else None
            ),
            has_records=bool(snapshot.records),
        )
    except HumanActionSchemaError as exc:
        raise ValueError(exc.detail) from exc


def _write_authored_read_result(result: Any) -> int:
    """Preserve the core's final bounded UTF-8 JSON bytes, including newline."""
    encoded = result.encoded
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(encoded)
    else:
        sys.stdout.write(encoded.decode("utf-8"))
    return int(result.exit_code)


def cmd_human_actions_authored_pending(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_author_reads import build_authored_pending

    config = load_config()
    with open_read_model(config) as snapshot:
        result = build_authored_pending(
            config, snapshot, selected_agent_instance(),
            limit=args.limit, max_bytes=args.max_bytes, cursor_json=args.cursor_json,
        )
    return _write_authored_read_result(result)


def cmd_human_actions_authored_show(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_author_reads import build_authored_show

    config = load_config()
    with open_read_model(config) as snapshot:
        result = build_authored_show(
            config, snapshot, selected_agent_instance(), action_id=args.action_id,
            expected_revision_sha256=args.expected_revision_sha256,
            snapshot_json=args.snapshot_json, max_bytes=args.max_bytes,
        )
    return _write_authored_read_result(result)


def cmd_human_actions_list(args: argparse.Namespace) -> int:
    output_format = str(getattr(args, "format", "full"))
    if output_format == "ranked-digest" and args.state != "pending":
        print(
            "agent-q human-actions: ranked-digest requires --state pending; "
            "historical actions have no ranked position",
            file=sys.stderr,
        )
        return 2
    if args.limit < 1 or args.limit > 20:
        print("agent-q human-actions: --limit must be from 1 to 20", file=sys.stderr)
        return 2
    if not MIN_HUMAN_ACTION_QUERY_BYTES <= args.max_bytes <= MAX_HUMAN_ACTION_QUERY_BYTES:
        print(
            "agent-q human-actions: --max-bytes must be from "
            f"{MIN_HUMAN_ACTION_QUERY_BYTES} to {MAX_HUMAN_ACTION_QUERY_BYTES}",
            file=sys.stderr,
        )
        return 2
    if args.context_mode and not (args.work or args.lane or args.source):
        print(
            "agent-q human-actions context: at least one --work, --lane, or --source "
            "selector is required; the queue was not widened",
            file=sys.stderr,
        )
        return 2
    config = load_config()
    with open_read_model(config) as snapshot:
        rows, scan_incomplete = _human_action_query_rows(snapshot.conn, args)
        items = [_public_human_action_row(snapshot.conn, row) for row in rows]
        ranked = []
        if args.state == "pending":
            ranked = rank_attention_items({
                "record_id": item["id"],
                "attention_code": item["attention"]["code"] or "A2",
                "human_pinned": item["attention"]["human_pinned"],
                "relative_order": item["attention"]["relative_order"],
                "created_utc": item["created_utc"],
                "action": item,
            } for item in items)
            items = [item["action"] for item in ranked]
        # Keep derived display positions out of the canonical projection cursor.
        cursor = _human_action_query_cursor(snapshot, config, args, items)
        for item in ranked:
            item["action"]["attention"].update({
                "effective_code": item["attention_code"],
                "position_within_tier": item["position_within_tier"],
            })
        selected = items[: args.limit]
        versioned_digest = output_format == "digest" and any(
            item["schema"] != "agent-mesh.human-action.v1" for item in items
        )
        freshness = "current"
        if args.context_mode and args.changed_since_json:
            try:
                freshness = _human_action_changed_since(
                    snapshot, cursor, args.changed_since_json
                )
            except ValueError as exc:
                print(f"agent-q human-actions context: {exc}", file=sys.stderr)
                return 2
            if freshness not in {"unchanged", "advanced"}:
                selected = []
        if output_format == "ranked-digest":
            rendered_items = [_human_action_ranked_digest_item(item) for item in selected]
        elif output_format == "digest":
            rendered_items = [
                _human_action_digest_item(item, versioned=versioned_digest) for item in selected
            ]
        else:
            rendered_items = selected
        diagnostics: list[str] = []
        omitted = max(0, len(items) - len(selected))
        complete = not scan_incomplete and omitted == 0 and freshness in {
            "current",
            "unchanged",
            "advanced",
        }
        if scan_incomplete:
            diagnostics.append("more than 500 candidate actions matched the base filter")
        if omitted:
            diagnostics.append(f"{omitted} matching action(s) omitted by row limit")
        if output_format == "ranked-digest" and freshness not in {
            "current", "unchanged", "advanced",
        }:
            # Cursor refusal is not a row-limit omission or an empty queue.
            omitted = 0
            diagnostics = [value for value in diagnostics if "omitted by row limit" not in value]
            diagnostics.append(
                f"items withheld: cursor {freshness}; refresh without --changed-since-json"
            )
        envelope: dict[str, Any] = {
            "schema": (
                "agent-mesh.human-action-ranked-digest.v1"
                if output_format == "ranked-digest" else
                ("agent-mesh.human-action-digest.v2" if versioned_digest
                 else "agent-mesh.human-action-digest.v1")
                if output_format == "digest"
                else "agent-mesh.human-action-context.v1"
            ),
            "complete": complete,
            "context_status": "complete" if complete else "incomplete",
            "privacy_class": "project_private",
            "repository": {
                "store_id": config.store_id,
                "event_seq": snapshot.event_seq,
                "source_log_sha256": snapshot.source_log_sha256,
            },
            "request": {
                "recipient": args.recipient,
                "state": args.state,
                "kind": args.kind or "",
                "attention": args.attention or "",
                "work": sorted(set(args.work)),
                "lane": sorted(set(args.lane)),
                "source": sorted(set(args.source)),
                "limit": args.limit,
                "max_bytes": args.max_bytes,
                "format": output_format,
            },
            "freshness": {
                "status": freshness,
                "projection_changed": (
                    None
                    if freshness not in {"unchanged", "advanced"}
                    else (
                        False
                        if freshness == "unchanged"
                        else cursor["projection_sha256"]
                        != json.loads(args.changed_since_json or "{}").get(
                            "projection_sha256"
                        )
                    )
                ),
            },
            "cursor": cursor,
            "omitted": {"row_limit": omitted, "byte_limit": 0},
            "diagnostics": diagnostics,
            "items": (
                [] if freshness == "unchanged" and output_format != "ranked-digest"
                else rendered_items
            ),
        }
        if output_format == "ranked-digest":
            envelope["ranking"] = {
                "scope": {"store_id": config.store_id, **{
                    key: value for key, value in envelope["request"].items()
                    if key not in {"format", "limit", "max_bytes"}
                }},
                "position_basis": "effective_tier_after_selectors_before_limits",
                "candidate_scan_complete": not scan_incomplete,
                "position_status": (
                    "unavailable" if freshness not in {"current", "unchanged", "advanced"}
                    else "scanned_candidates_only" if scan_incomplete else "complete_scope"
                ),
            }
        ranked_unchanged = output_format == "ranked-digest" and freshness == "unchanged"
        actual_freshness = envelope["freshness"]
        if ranked_unchanged:
            # Account for the same initial-read item budget before suppressing
            # unchanged bodies. Freshness metadata must not change its omissions.
            envelope["freshness"] = {"status": "current", "projection_changed": None}
        rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
        while envelope["items"] and len(rendered.encode("utf-8")) > args.max_bytes:
            envelope["items"].pop()
            envelope["omitted"]["byte_limit"] += 1
            envelope["complete"] = False
            envelope["context_status"] = "incomplete"
            envelope["diagnostics"] = [*diagnostics,
                f"{envelope['omitted']['byte_limit']} selected action(s) omitted by byte limit"
            ]
            rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
        if ranked_unchanged:
            envelope["freshness"] = actual_freshness
            envelope["items"] = []
            rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
        if len(rendered.encode("utf-8")) > args.max_bytes:
            print("agent-q human-actions: metadata exceeds --max-bytes", file=sys.stderr)
            return 3
        if args.json:
            print(rendered, end="")
        else:
            def placement_columns(attention):
                if "position_within_tier" not in attention:
                    return ""
                return (
                    f"\teffective_attention={attention['effective_code']}"
                    f"\tposition_within_tier={attention['position_within_tier']}"
                    f"\trelative_order={attention['relative_order']}"
                )

            if output_format == "ranked-digest":
                ranking = envelope["ranking"]
                print("ranking_scope: " + json.dumps(ranking["scope"], sort_keys=True))
                print(
                    "ranking: 1-based within each effective tier after selectors, "
                    "before row/byte limits; "
                    f"position_status={ranking['position_status']}; "
                    f"candidate_scan_complete={str(ranking['candidate_scan_complete']).lower()}; "
                    f"freshness={freshness}"
                )
                for item in envelope["items"]:
                    print(
                        f"{item['id']}\t{item['kind']}\t{item['schema']}\t"
                        f"{item['question_count']}\t{item['code']}\t"
                        f"{str(item['pinned']).lower()}\t{item['ask']}\t"
                        f"effective_attention={item['effective_code']}\t"
                        f"position_within_tier={item['position_within_tier']}"
                    )
            elif output_format == "digest":
                for item in envelope["items"]:
                    version_columns = (
                        f"{item['schema']}\t{item['question_count']}\t"
                        if versioned_digest else ""
                    )
                    print(
                        f"{item['id']}\t{item['kind']}\t"
                        f"{version_columns}"
                        f"{item['code']}\t"
                        f"{str(item['pinned']).lower()}\t{item['ask']}"
                    )
            else:
                for item in envelope["items"]:
                    attention = item["attention"]
                    print(
                        f"{item['id']}\t{item['state']}\t"
                        f"{attention['code'] or 'Needs triage'}\t{item['kind']}\t"
                        f"{item['schema']}\t{len(item['questions'])}\t{item['ask']}"
                        f"{placement_columns(attention)}"
                    )
            if envelope["diagnostics"]:
                print("; ".join(envelope["diagnostics"]), file=sys.stderr)
        return 0 if envelope["complete"] else 3


def cmd_human_actions_show(args: argparse.Namespace) -> int:
    if not MIN_HUMAN_ACTION_QUERY_BYTES <= args.max_bytes <= MAX_HUMAN_ACTION_QUERY_BYTES:
        print("agent-q human-actions show: invalid --max-bytes", file=sys.stderr)
        return 2
    config = load_config()
    with open_read_model(config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT h.*, author.label AS author_handle, curator.label AS attention_actor_handle "
            "FROM human_actions h "
            "LEFT JOIN agent_instances author ON author.id=h.author_instance_id "
            "LEFT JOIN agent_instances curator ON curator.id=h.attention_actor_instance_id "
            "WHERE h.action_id=?",
            (args.action_id,),
        ).fetchone()
        if row is None:
            print(f"agent-q human-actions show: not found: {args.action_id}", file=sys.stderr)
            return 1
        item = _public_human_action_row(snapshot.conn, row)
        if args.history:
            item["history"] = [
                {
                    "event": str(event["event_kind"]),
                    "target_revision": str(event["target_revision"]),
                    "actor": str(event["actor"]),
                    "actor_instance": str(event["actor_handle"] or ""),
                    "reason": human_action_event_reason(
                        str(event["event_kind"]),
                        json_loads(event["payload_json"], {}),
                        str(event["reason"] or ""),
                    ),
                    "occurred_utc": str(event["occurred_utc"]),
                }
                for event in snapshot.conn.execute(
                    "SELECT e.*, a.label AS actor_handle FROM human_action_events e "
                    "LEFT JOIN agent_instances a ON a.id=e.actor_instance_id "
                    "WHERE e.action_id=? ORDER BY e.event_seq",
                    (args.action_id,),
                )
            ]
        rendered = json.dumps(item, indent=2, sort_keys=True) + "\n"
        if len(rendered.encode("utf-8")) > args.max_bytes:
            print(
                "agent-q human-actions show: exact action exceeds --max-bytes",
                file=sys.stderr,
            )
            return 3
        if args.json:
            print(rendered, end="")
        else:
            print(item["id"])
            print(f"ask: {item['ask']}")
            print(f"kind: {item['kind']}")
            print(f"schema: {item['schema']}")
            print(f"state: {item['state']}")
            print(
                "attention: "
                f"{item['attention']['code'] or 'Needs triage'} · "
                f"{item['attention']['label']} · {item['attention']['origin']}"
            )
            print(f"consequence: {item['consequence']}")
            if item["recommendation"]:
                print(f"recommendation: {item['recommendation']}")
            for question in item["questions"]:
                print(f"question {question['id']}: {question['prompt']}")
                for option in question["options"]:
                    print(f"  {option['id']}: {option['label']} — {option['description']}")
            for answer in item["selected_answers"]:
                print(f"answer {answer['question_id']}: {answer['selected_choice_id']}")
            for assumption in item["local_assumptions"]:
                print(f"agent assumption: {assumption}")
            print(f"revision_sha256: {item['revision_sha256']}")
            print(f"exact_json: agent-q human-actions show {item['id']} --json")
    return 0


def cmd_human_actions_config(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT * FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        payload = {
            "schema": "agent-mesh.human-action-config-status.v1",
            "contract_capabilities": human_action_contract_capabilities(config),
            "configured": row is not None,
            "enabled": bool(row["enabled"]) if row is not None else False,
            "revision_sha256": str(row["revision_sha256"]) if row is not None else "",
            "recipients": (
                json.loads(str(row["recipients_json"])) if row is not None else []
            ),
            "curators": (
                json.loads(str(row["curators_json"])) if row is not None else []
            ),
            "wake": (
                json.loads(str(row["wake_json"]))
                if row is not None
                else {
                    "policy": "off",
                    "budget": {
                        "max_requests": 0,
                        "interval_seconds": 3600,
                        "minimum_cooldown_seconds": 300,
                        "max_items_per_delivery": 1,
                    },
                }
            ),
            "repository": {
                "store_id": config.store_id,
                "event_seq": snapshot.event_seq,
                "source_log_sha256": snapshot.source_log_sha256,
            },
        }
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"configured: {str(payload['configured']).lower()}")
            print(f"enabled: {str(payload['enabled']).lower()}")
            print(f"revision_sha256: {payload['revision_sha256']}")
            print("recipients: " + ", ".join(payload["recipients"]))
            print(f"wake_policy: {payload['wake']['policy']}")
            print("contract_read: " + ", ".join(payload["contract_capabilities"]["read"]["action"]))
            print("contract_write: " + ", ".join(payload["contract_capabilities"]["write"]["action"]))
    return 0


def cmd_human_actions_writer_status(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_writer import human_action_writer_status
    from agent_mesh.core.human_action_writer_probe import (
        default_writer_probe_producer, HumanActionWriterProbeProducer,
        read_scope_manifest_file,
    )

    if not args.refresh_evidence and (args.scope_file is not None or args.fixture_file is not None
                                      or args.governing_repo is not None):
        raise ConfigError("writer-status evidence selectors require --refresh-evidence")
    config = load_config()
    producer = (
        HumanActionWriterProbeProducer(fixture_file=args.fixture_file,
                                       governing_repo=args.governing_repo)
        if args.refresh_evidence else default_writer_probe_producer()
    )
    refresh = None
    if args.refresh_evidence:
        refresh = producer.refresh_readiness(
            config, scope_manifest=(read_scope_manifest_file(args.scope_file)
                                    if args.scope_file is not None else None),
        )
    result = human_action_writer_status(config, producer=producer)
    if refresh is not None:
        result["evidence_refresh_diagnostics"] = refresh["diagnostics"]
        if "writer_installation_mismatch" in refresh["diagnostics"]:
            result["installation_diagnostic"] = {
                "selected_writer_installation": producer.writer_identity(config)["writer_installation_identity"],
                "observed_managed_installation": producer._managed_observed_installation_identity,
                "verified_native_authoring_cli": producer._verified_native_authoring_cli,
            }
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"canonical_state: {result.get('canonical_state', 'unknown')}")
        print(f"effective_enabled: {bool(result.get('effective_enabled', False))}")
        for reason in result.get("reason_codes", []):
            print(f"reason: {reason}")
    return 0


def cmd_human_actions_writer_preview(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_writer import prepare_human_action_writer_change
    from agent_mesh.core.human_action_writer_probe import (
        HumanActionWriterProbeProducer, read_scope_manifest_file,
    )

    if args.experience_session is not None and (
        getattr(args, "instance", None) or selected_agent_instance()
        or not sys.stdin.isatty() or not sys.stdout.isatty()
    ):
        raise ConfigError(
            "HUMAN_ACTION_EXPERIENCE_HUMAN_ONLY: an unbound interactive terminal is required"
        )

    producer = HumanActionWriterProbeProducer(
        governing_repo=args.governing_repo, fixture_file=args.fixture_file,
        experience_session=args.experience_session,
        experience_reviewer=args.by.strip(),
    )
    result = prepare_human_action_writer_change(
        load_config(), actor=args.by.strip(), state=args.state,
        reason=args.reason,
        producer=producer,
        scope_manifest=(read_scope_manifest_file(args.scope_file)
                        if args.scope_file is not None else None),
    )
    if "writer_installation_mismatch" in getattr(producer, "last_reader_diagnostics", []):
        identity = producer.writer_identity(load_config())
        result["installation_diagnostic"] = {
            "selected_writer_installation": identity["writer_installation_identity"] if identity else None,
            "observed_managed_installation": producer._managed_observed_installation_identity,
            "verified_native_authoring_cli": producer._verified_native_authoring_cli,
        }
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"store_id: {result.get('store_id', 'unknown')}")
        print(f"intended_state: {args.state}")
        print(f"activation_ready: {bool(result.get('activation_ready', False))}")
        print(f"preview_revision_sha256: {result.get('preview_revision_sha256', '')}")
        for reason in result.get("reason_codes", []):
            print(f"reason: {reason}")
    return 0


def _public_handoff_row(conn, row) -> dict[str, Any]:
    return public_handoff_row(conn, row)


def _handoff_store_freshness(snapshot, item: dict[str, Any]) -> str:
    return handoff_store_freshness(snapshot, item)


def cmd_handoff_list(args: argparse.Namespace) -> int:
    if args.limit < 1 or args.limit > 20:
        print("agent-q handoff list: --limit must be from 1 to 20", file=sys.stderr)
        return 2
    lanes = {str(value).strip() for value in args.lane if str(value).strip()}
    work = {str(value).strip() for value in args.work if str(value).strip()}
    if len(lanes) > 12 or len(work) > 12 or any(len(value.encode("utf-8")) > 128 for value in lanes) or any(len(value.encode("utf-8")) > 160 for value in work):
        print("agent-q handoff list: selector exceeds its bound", file=sys.stderr)
        return 2
    if not lanes and not work:
        print(
            "agent-q handoff list: at least one exact --lane or --work selector is required; "
            "repository-wide context was not returned",
            file=sys.stderr,
        )
        return 2
    config = load_config()
    with open_read_model(config, max_bytes=64 * 1024 * 1024, max_events=50_000,
                         deadline_monotonic=time.monotonic() + 10.0) as snapshot:
        rows, count = list_handoff_rows(snapshot.conn, lanes=sorted(lanes), work_ids=sorted(work), limit=args.limit)
        selected = [_public_handoff_row(snapshot.conn, row) for row in rows]
        omitted = max(0, count - args.limit)
        items = [
            {
                "id": item["id"],
                "lane": item["lane"],
                "objective": item["objective"],
                "next_safe_action": item["next_safe_action"],
                "supersedes": item["supersedes"],
                "superseded_by": item["superseded_by"],
                "author": item["author"],
                "author_instance": item["author_instance"],
                "created_utc": item["created_utc"],
                "store_freshness": _handoff_store_freshness(snapshot, item),
            }
            for item in selected[: args.limit]
        ]
        result = {
            "schema": "agent-mesh.handoff-list.v1",
            "complete": not omitted,
            "context_status": "complete" if not omitted else "incomplete",
            "privacy_class": "project_private",
            "request": {"lane": sorted(lanes), "work": sorted(work), "limit": args.limit},
            "omitted": {"scan_bound": 0, "row_limit": omitted},
            "items": items,
        }
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for item in items:
            print(
                f"{item['id']}\t{item['lane']}\t{item['store_freshness']}\t"
                f"{item['next_safe_action']}"
            )
    return 0 if result["complete"] else 3


def cmd_handoff_read(args: argparse.Namespace) -> int:
    return _read_handoff_command(args, resume=False)


def cmd_handoff_resume(args: argparse.Namespace) -> int:
    return _read_handoff_command(args, resume=True)


def _read_handoff_command(args: argparse.Namespace, *, resume: bool) -> int:
    config = load_config()
    try:
        with open_read_model(
            config, max_bytes=64 * 1024 * 1024, max_events=50_000,
            deadline_monotonic=time.monotonic() + 10.0,
        ) as snapshot:
            row = select_handoff(
                snapshot.conn, handoff_id=args.handoff_id,
                lane=getattr(args, "lane", ""), work=getattr(args, "work", ""),
            )
            envelope = bounded_handoff_context(
                build_handoff_context(config, snapshot, row), max_bytes=args.max_bytes
            )
        if args.json:
            print(json.dumps(envelope, indent=2, sort_keys=True))
        elif resume:
            print(render_handoff_markdown(envelope), end="")
        else:
            item = envelope["handoff"]
            print(f"{item['id']} · {item['lane']}")
            print(f"objective: {item['objective']}")
            print(f"verified completed: {item['verified_completed_summary']}")
            print(f"stop line: {item['stop_line']}")
            print(f"next safe action: {item['next_safe_action']}")
            print(f"store freshness: {envelope['freshness']['store']}")
            if item["superseded_by"]:
                print(f"superseded by: {item['superseded_by']}")
            if any(envelope["omitted"].values()):
                print("omitted: " + json.dumps(envelope["omitted"], sort_keys=True))
        return 0 if envelope["complete"] else 3
    except HandoffStopLine as exc:
        if args.json:
            print(json.dumps({"schema": "agent-mesh.handoff-resume-context.v1", "complete": False, "context_status": "unavailable", "diagnostics": [{"code": exc.code, "detail": exc.detail}]}, sort_keys=True))
        else:
            print(f"agent-q handoff: {exc}", file=sys.stderr)
        if exc.code == "HANDOFF_NOT_FOUND":
            return 1
        return 2 if exc.code in {"HANDOFF_SELECTOR_INVALID", "HANDOFF_SELECTOR_REQUIRED", "HANDOFF_RENDER_BOUND_INVALID"} else 3


def cmd_events(args: argparse.Namespace) -> int:
    config = load_config()
    actor_instance_id = ""
    with open_read_model(config) as snapshot:
        if args.actor_instance:
            conn = snapshot.conn
            instance = resolve_agent_instance(conn, args.actor_instance)
            if instance is None:
                print(
                    f"agent-q events: instance not found: {args.actor_instance}",
                    file=sys.stderr,
                )
                return 1
            actor_instance_id = str(instance["id"])
        rows = []
        for record in snapshot.records:
            if args.kind and record.get("kind") != args.kind:
                continue
            if args.thread and record.get("thread_id") != args.thread:
                continue
            if actor_instance_id and record.get("actor_instance_id") != actor_instance_id:
                continue
            rows.append(record)
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
    else:
        for record in rows:
            print(
                f"{record['event_seq']}\t{record['kind']}\t{record['entity_id']}\t"
                f"actor={record['actor']}\t"
                f"instance={record.get('actor_instance_id', '')}\tthread={record['thread_id']}"
            )
    return 0


def cmd_backlog_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        where_sql = " WHERE 1=1"
        params: list[Any] = []
        if args.status:
            where_sql += " AND status=?"
            params.append(args.status)
        if args.lane:
            where_sql += " AND lane=?"
            params.append(args.lane)
        if args.owner_instance:
            if INSTANCE_ID_RE.fullmatch(args.owner_instance):
                raise ConfigError(
                    "raw AI instance IDs are diagnostic-only; use the instance handle"
                )
            instance = resolve_agent_instance(conn, args.owner_instance)
            if instance is None:
                raise ConfigError(f"AGENT_INSTANCE_UNKNOWN: {args.owner_instance}")
            where_sql += " AND owner_instance_id=?"
            params.append(str(instance["id"]))
        if args.origin:
            where_sql += " AND workflow_origin=?"
            params.append(args.origin)
        total = int(
            conn.execute("SELECT COUNT(*) FROM backlog_items" + where_sql, params).fetchone()[0]
        )
        rows = conn.execute(
            "SELECT * FROM backlog_items"
            + where_sql
            + " ORDER BY priority ASC, updated_utc DESC, id ASC LIMIT ?",
            [*params, args.limit],
        ).fetchall()
        items = []
        for row in rows:
            owner = public_instance_handle_for_id(
                conn, str(row["owner_instance_id"] or "")
            ) or str(row["owner_hint"] or "")
            items.append(
                {
                    "id": str(row["id"]),
                    "status": str(row["status"]),
                    "lane": str(row["lane"] or ""),
                    "priority": str(row["priority"] or ""),
                    "title": str(row["title"]),
                    "owner": owner,
                    "workflow_origin": str(row["workflow_origin"] or ""),
                    "updated_utc": str(row["updated_utc"]),
                }
            )
        omitted = max(0, total - len(items))
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "agent-mesh.backlog-list.v1",
                        "complete": omitted == 0,
                        "context_status": "complete" if omitted == 0 else "incomplete",
                        "repository": {
                            "store_id": config.store_id,
                            "event_seq": snapshot.event_seq,
                            "source_log_sha256": snapshot.source_log_sha256,
                        },
                        "request": {
                            "status": args.status or "",
                            "lane": args.lane or "",
                            "owner_instance": args.owner_instance or "",
                            "origin": args.origin or "",
                            "limit": args.limit,
                        },
                        "omitted": {"row_limit": omitted},
                        "items": items,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0 if omitted == 0 else 3
        for item in items:
            print(
                f"{item['id']}\t{item['status']}\t{item['lane']}\t"
                f"{item['priority']}\t{item['title']}\t{item['workflow_origin']}"
            )
        if omitted:
            print(
                f"agent-q backlog list: {omitted} matching item(s) omitted by row limit",
                file=sys.stderr,
            )
            return 3
    return 0


def cmd_backlog_get(args: argparse.Namespace) -> int:
    positional_id = str(args.item_id or "").strip()
    option_id = str(args.item_id_option or "").strip()
    if positional_id and option_id:
        raise ConfigError("backlog item ID must be provided either positionally or with --id")
    item_id = positional_id or option_id
    if not item_id:
        raise ConfigError("backlog get requires an item ID positionally or with --id")
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            if args.json:
                print(
                    json.dumps(
                        {
                            "schema": "agent-mesh.backlog-item.v1",
                            "complete": True,
                            "context_status": "complete",
                            "found": False,
                            "repository": {
                                "store_id": config.store_id,
                                "event_seq": snapshot.event_seq,
                                "source_log_sha256": snapshot.source_log_sha256,
                            },
                            "request": {"id": item_id},
                            "item": None,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(f"agent-q backlog get: not found: {item_id}", file=sys.stderr)
            return 1
        owner = public_instance_handle_for_id(conn, str(row["owner_instance_id"] or "")) or str(
            row["owner_hint"] or ""
        )
        refs = json_loads(row["refs_json"], [])
        links = conn.execute(
            "SELECT ref_type, ref_value FROM backlog_item_links WHERE item_id=? ORDER BY ref_type, ref_value",
            (item_id,),
        ).fetchall()
        item = {
            "id": str(row["id"]),
            "revision_sha256": _projection_row_revision_sha256(
                "agent-mesh.backlog-projection-ref.v1", row
            ),
            "title": str(row["title"]),
            "item_type": str(row["item_type"] or ""),
            "summary": str(row["summary"] or ""),
            "root_cause_summary": str(row["root_cause_summary"] or ""),
            "architectural_category": str(row["architectural_category"] or ""),
            "status": str(row["status"]),
            "priority": str(row["priority"] or ""),
            "launch_scope": str(row["launch_scope"] or ""),
            "release_phase": str(row["release_phase"] or ""),
            "production_state": str(row["production_state"] or ""),
            "disposition": str(row["disposition"] or ""),
            "owner": owner,
            "lane": str(row["lane"] or ""),
            "notes": str(row["notes"] or ""),
            "workflow_origin": str(row["workflow_origin"] or ""),
            "workflow_origin_valid": bool(row["workflow_origin_valid"]),
            "workflow_origin_source": str(row["workflow_origin_source"]),
            "refs": refs,
            "links": [
                {"type": str(link["ref_type"]), "value": str(link["ref_value"])}
                for link in links
            ],
            "created_utc": str(row["created_utc"]),
            "updated_utc": str(row["updated_utc"]),
            "event_seq": int(row["event_seq"]),
        }
        if args.json:
            print(
                json.dumps(
                    {
                        "schema": "agent-mesh.backlog-item.v1",
                        "complete": True,
                        "context_status": "complete",
                        "found": True,
                        "repository": {
                            "store_id": config.store_id,
                            "event_seq": snapshot.event_seq,
                            "source_log_sha256": snapshot.source_log_sha256,
                        },
                        "request": {"id": item_id},
                        "item": item,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        print(f"id: {item['id']}")
        print(f"revision_sha256: {item['revision_sha256']}")
        print(f"title: {item['title']}")
        print(f"status: {item['status']}")
        print(f"lane: {item['lane']}")
        print(f"priority: {item['priority']}")
        print(f"owner: {item['owner']}")
        print(f"workflow_origin: {item['workflow_origin']}")
        print(f"workflow_origin_source: {item['workflow_origin_source']}")
        print(f"workflow_origin_valid: {str(item['workflow_origin_valid']).lower()}")
        if not item["workflow_origin_valid"]:
            print("workflow_origin_warning: historical invalid or conflicting origin")
        if item["summary"]:
            print(f"summary: {item['summary']}")
        if item["notes"]:
            print(f"notes: {item['notes']}")
        if refs:
            print("refs:")
            for ref in refs:
                if isinstance(ref, dict):
                    print(f"- {ref.get('type', 'unknown')}:{ref.get('value', '')}")
                else:
                    print(f"- {ref}")
        if links:
            print("links:")
            for link in links:
                print(f"- {link['ref_type']}:{link['ref_value']}")
    return 0


def _projection_row_revision_sha256(domain: str, row: sqlite3.Row) -> str:
    """Return the exact content revision used by canonical projection references."""

    material = {
        key: row[key]
        for key in row.keys()
        if key not in {"event_seq", "updated_utc"}
    }
    digest = hashlib.sha256()
    digest.update(domain.encode("utf-8"))
    digest.update(b"\0")
    digest.update(canonical_json(material))
    return digest.hexdigest()


def cmd_backlog_events(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        rows = conn.execute(
            "SELECT * FROM backlog_events WHERE item_id=? ORDER BY event_seq ASC",
            (args.item_id,),
        ).fetchall()
        if not rows:
            print(f"agent-q backlog events: not found: {args.item_id}", file=sys.stderr)
            return 1
        for row in rows:
            details = json_loads(row["details_json"], {})
            print(f"{row['event_type']}\t{row['actor']}\t{json.dumps(details, sort_keys=True)}")
    return 0


def _work_outcome_size(value: Mapping[str, Any]) -> int:
    return len(json.dumps(value, indent=2, sort_keys=True).encode("utf-8")) + 1


def _work_outcome_record_count(value: Mapping[str, Any]) -> int:
    work = value.get("work")
    links = work.get("links", []) if isinstance(work, dict) else []
    bindings = value.get("native_attribution_bindings") or {}
    binding_count = sum(len(bindings.get(key, [])) for key in ("active", "history", "unknown"))
    return len(links) + binding_count + sum(
        len(value.get(key, []))
        for key in ("contributions", "reviews", "corrections", "decisions")
    )


def cmd_outcomes_show(args: argparse.Namespace) -> int:
    work_id = str(args.work_id or "").strip()
    if not work_id or len(work_id.encode("utf-8")) > 160:
        print("agent-q outcomes show: work ID must be 1 to 160 bytes", file=sys.stderr)
        return 2
    if not 1 <= args.limit <= MAX_WORK_OUTCOME_LIMIT:
        print(
            f"agent-q outcomes show: --limit must be from 1 to {MAX_WORK_OUTCOME_LIMIT}",
            file=sys.stderr,
        )
        return 2
    if not MIN_WORK_OUTCOME_QUERY_BYTES <= args.max_bytes <= MAX_WORK_OUTCOME_QUERY_BYTES:
        print(
            "agent-q outcomes show: --max-bytes must be from "
            f"{MIN_WORK_OUTCOME_QUERY_BYTES} to {MAX_WORK_OUTCOME_QUERY_BYTES}",
            file=sys.stderr,
        )
        return 2

    config = load_config()
    try:
        with open_read_model(config) as snapshot:
            repository = {
                "project_key": config.project_key,
                "store_id": config.store_id,
                "projection_version": snapshot.projection_version,
                "source_log_sha256": snapshot.source_log_sha256,
                "event_seq": snapshot.event_seq,
                "read_model": snapshot.read_model,
            }

            def build(limit: int) -> dict[str, Any]:
                return build_work_outcome_export(
                    snapshot.conn,
                    work_id=work_id,
                    repository=repository,
                    limit=limit,
                )

            result = build(args.limit)
            original_count = _work_outcome_record_count(result)
            result["omitted"]["byte_limit"] = 0
            result["request"]["effective_limit"] = args.limit
            result["request"]["max_bytes"] = args.max_bytes
            if _work_outcome_size(result) > args.max_bytes:
                low, high = 1, args.limit
                fitted: dict[str, Any] | None = None
                while low <= high:
                    candidate_limit = (low + high) // 2
                    candidate = build(candidate_limit)
                    candidate["complete"] = False
                    candidate["context_status"] = "incomplete"
                    candidate["omitted"]["byte_limit"] = max(
                        0, original_count - _work_outcome_record_count(candidate)
                    )
                    candidate["diagnostics"].append(
                        "additional records omitted by byte limit; narrow the work item or "
                        "increase --max-bytes"
                    )
                    candidate["request"]["limit"] = args.limit
                    candidate["request"]["effective_limit"] = candidate_limit
                    candidate["request"]["max_bytes"] = args.max_bytes
                    if _work_outcome_size(candidate) <= args.max_bytes:
                        fitted = candidate
                        low = candidate_limit + 1
                    else:
                        high = candidate_limit - 1
                if fitted is None:
                    print(
                        "agent-q outcomes show: snapshot metadata exceeds --max-bytes",
                        file=sys.stderr,
                    )
                    return 3
                result = fitted
    except WorkOutcomeQueryError as exc:
        print(f"agent-q outcomes show: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif not result["found"]:
        print(f"agent-q outcomes show: not found: {work_id}", file=sys.stderr)
    else:
        work = result["work"]
        print(f"{work['id']} · {work['status']} · revision {work['revision_sha256']}")
        print(
            "evidence: "
            f"{len(result['contributions'])} contribution(s), "
            f"{len(result['reviews'])} review(s), "
            f"{len(result['corrections'])} correction(s), "
            f"{len(result['decisions'])} linked decision(s)"
        )
        print("executed model: unknown unless native evidence is present")
        print("cost: not recorded by Agent Mesh")
        if not result["complete"]:
            print("context: incomplete; inspect --json diagnostics")
    if not result["found"]:
        return 1
    return 0 if result["complete"] else 3


def cmd_refs_resolve(args: argparse.Namespace) -> int:
    config = load_config()
    occurrences, boundary, input_source_count = _reference_inputs(config, args)
    try:
        with open_read_model(
            config,
            max_bytes=MAX_REFERENCE_SNAPSHOT_BYTES,
            max_events=MAX_REFERENCE_SNAPSHOT_EVENTS,
            deadline_monotonic=time.monotonic() + MAX_REFERENCE_SNAPSHOT_SECONDS,
        ) as snapshot:
            result = build_reference_context(
                config,
                snapshot,
                occurrences,
                boundary=boundary,
                include_diagnostics=bool(args.diagnostics),
            )
    except ReadModelUnavailable as exc:
        unavailable = build_unavailable_reference_context(
            boundary=boundary,
            occurrence_count=len(occurrences),
            source_count=input_source_count,
            diagnostic=str(exc),
        )
        if args.json:
            rendered, _ = render_bounded_reference_context_json(unavailable)
            print(rendered)
        else:
            print(f"agent-q refs resolve: canonical state unavailable: {exc}", file=sys.stderr)
        return 3

    if args.json:
        rendered, complete = render_bounded_reference_context_json(result)
        print(rendered)
        if not complete:
            return 3
    else:
        if result.get("complete") is not True:
            for diagnostic in result.get("diagnostics", []):
                print(f"agent-q refs resolve: {diagnostic}", file=sys.stderr)
            return 3
        stdout_text, stderr_text, text_complete = _render_reference_resolutions(result)
        if not text_complete:
            print(
                "agent-q refs resolve: reference context exceeds the "
                f"{MAX_REFERENCE_CONTEXT_TEXT_BYTES}-byte text output bound; "
                "narrow the input set or use --json",
                file=sys.stderr,
            )
            return 3
        sys.stdout.write(stdout_text)
        sys.stderr.write(stderr_text)
    counts = result.get("resolution_counts", {})
    unresolved = (
        int(counts.get("partial", 0))
        + int(counts.get("not_found", 0))
        + int(counts.get("unsupported", 0))
    )
    return 1 if unresolved else 0


def _reference_inputs(
    config: AgentMeshConfig,
    args: argparse.Namespace,
) -> tuple[list[ReferenceOccurrence], str, int]:
    if not args.references and not args.file and not args.read_stdin:
        raise ConfigError("refs resolve requires an explicit ID, --file, or --stdin")
    if len(args.file) > MAX_REFERENCE_FILES:
        raise ConfigError(f"refs resolve accepts at most {MAX_REFERENCE_FILES} files")
    try:
        occurrences = explicit_reference_occurrences(
            args.references,
            max_occurrences=MAX_REFERENCE_CONTEXT_OCCURRENCES + 1,
        )
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    input_kinds: list[str] = ["explicit"] if args.references else []
    total_bytes = sum(len(item.encode("utf-8")) for item in args.references)
    for path in args.file:
        if len(str(path).encode("utf-8")) > MAX_REFERENCE_PATH_BYTES:
            raise ConfigError(
                f"reference input path exceeds {MAX_REFERENCE_PATH_BYTES} UTF-8 bytes"
            )
        source, text = _read_reference_file(config, path)
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_REFERENCE_INPUT_BYTES:
            raise ConfigError(f"reference inputs exceed {MAX_REFERENCE_INPUT_BYTES} UTF-8 bytes")
        occurrences.extend(
            extract_reference_occurrences(
                text,
                source=source,
                source_kind="file",
                max_occurrences=max(
                    0,
                    MAX_REFERENCE_CONTEXT_OCCURRENCES + 1 - len(occurrences),
                ),
            )
        )
        input_kinds.append("file")
    if args.read_stdin:
        text = _read_reference_stdin()
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_REFERENCE_INPUT_BYTES:
            raise ConfigError(f"reference inputs exceed {MAX_REFERENCE_INPUT_BYTES} UTF-8 bytes")
        occurrences.extend(
            extract_reference_occurrences(
                text,
                source="<stdin>",
                source_kind="stdin",
                max_occurrences=max(
                    0,
                    MAX_REFERENCE_CONTEXT_OCCURRENCES + 1 - len(occurrences),
                ),
            )
        )
        input_kinds.append("stdin")
    boundary = input_kinds[0] if len(set(input_kinds)) == 1 else "mixed"
    return occurrences, boundary, len(args.file) + int(bool(args.references)) + int(args.read_stdin)


def _read_reference_file(config: AgentMeshConfig, path: Path) -> tuple[str, str]:
    root = config.project_root.resolve()
    candidate = path if path.is_absolute() else root / path
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ConfigError(f"cannot read reference file {path}: {exc}") from exc
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise ConfigError(f"reference file must remain inside the project root: {path}") from exc
    if not resolved.is_file():
        raise ConfigError(f"reference input is not a file: {path}")
    try:
        with resolved.open("rb") as stream:
            raw_bytes = stream.read(MAX_REFERENCE_FILE_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read reference file {path}: {exc}") from exc
    if len(raw_bytes) > MAX_REFERENCE_FILE_BYTES:
        raise ConfigError(f"reference file exceeds {MAX_REFERENCE_FILE_BYTES} bytes: {path}")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"reference file must be valid UTF-8 text: {path}") from exc
    return relative.as_posix(), text


def _read_reference_stdin() -> str:
    if sys.stdin.isatty():
        raise ConfigError("--stdin requires piped UTF-8 text")
    binary_stream = getattr(sys.stdin, "buffer", None)
    if binary_stream is not None:
        raw_bytes = binary_stream.read(MAX_REFERENCE_INPUT_BYTES + 1)
    else:
        raw_text = sys.stdin.read(MAX_REFERENCE_INPUT_BYTES + 1)
        raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_REFERENCE_INPUT_BYTES:
        raise ConfigError(f"stdin exceeds {MAX_REFERENCE_INPUT_BYTES} UTF-8 bytes")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("stdin must be valid UTF-8 text") from exc


def _render_reference_resolutions(result: dict[str, Any]) -> tuple[str, str, bool]:
    output = BoundedReferenceText()
    for resolution in result.get("resolutions", []):
        state = str(resolution.get("resolution_status") or "unknown")
        if state not in {"resolved", "partial"}:
            output.add_stdout(f"{_single_line(resolution.get('requested_id'))} [{state}]")
            for warning in resolution.get("warnings", []):
                output.add_stderr(f"warning: {_single_line(warning)}")
            continue
        canonical_id = _single_line(resolution.get("canonical_id"))
        status = _single_line(resolution.get("status") or resolution.get("kind"))
        title = _single_line(resolution.get("title"))
        line = f"{canonical_id} [{status}] {title}".rstrip()
        revision = str(resolution.get("revision_sha256") or "")
        if revision:
            line += f" (revision {revision[:12]})"
        canonical_text = _single_line(resolution.get("canonical_text"))
        if canonical_text:
            line += f" — {canonical_text[:240]}"
            if len(canonical_text) > 240 or resolution.get("canonical_text_truncated"):
                line += "…"
        fragment = _single_line(resolution.get("fragment"))
        if fragment:
            line += f" [fragment {fragment}: unvalidated]"
        output.add_stdout(line)
        for warning in resolution.get("warnings", []):
            output.add_stderr(f"warning: {canonical_id}: {_single_line(warning)}")
    return output.render()


def _single_line(value: object) -> str:
    return " ".join(
        "".join(
            character if character.isprintable() else " " for character in str(value or "")
        ).split()
    )


def cmd_decisions_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(
        config,
        max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
        max_events=MAX_DECISION_QUERY_EVENTS,
        deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
    ) as snapshot:
        conn = snapshot.conn
        scoped_ids: set[str] | None = None
        if args.scope:
            lifecycle_statuses = (
                {args.status}
                if args.status
                else {
                    str(row["status"])
                    for row in conn.execute("SELECT DISTINCT status FROM decisions")
                }
            )
            _, applicable = evaluate_decision_applicability(
                conn,
                [args.scope],
                lifecycle_statuses=lifecycle_statuses,
            )
            scoped_ids = {str(item["id"]) for item in applicable}
        sql = "SELECT * FROM decisions WHERE 1=1"
        params: list[str] = []
        if args.status:
            sql += " AND status=?"
            params.append(args.status)
        if args.tier:
            sql += " AND tier=?"
            params.append(args.tier)
        if args.invalid_tier:
            sql += " AND tier_valid=0"
        if args.owner:
            sql += " AND owner=?"
            params.append(args.owner)
        sql += " ORDER BY human_id"
        emitted = 0
        for row in conn.execute(sql, params):
            if scoped_ids is not None and str(row["human_id"]) not in scoped_ids:
                continue
            tier = row["tier"] if row["tier_valid"] else f"{row['tier']} [INVALID]"
            issues = _decision_completeness_from_projection(config, conn, row)
            if args.incomplete and not issues:
                continue
            if emitted >= args.limit:
                print(
                    f"warning: decision list truncated after {args.limit} results; "
                    "refine the filters or request a smaller scope",
                    file=sys.stderr,
                )
                break
            completeness = "complete" if not issues else "INCOMPLETE"
            print(f"{row['human_id']}\t{row['status']}\t{tier}\t{completeness}\t{row['title']}")
            emitted += 1
    return 0


def cmd_decisions_show(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(
        config,
        max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
        max_events=MAX_DECISION_QUERY_EVENTS,
        deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
    ) as snapshot:
        conn = snapshot.conn
        dec_ulid = resolve_decision(conn, args.identifier)
        if dec_ulid is None:
            print(f"agent-q decisions show: not found: {args.identifier}", file=sys.stderr)
            return 1
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
        meta = json_loads(row["meta_json"], {})
        if not isinstance(meta, dict):
            meta = {}
        lineage = decision_lineage_summary(meta)
        supersedes = _decision_human_id(conn, row["supersedes"])
        superseded_by = _decision_human_id(conn, row["superseded_by"])
        if args.json:
            payload = _decision_show_json_payload(
                config=config,
                snapshot=snapshot,
                conn=conn,
                row=row,
                meta=meta,
                lineage=lineage,
                supersedes=supersedes,
                superseded_by=superseded_by,
                args=args,
            )
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0
        print(str(row["human_id"]))
        if args.diagnostics:
            print(f"internal_id: {row['dec_ulid']}")
        print(f"title: {row['title']}")
        print(f"tier: {row['tier']}")
        print(f"tier_valid: {str(bool(row['tier_valid'])).lower()}")
        if not row["tier_valid"]:
            print("tier_warning: historical invalid tier; canonical event was not rewritten")
        print(f"status: {row['status']}")
        print(f"applicability_scope: {row['applicability_scope']}")
        print(f"owner: {row['owner'] or ''}")
        print(f"supersedes: {supersedes}")
        print(f"superseded_by: {superseded_by}")
        print(f"content_revisions: {lineage.content_revisions}")
        print(f"revisit_annotations: {lineage.revisit_annotations}")
        review_policy = normalize_decision_review_policy(
            meta.get("review_policy", {}), allow_extensions=True
        )
        revision_sha = decision_revision_sha_from_projection(conn, row)
        review_progress = decision_review_progress(meta, revision_sha)
        print(f"revision_sha: {revision_sha}")
        print(f"revision_sha256: {revision_sha}")
        if review_progress["approval_binding"] == "legacy_pre_authoring_digest":
            print(f"approved_revision_sha: {review_progress['approval_revision_sha']}")
            print("approval_binding: legacy_pre_authoring_digest")
        for reviewer in review_policy.get("required_reviewers", []):
            print(f"required_reviewer: {reviewer}")
        if review_policy:
            print(f"approval_quorum: {review_policy['approval_quorum']}")
        issues = _decision_completeness_from_projection(config, conn, row)
        print(f"complete_for_acceptance: {str(not issues).lower()}")
        for issue in issues:
            print(f"completeness_issue: {issue}")
        for item in conn.execute(
            "SELECT pattern FROM decision_globs "
            "WHERE dec_ulid=? AND kind='affected' ORDER BY pattern",
            (dec_ulid,),
        ):
            print(f"affected_code_glob: {item['pattern']}")
        for kind, label in (
            ("exempt", "exemption_glob"),
            ("generated", "generated_artifact_glob"),
        ):
            for item in conn.execute(
                "SELECT pattern FROM decision_globs WHERE dec_ulid=? AND kind=? ORDER BY pattern",
                (dec_ulid, kind),
            ):
                print(f"{label}: {item['pattern']}")
        for item in conn.execute(
            "SELECT check_name FROM decision_checks WHERE dec_ulid=? ORDER BY check_name",
            (dec_ulid,),
        ):
            print(f"required_check: {item['check_name']}")
        print(f"last_verified_utc: {row['last_verified_utc'] or ''}")
        for item in conn.execute(
            "SELECT command, execution_mode, expected_signal, last_verified_utc, last_outcome, "
            "last_binding_json "
            "FROM decision_verifications WHERE dec_ulid=? ORDER BY command",
            (dec_ulid,),
        ):
            print(
                "verification: "
                f"{item['last_outcome'] or 'never'}\t"
                f"{item['last_verified_utc'] or ''}\t"
                f"{item['command']}\texpected={item['expected_signal']}\t"
                f"mode={item['execution_mode']}"
            )
            if item["last_binding_json"]:
                print(f"verification_binding: {item['last_binding_json']}")
        if args.assumptions:
            for item in conn.execute(
                "SELECT assumption_id, status, text, references_json "
                "FROM decision_assumptions "
                "WHERE dec_ulid=? ORDER BY assumption_id",
                (dec_ulid,),
            ):
                suffix = ""
                references = json_loads(item["references_json"], [])
                if isinstance(references, list) and references:
                    suffix = " (references: " + ", ".join(str(ref) for ref in references) + ")"
                print(
                    f"assumption {item['assumption_id']} [{item['status']}]: {item['text']}{suffix}"
                )
        if args.invariants:
            for item in conn.execute(
                "SELECT invariant_json FROM decision_invariants "
                "WHERE dec_ulid=? ORDER BY ordinal, invariant_id",
                (dec_ulid,),
            ):
                invariant = json_loads(item["invariant_json"], {})
                if isinstance(invariant, dict):
                    print(
                        f"invariant {invariant.get('invariant_id', '')}: "
                        f"{invariant.get('rule', '')}"
                    )
        if args.evidence:
            for item in conn.execute(
                "SELECT evidence_kind, ref_value FROM decision_evidence "
                "WHERE dec_ulid=? ORDER BY evidence_kind, ref_value",
                (dec_ulid,),
            ):
                kind = str(item["evidence_kind"])
                reference = str(item["ref_value"])
                if kind not in DECISION_FILE_EVIDENCE_KINDS:
                    print(f"evidence {kind}: {reference}")
                    continue
                detail = decision_file_evidence_detail(
                    config.project_root,
                    reference,
                    contract_version=int(row["contract_version"] or 0),
                )
                print(f"evidence {kind}: {detail['path']}")
                print(f"  status: {detail['status']} — {detail['message']}")
                if detail["short_sha256"]:
                    print(f"  sha256: {detail['short_sha256']}…")
                if detail.get("observed_short_sha256") and detail["status"] == "mismatched":
                    print(f"  current_sha256: {detail['observed_short_sha256']}…")
                print(f"  full_reference: {detail['canonical_reference']}")
        if args.references:
            for item in conn.execute(
                "SELECT file_path, line_start, reference_form FROM decision_references_in_code "
                "WHERE dec_ulid=? ORDER BY file_path, line_start",
                (dec_ulid,),
            ):
                print(
                    f"reference {item['file_path']}:{item['line_start']} {item['reference_form']}"
                )
        if args.body:
            body = _decision_body_for_cli(config, row, meta)
            print("body:")
            sys.stdout.write(body)
            if not body.endswith("\n"):
                print()
    return 0


def _decision_show_json_payload(
    *,
    config: AgentMeshConfig,
    snapshot: Any,
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    meta: dict[str, Any],
    lineage: Any,
    supersedes: str,
    superseded_by: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    """Build a copy-ready decision read without exposing hidden IDs by default."""

    dec_ulid = str(row["dec_ulid"])
    revision_sha256 = decision_revision_sha_from_projection(conn, row)
    review_policy = normalize_decision_review_policy(
        meta.get("review_policy", {}), allow_extensions=True
    )
    issues = _decision_completeness_from_projection(config, conn, row)
    decision: dict[str, Any] = {
        "id": str(row["human_id"]),
        "title": str(row["title"]),
        "tier": str(row["tier"]),
        "tier_valid": bool(row["tier_valid"]),
        "status": str(row["status"]),
        "applicability_scope": str(row["applicability_scope"]),
        "owner": str(row["owner"] or ""),
        "supersedes": supersedes,
        "superseded_by": superseded_by,
        "content_revisions": lineage.content_revisions,
        "revisit_annotations": lineage.revisit_annotations,
        "revision_sha256": revision_sha256,
        "review_progress": decision_review_progress(meta, revision_sha256),
        "review_policy": review_policy,
        "complete_for_acceptance": not issues,
        "completeness_issues": issues,
        "affected_code_globs": [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='affected' ORDER BY pattern",
                (dec_ulid,),
            )
        ],
        "exemptions": [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='exempt' ORDER BY pattern",
                (dec_ulid,),
            )
        ],
        "generated_artifact_paths": [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='generated' ORDER BY pattern",
                (dec_ulid,),
            )
        ],
        "required_checks": [
            str(item["check_name"])
            for item in conn.execute(
                "SELECT check_name FROM decision_checks "
                "WHERE dec_ulid=? ORDER BY check_name",
                (dec_ulid,),
            )
        ],
        "last_verified_utc": str(row["last_verified_utc"] or ""),
        "verification": [
            {
                "command": str(item["command"]),
                "execution_mode": str(item["execution_mode"]),
                "expected_signal": str(item["expected_signal"]),
                "last_verified_utc": str(item["last_verified_utc"] or ""),
                "last_outcome": str(item["last_outcome"] or "never"),
                "last_binding": json_loads(item["last_binding_json"], None),
            }
            for item in conn.execute(
                "SELECT command, execution_mode, expected_signal, last_verified_utc, "
                "last_outcome, last_binding_json FROM decision_verifications "
                "WHERE dec_ulid=? ORDER BY command",
                (dec_ulid,),
            )
        ],
    }
    if args.diagnostics:
        decision["internal_id"] = dec_ulid
    if args.assumptions:
        decision["assumptions"] = [
            {
                "id": str(item["assumption_id"]),
                "status": str(item["status"]),
                "text": str(item["text"]),
                "references": json_loads(item["references_json"], []),
            }
            for item in conn.execute(
                "SELECT assumption_id, status, text, references_json "
                "FROM decision_assumptions WHERE dec_ulid=? ORDER BY assumption_id",
                (dec_ulid,),
            )
        ]
    if args.invariants:
        decision["invariants"] = [
            json_loads(item["invariant_json"], {})
            for item in conn.execute(
                "SELECT invariant_json FROM decision_invariants "
                "WHERE dec_ulid=? ORDER BY ordinal, invariant_id",
                (dec_ulid,),
            )
        ]
    if args.evidence:
        evidence: dict[str, list[str]] = {}
        evidence_details: list[dict[str, Any]] = []
        for item in conn.execute(
            "SELECT evidence_kind, ref_value FROM decision_evidence "
            "WHERE dec_ulid=? ORDER BY evidence_kind, ref_value",
            (dec_ulid,),
        ):
            kind = str(item["evidence_kind"])
            reference = str(item["ref_value"])
            evidence.setdefault(kind, []).append(reference)
            if kind in DECISION_FILE_EVIDENCE_KINDS:
                evidence_details.append(
                    {
                        "kind": kind,
                        **decision_file_evidence_detail(
                            config.project_root,
                            reference,
                            contract_version=int(row["contract_version"] or 0),
                        ),
                    }
                )
        decision["evidence"] = evidence
        decision["file_evidence_details"] = evidence_details
    if args.references:
        decision["references"] = [
            {
                "file_path": str(item["file_path"]),
                "line_start": int(item["line_start"]),
                "reference_form": str(item["reference_form"]),
            }
            for item in conn.execute(
                "SELECT file_path, line_start, reference_form "
                "FROM decision_references_in_code "
                "WHERE dec_ulid=? ORDER BY file_path, line_start",
                (dec_ulid,),
            )
        ]
    if args.body:
        decision["body"] = _decision_body_for_cli(config, row, meta)
    return {
        "schema": "agent-mesh.decision-detail.v1",
        "complete": True,
        "context_status": "complete",
        "repository": {
            "store_id": config.store_id,
            "event_seq": snapshot.event_seq,
            "source_log_sha256": snapshot.source_log_sha256,
        },
        "decision": decision,
    }


def _decision_body_for_cli(config: AgentMeshConfig, row, meta: dict[str, Any]) -> str:
    """Resolve the current canonical body without trusting a compatibility view."""

    body_path = str(row["body_path"] or "")
    body_sha = str(row["body_sha"] or "")
    body_bytes = int(row["body_bytes"] or 0)
    if body_bytes > MAX_DECISION_BODY_OUTPUT_BYTES:
        raise ReadModelUnavailable(
            f"decision body is {body_bytes} bytes; --body is limited to "
            f"{MAX_DECISION_BODY_OUTPUT_BYTES} bytes"
        )
    if body_path:
        try:
            data = read_verified_decision_body(
                config.agent_dir,
                body_path=body_path,
                body_sha=body_sha,
                body_bytes=body_bytes,
                max_bytes=MAX_DECISION_BODY_OUTPUT_BYTES,
            )
            return data.decode("utf-8")
        except (DecisionBodyIntegrityError, UnicodeDecodeError) as exc:
            raise ReadModelUnavailable(f"decision body integrity check failed: {exc}") from exc

    legacy_body = meta.get("legacy_markdown_body")
    if isinstance(legacy_body, str):
        data = legacy_body.encode("utf-8")
        observed_sha = hashlib.sha256(data).hexdigest()
        if len(data) != body_bytes or observed_sha != body_sha:
            raise ReadModelUnavailable(
                "decision body integrity check failed: embedded legacy body does not "
                "match the current canonical size and digest"
            )
        return legacy_body

    if body_bytes:
        raise ReadModelUnavailable(
            "decision body is referenced by canonical metadata but no readable body is available"
        )

    sections: list[str] = []
    for label, value in (
        ("Context", meta.get("context")),
        ("Decision", meta.get("decision")),
        ("Consequences", meta.get("consequences")),
        ("Rejected Alternatives", meta.get("rejected_alternatives")),
    ):
        if isinstance(value, list):
            rendered = "\n".join(f"- {item}" for item in value if str(item).strip())
        else:
            rendered = str(value or "").strip()
        if rendered:
            sections.append(f"## {label}\n{rendered}")
    body = "\n\n".join(sections) + ("\n" if sections else "")
    if len(body.encode("utf-8")) > MAX_DECISION_BODY_OUTPUT_BYTES:
        raise ReadModelUnavailable(
            f"decision body exceeds the {MAX_DECISION_BODY_OUTPUT_BYTES}-byte --body limit"
        )
    return body


def _decision_completeness_from_projection(config: AgentMeshConfig, conn, row) -> tuple[str, ...]:
    globs_by_kind = {
        kind: [
            item["pattern"]
            for item in conn.execute(
                "SELECT pattern FROM decision_globs WHERE dec_ulid=? AND kind=?",
                (row["dec_ulid"], kind),
            )
        ]
        for kind in ("affected", "exempt", "generated")
    }
    verification = [
        decision_verification_from_projection(item)
        for item in conn.execute(
            "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
            "runtime_cost, drift_risk "
            "FROM decision_verifications WHERE dec_ulid=?",
            (row["dec_ulid"],),
        )
    ]
    invariants = [
        json_loads(item["invariant_json"], {})
        for item in conn.execute(
            "SELECT invariant_json FROM decision_invariants "
            "WHERE dec_ulid=? ORDER BY ordinal, invariant_id",
            (row["dec_ulid"],),
        )
    ]
    issues = decision_completeness_issues(
        tier=str(row["tier"]),
        owner=str(row["owner"] or ""),
        affected_code_globs=globs_by_kind["affected"],
        verification=verification,
        applicability_scope=str(row["applicability_scope"]),
        exemptions=globs_by_kind["exempt"],
        generated_artifact_paths=globs_by_kind["generated"],
    )
    return (
        *issues,
        *(
            invariant_activation_acceptance_issues(
                conn,
                dec_ulid=str(row["dec_ulid"]),
                tier=str(row["tier"]),
            )
            if str(row["status"]) == "proposed"
            else ()
        ),
        *invariant_resolution_issues(
            conn,
            config.project_root,
            invariants=invariants,
            required_checks=[
                item["check_name"]
                for item in conn.execute(
                    "SELECT check_name FROM decision_checks WHERE dec_ulid=?",
                    (row["dec_ulid"],),
                )
            ],
            verification=verification,
        ),
    )


def cmd_decisions_log(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        dec_ulid = resolve_decision(conn, args.identifier)
        if dec_ulid is None:
            print(f"agent-q decisions log: not found: {args.identifier}", file=sys.stderr)
            return 1
        for record in snapshot.records:
            if (
                record.get("entity_id") == dec_ulid
                or record.get("payload", {}).get("decision_id") == dec_ulid
            ):
                print(
                    f"{record['event_seq']}\t{record['kind']}\t{record['occurred_utc']}\t{record['event_id']}"
                )
    return 0


def cmd_decisions_diagnose(args: argparse.Namespace) -> int:
    config = load_config()
    snapshot = capture_event_snapshot(config)
    diagnostic = diagnose_decision_replay(config, records=snapshot.records)
    if diagnostic.ok:
        print(f"decision replay: OK ({diagnostic.total_events} events)")
        return 0
    print("decision replay: BLOCKED")
    print(f"event_seq: {diagnostic.event_seq}")
    print(f"event_id: {diagnostic.event_id}")
    print(f"kind: {diagnostic.kind}")
    print(f"code: {diagnostic.code}")
    print(f"detail: {diagnostic.detail}")
    print(f"valid_prefix_events: {diagnostic.valid_events}")
    if diagnostic.code == "DECISION_BODY_PROJECTION_DIVERGENCE":
        print(
            "recovery: canonical events were not changed; amend the named decision through "
            "Agent Mesh with synchronized metadata and --from-file Markdown, then obtain fresh "
            "human approval if the decision had been accepted or in force."
        )
        return 1
    print(
        "recovery: canonical events were not changed; do not hand-edit events.jsonl. "
        "Restore a valid log backup or upgrade/migrate the identified legacy event, "
        "then run agent-q rebuild --all."
    )
    _ = args
    return 1


def cmd_decisions_search(args: argparse.Namespace) -> int:
    config = load_config()
    query = args.query.lower()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        rows = conn.execute("SELECT * FROM decisions ORDER BY human_id").fetchall()
        for row in rows:
            meta = json_loads(row["meta_json"], {})
            haystack = " ".join(
                [
                    row["human_id"],
                    row["title"],
                    str(meta.get("context", "")),
                    str(meta.get("decision", "")),
                ]
            ).lower()
            if query in haystack:
                print(f"{row['human_id']}\t{row['status']}\t{row['title']}")
    return 0


def cmd_decisions_at(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        _, decisions = evaluate_decision_applicability(snapshot.conn, [args.path])
        for decision in decisions:
            for match in decision["matches"]:
                pattern = match["pattern"] or "<repository>"
                print(
                    f"{_decision_text_cell(decision['id'])}\t{decision['status']}\t"
                    f"{_decision_text_cell(pattern)}\t{_decision_text_cell(decision['title'])}"
                )
    return 0


def _decision_text_cell(value: Any) -> str:
    """Keep untrusted path and decision text within one bounded CLI row."""

    return " ".join(str(value).split())[:1000]


class _DecisionContextTextOverflow(RuntimeError):
    pass


class _BoundedDecisionContextText:
    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._size = 0
        self._chunks: list[str] = []

    def append(self, value: str) -> None:
        size = len(value.encode("utf-8"))
        if self._size + size > self._max_bytes:
            raise _DecisionContextTextOverflow
        self._chunks.append(value)
        self._size += size

    def render(self) -> str:
        return "".join(self._chunks)


def _unique_decision_hook_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DecisionHookRequestError("request contains a duplicate JSON field")
        result[key] = value
    return result


def _read_decision_hook_request() -> tuple[str, list[str]]:
    if sys.stdin.isatty():
        raise DecisionHookRequestError(
            f"expected one {DECISION_HOOK_REQUEST_SCHEMA} JSON object on stdin"
        )
    binary_stream = getattr(sys.stdin, "buffer", None)
    if binary_stream is not None:
        raw_bytes = binary_stream.read(MAX_DECISION_HOOK_REQUEST_BYTES + 1)
    else:
        raw_text = sys.stdin.read(MAX_DECISION_HOOK_REQUEST_BYTES + 1)
        raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_DECISION_HOOK_REQUEST_BYTES:
        raise DecisionHookRequestError(
            f"stdin exceeds {MAX_DECISION_HOOK_REQUEST_BYTES} UTF-8 bytes"
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecisionHookRequestError("stdin must be valid UTF-8 JSON") from exc
    if not raw_text.strip():
        raise DecisionHookRequestError("stdin must contain one JSON object")
    try:
        request = json.loads(raw_text, object_pairs_hook=_unique_decision_hook_object)
    except DecisionHookRequestError:
        raise
    except (json.JSONDecodeError, ValueError, OverflowError, RecursionError) as exc:
        raise DecisionHookRequestError("stdin must contain one valid JSON object") from exc
    if not isinstance(request, dict):
        raise DecisionHookRequestError("request must be a JSON object")
    allowed_fields = {"schema", "boundary", "paths"}
    unknown_fields = sorted(set(request) - allowed_fields)
    if unknown_fields:
        raise DecisionHookRequestError(
            f"request contains {len(unknown_fields)} unknown JSON field(s)"
        )
    if request.get("schema") != DECISION_HOOK_REQUEST_SCHEMA:
        raise DecisionHookRequestError(f"schema must be {DECISION_HOOK_REQUEST_SCHEMA!r}")
    boundary = request.get("boundary")
    if boundary not in DECISION_HOOK_BOUNDARIES:
        raise DecisionHookRequestError("boundary must be 'edit' or 'write'")
    paths = request.get("paths")
    if not isinstance(paths, list) or not paths:
        raise DecisionHookRequestError("paths must be a non-empty JSON string array")
    if not all(isinstance(path, str) for path in paths):
        raise DecisionHookRequestError("paths must be a non-empty JSON string array")
    return str(boundary), paths


def _emit_decision_context(
    args: argparse.Namespace,
    *,
    candidate_paths: list[str],
    boundary: str,
    include_proposed: bool,
    include_diagnostics: bool,
    json_output: bool,
    digest_output: bool = False,
) -> int:
    candidate_paths = list(normalize_candidate_paths(candidate_paths))
    if getattr(args, "contract_documents_v1", False) and not json_output:
        print("agent-q: --contract-documents-v1 requires --json", file=sys.stderr)
        return 2
    args._decision_context_boundary = boundary
    args._decision_context_paths = candidate_paths
    config = load_config()
    with open_read_model(config) as snapshot:
        result = build_decision_context(
            config,
            snapshot,
            candidate_paths,
            boundary=boundary,
            include_proposed=include_proposed,
            include_diagnostics=include_diagnostics,
            contract_documents_v1=getattr(args, "contract_documents_v1", False),
        )
        decisions = result["decisions"]
        if json_output:
            rendered, complete = render_bounded_decision_context_json(
                result,
                max_bytes=MAX_DECISION_CONTEXT_JSON_BYTES,
            )
            print(rendered)
            return 0 if complete else 3
        if digest_output:
            try:
                print(render_decision_digest(result))
            except DecisionDigestOverflow as exc:
                print(f"agent-q: decision context incomplete: {exc}", file=sys.stderr)
                return 3
            return 0 if result.get("complete") is True else 3
        if result.get("complete") is not True:
            diagnostic = next(iter(result.get("diagnostics") or []), "context is incomplete")
            print(
                f"agent-q: decision context incomplete: {diagnostic}; use --json or "
                "narrow the path set",
                file=sys.stderr,
            )
            return 3
        if not decisions:
            print("No applicable decisions.")
            return 0
        writer = _BoundedDecisionContextText(MAX_DECISION_CONTEXT_TEXT_BYTES)
        try:
            for decision_index, decision in enumerate(decisions):
                if decision_index:
                    writer.append("\n")
                writer.append(
                    f"{_decision_text_cell(decision['id'])}\t{decision['status']}\t"
                    f"{decision['effective_enforcement']}\t"
                )
                for match_index, match in enumerate(decision["matches"]):
                    if match_index:
                        writer.append(", ")
                    if match["path"] is None:
                        writer.append("<repository>")
                    elif match["pattern"] is None:
                        writer.append(_decision_text_cell(match["path"]))
                    else:
                        writer.append(
                            f"{_decision_text_cell(match['path'])} "
                            f"({_decision_text_cell(match['pattern'])})"
                        )
                writer.append(f"\t{_decision_text_cell(decision['title'])}")
        except _DecisionContextTextOverflow:
            print(
                "agent-q: decision context incomplete: applicable decisions exceed the text "
                "output bound; use --json or narrow the path set",
                file=sys.stderr,
            )
            return 3
        print(writer.render())
        for warning in snapshot.warnings:
            print(f"warning: {warning}", file=sys.stderr)
    return 0


def cmd_decisions_bundle(args: argparse.Namespace) -> int:
    from agent_mesh.core.governing_bundle import (
        compose_governing_bundle, render_governing_bundle, unavailable_bundle,
    )

    if bool(args.review_decision) != bool(args.review_revision_sha256):
        print("agent-q decisions bundle: review decision and revision are required together", file=sys.stderr)
        return 2
    result = unavailable_bundle("repository_mismatch")
    try:
        root = Path(args.repo)
        if root.is_absolute() and str(root.resolve()) == args.repo:
            config = load_config(root)
            if config.project_root == root and args.store_id and config.store_id == args.store_id:
                with open_read_model(
                    config, max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
                    max_events=MAX_DECISION_QUERY_EVENTS,
                    deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
                ) as snapshot:
                    result = compose_governing_bundle(
                        config, snapshot, args.path, message_ref=args.message_ref,
                        review_subject=(args.review_decision, args.review_revision_sha256)
                        if args.review_decision else None, include_text=args.include_text,
                    )
    except (ConfigError, ReadModelUnavailable, OSError):
        result = unavailable_bundle("context_unavailable")
    except ValueError:
        print("agent-q decisions bundle: invalid explicit selector", file=sys.stderr)
        return 2
    rendered, complete = render_governing_bundle(result)
    print(rendered)
    return 0 if complete else 3


def cmd_decisions_contract_text(args: argparse.Namespace) -> int:
    def emit(result):
        result["limits"]["snapshot"] = {
            "source_bytes": MAX_DECISION_QUERY_SOURCE_BYTES,
            "events": MAX_DECISION_QUERY_EVENTS,
            "seconds": MAX_DECISION_QUERY_SECONDS,
        }
        rendered, complete = render_contract_text_json(result)
        print(rendered)
        return 0 if complete else 3

    try:
        request = contract_text_request(
            decision_id=args.decision, decision_revision_sha256=args.decision_revision_sha256,
            path=args.path, sha256=args.sha256, max_bytes=args.max_bytes,
        )
    except ValueError:
        print("agent-q decisions contract-text: invalid exact selector", file=sys.stderr)
        return 2
    result = unavailable_contract_text(request, status="unsafe", reason="repository_mismatch")
    try:
        root = Path(args.repo)
        # No cwd, ancestor, symlink spelling, or registry fallback is permitted.
        if not root.is_absolute() or str(root.resolve()) != args.repo:
            return emit(result)
        config = load_config(root)
        if config.project_root != root:
            pass
        elif not args.store_id or config.store_id != args.store_id:
            result["document"]["reason"] = "store_mismatch"
        else:
            with open_read_model(
                config, max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
                max_events=MAX_DECISION_QUERY_EVENTS,
                deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
            ) as snapshot:
                result = retrieve_contract_text(
                    snapshot.conn, project_root=root, request=request,
                    repository={"root": str(root), "store_id": config.store_id,
                                "project_key": config.project_key,
                                "event_seq": snapshot.event_seq,
                                "source_log_sha256": snapshot.source_log_sha256},
                )
    except (ConfigError, ReadModelUnavailable, OSError, ValueError):
        result = unavailable_contract_text(request, status="unreadable", reason="context_unavailable")
    return emit(result)


def cmd_decisions_preflight(args: argparse.Namespace) -> int:
    if not args.path and not args.include_proposed:
        print(
            "agent-q decisions preflight: at least one --path is required; "
            "no task paths were evaluated",
            file=sys.stderr,
        )
        return 2
    return _emit_decision_context(
        args,
        candidate_paths=list(args.path),
        boundary="task",
        include_proposed=bool(args.include_proposed),
        include_diagnostics=bool(args.diagnostics),
        json_output=bool(args.json),
        digest_output=bool(args.digest),
    )


def cmd_decisions_rules(args: argparse.Namespace) -> int:
    """Emit the provider-neutral structured invariant projection."""

    config = load_config()
    try:
        validate_invariant_projection_limits(
            max_items=args.max_items,
            max_bytes=args.max_bytes,
        )
        selector = normalize_invariant_selector(
            paths=args.path or (),
            decision=args.decision or "",
            work=args.work or "",
            lane=args.lane or "",
            include_proposed=bool(args.include_proposed),
        )
    except DecisionInvariantError as exc:
        print(f"agent-q decisions rules: {exc}", file=sys.stderr)
        return 2
    prior = None
    if args.changed_since is not None:
        try:
            prior = json.loads(args.changed_since.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            print(f"agent-q decisions rules: invalid changed-since cursor: {exc}", file=sys.stderr)
            return 2
    try:
        with open_read_model(
            config,
            max_bytes=MAX_DECISION_QUERY_SOURCE_BYTES,
            max_events=MAX_DECISION_QUERY_EVENTS,
            deadline_monotonic=time.monotonic() + MAX_DECISION_QUERY_SECONDS,
        ) as snapshot:
            envelope = build_invariant_projection(
                config,
                snapshot,
                paths=args.path or (),
                decision=args.decision or "",
                work=args.work or "",
                lane=args.lane or "",
                include_proposed=bool(args.include_proposed),
                changed_since=prior,
                max_items=args.max_items,
                max_bytes=args.max_bytes,
            )
    except ReadModelUnavailable as exc:
        envelope = build_unavailable_invariant_projection(
            config,
            selector=selector,
            diagnostic=str(exc),
        )
    except DecisionInvariantError as exc:
        print(f"agent-q decisions rules: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(envelope, sort_keys=True)
    if args.json:
        print(rendered)
    elif envelope.get("complete") is True:
        items = list(envelope.get("items", []))
        if not items:
            print("No current structured rules.")
        for item in items:
            logical = item["logical_identity"]
            proposed = " [PROPOSED, NON-ENFORCING]" if item["status"] == "proposed" else ""
            print(
                f"{logical['decision_human_id']}:{logical['invariant_id']}\t"
                f"{item['tier']}\t{item['effective_enforcement']}{proposed}\t{item['rule']}"
            )
    else:
        print(rendered)
    return 0 if envelope.get("complete") is True else 3


def cmd_decisions_hook(args: argparse.Namespace) -> int:
    boundary, paths = _read_decision_hook_request()
    return _emit_decision_context(
        args,
        candidate_paths=paths,
        boundary=boundary,
        include_proposed=False,
        include_diagnostics=False,
        json_output=True,
    )


def cmd_decisions_verify(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config)
    _rebuild_all_locked(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        dec_ulid = resolve_decision(conn, args.identifier)
        if dec_ulid is None:
            print(f"agent-q decisions verify: not found: {args.identifier}", file=sys.stderr)
            return 1
        decision = conn.execute(
            "SELECT human_id, status FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        rows = conn.execute(
            "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
            "runtime_cost, drift_risk, last_verified_utc "
            "FROM decision_verifications WHERE dec_ulid=? "
            "ORDER BY command",
            (dec_ulid,),
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        print("no verification commands")
        return 0
    status = str(decision["status"] if decision is not None else "")
    if status not in VERIFICATION_EXECUTABLE_STATUSES:
        print(
            "agent-q decisions verify: refused: verification definitions are executable only "
            f"after direct human acceptance; {args.identifier} is {status or 'unknown'}",
            file=sys.stderr,
        )
        return 2

    prepared: list[tuple[Any, dict[str, Any], list[str]]] = []
    for row in rows:
        definition = decision_verification_from_projection(row)
        if definition["execution_mode"] == VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1:
            prepared.append((row, definition, list(definition["argv"])))
            continue
        argv_value = _projected_verification_argv(row)
        if argv_value is None:
            print(
                "agent-q decisions verify: refused legacy shell-dependent definition: "
                f"{row['command']!r}. Amend {decision['human_id']} to invoke a reviewed "
                "repository script or executable as argv, then obtain fresh human acceptance.",
                file=sys.stderr,
            )
            return 2
        prepared.append((row, definition, argv_value))

    failed = 0
    for row, definition, argv in prepared:
        if definition["execution_mode"] == VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1:
            safe_outcome, refusal = _run_safe_decision_verification(
                config,
                dec_ulid=dec_ulid,
                actor=actor,
                definition=definition,
                last_verified_utc=row["last_verified_utc"],
            )
            if refusal is not None:
                print(f"agent-q decisions verify: refused: {refusal}", file=sys.stderr)
                return 2
            if safe_outcome == "pass":
                print(f"pass: {row['command']}")
                continue
            failed += 1
            print(f"fail: {row['command']} ({safe_outcome})", file=sys.stderr)
            continue
        process, exit_code, actual_signal, refusal = _start_decision_verification(
            config,
            dec_ulid=dec_ulid,
            command=str(row["command"]),
            execution_mode=str(row["execution_mode"]),
            argv=argv,
        )
        if refusal is not None:
            print(f"agent-q decisions verify: refused: {refusal}", file=sys.stderr)
            return 2
        if process is not None:
            process.communicate()
            exit_code = process.returncode
            actual_signal = f"exit {exit_code}"
        assert exit_code is not None
        assert actual_signal is not None
        outcome = "pass" if exit_code == 0 else "fail"
        outcome_event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="decision_verification_recorded",
            entity_id=dec_ulid,
            thread_id=dec_ulid,
            payload={
                "decision_id": dec_ulid,
                "command": row["command"],
                "execution_mode": str(row["execution_mode"]),
                "argv": argv,
                "expected_signal": row["expected_signal"],
                "actual_signal": actual_signal,
                "outcome": outcome,
                "exit_code": exit_code,
                "last_verified_utc_before": row["last_verified_utc"],
            },
        )
        append_event(config.events_path, outcome_event, lock_acquired=False)
        if outcome == "pass":
            print(f"pass: {row['command']}")
            continue
        failed += 1
        print(f"fail: {row['command']} ({actual_signal})", file=sys.stderr)
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="decision_drift_detected",
            entity_id=dec_ulid,
            thread_id=dec_ulid,
            payload={
                "decision_id": dec_ulid,
                "command": row["command"],
                "execution_mode": str(row["execution_mode"]),
                "argv": argv,
                "expected_signal": row["expected_signal"],
                "actual_signal": actual_signal,
                "last_verified_utc_before": row["last_verified_utc"],
            },
        )
        append_event(config.events_path, event, lock_acquired=False)
    return 1 if failed else 0


def _projected_verification_argv(row: Any) -> list[str] | None:
    mode = str(row["execution_mode"] or "")
    try:
        argv_value = json.loads(str(row["argv_json"])) if row["argv_json"] else None
    except (TypeError, ValueError):
        return None
    if (
        mode not in {VERIFICATION_EXECUTION_MODE_ARGV, VERIFICATION_EXECUTION_MODE_LEGACY_ARGV}
        or not isinstance(argv_value, list)
        or not argv_value
        or any(not isinstance(part, str) or not part or "\x00" in part for part in argv_value)
    ):
        return None
    return argv_value


def _safe_verification_environment(definition: dict[str, Any]) -> dict[str, str]:
    environment = {
        name: os.environ[name]
        for name in definition["environment_allowlist"]
        if name in os.environ
    }
    for name in tuple(environment):
        upper = name.upper()
        if name in RESERVED_INSTANCE_ENV_VARS or any(
            marker in upper
            for marker in ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
        ):
            environment.pop(name, None)
    return environment


def _capture_safe_verification_state(
    config: AgentMeshConfig,
    *,
    dec_ulid: str,
    definition: dict[str, Any],
) -> tuple[dict[str, Any], Path, Path, dict[str, str], str]:
    """Capture one complete authorization and subject binding under the mesh lock."""

    recover(config.events_path, config.agent_dir)
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        decision = conn.execute(
            "SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)
        ).fetchone()
        current_row = conn.execute(
            "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
            "runtime_cost, drift_risk, last_verified_utc "
            "FROM decision_verifications WHERE dec_ulid=? AND command=?",
            (dec_ulid, definition["command"]),
        ).fetchone()
        if decision is None or str(decision["status"]) not in VERIFICATION_EXECUTABLE_STATUSES:
            status = str(decision["status"] if decision is not None else "unknown")
            raise DecisionInvariantError(
                f"decision is no longer human-approved ({status})"
            )
        if current_row is None:
            raise DecisionInvariantError("verification definition changed before execution")
        current_definition = decision_verification_from_projection(current_row)
        if canonical_json(current_definition) != canonical_json(definition):
            raise DecisionInvariantError("verification definition changed before execution")
        decision_revision = decision_revision_sha_from_projection(conn, decision)
        applicability_scope = str(decision["applicability_scope"] or "")
        patterns = decision_globs_from_projection(conn, dec_ulid)
        human_id = str(decision["human_id"])
        last_verified_utc = current_row["last_verified_utc"]
    finally:
        conn.close()

    with open_read_model(config) as snapshot:
        projection = build_invariant_projection(
            config,
            snapshot,
            decision=human_id,
        )
    if projection.get("complete") is not True:
        raise DecisionInvariantError("structured invariant context is incomplete")
    definition_sha = verification_definition_sha256(definition)
    pinned_items = [
        item
        for item in projection["items"]
        if any(
            pin.get("kind") == "verification_definition"
            and pin.get("definition_sha256") == definition_sha
            for pin in item.get("pinned_by", [])
        )
    ]
    if not pinned_items:
        raise DecisionInvariantError(
            "safe verification definition is not pinned by an applicable in-force invariant"
        )
    _normalized, executable_path, cwd, executable_sha = (
        resolve_safe_verification_definition(config.project_root, definition)
    )
    worktree_subject = resolve_current_change_set_subject(
        config.project_root, mode="worktree"
    )
    subject = resolve_current_change_set_subject(
        config.project_root,
        mode="worktree",
        applicability_scope=applicability_scope,
        affected_code_globs=patterns["affected"],
        exemptions=patterns["exempt"],
        generated_artifact_paths=patterns["generated"],
    )
    cursor = projection["freshness"]["cursor"]
    state = {
        "store_id": config.store_id,
        "source_log_sha256": cursor["source_log_sha256"],
        "tail_event_sha256": cursor["tail_event_sha256"],
        "event_seq": cursor["event_seq"],
        "decision_revision_sha256": decision_revision,
        "verification_definition_sha256": definition_sha,
        "invariant_item_sha256": sorted(item["item_sha256"] for item in pinned_items),
        "change_set_subject_digest": subject["digest"],
        "executable_sha256": executable_sha,
        "last_verified_utc": last_verified_utc,
    }
    # Whole-worktree mutation safety is independent of the persisted scoped evidence.
    return (
        state,
        executable_path,
        cwd,
        _safe_verification_environment(definition),
        worktree_subject["digest"],
    )


def _run_safe_decision_verification(
    config: AgentMeshConfig,
    *,
    dec_ulid: str,
    actor: str,
    definition: dict[str, Any],
    last_verified_utc: Any,
) -> tuple[str, str | None]:
    before_lock = acquire(config.agent_dir / ".mail-lock")
    try:
        before, executable, cwd, environment, worktree_before = _capture_safe_verification_state(
            config,
            dec_ulid=dec_ulid,
            definition=definition,
        )
    except (
        DecisionInvariantError,
        DecisionVerificationError,
        AssuranceResolutionError,
        GitChangeUnavailable,
    ) as exc:
        return "", str(exc)
    finally:
        before_lock.release()

    argv = [str(executable), *list(definition["argv"])[1:]]
    result = run_bounded_process(
        argv,
        cwd=cwd,
        environment=environment,
        stdin=b"",
        timeout_seconds=float(definition["timeout_seconds"]),
        stdout_limit=int(definition["output_ceiling_bytes"]),
        stderr_limit=int(definition["output_ceiling_bytes"]),
    )
    total_output = len(result.stdout) + len(result.stderr)
    if result.status == "completed" and total_output > int(
        definition["output_ceiling_bytes"]
    ):
        actual_signal = "output_too_large"
        outcome = "fail"
        exit_code = result.returncode
    elif result.status != "completed":
        actual_signal = result.status
        outcome = "fail"
        exit_code = result.returncode
    else:
        exit_code = result.returncode
        actual_signal = f"exit {exit_code}"
        outcome = (
            "pass" if exit_code in set(definition["expected_exit_codes"]) else "fail"
        )

    after_lock = acquire(config.agent_dir / ".mail-lock")
    last_event_seq: int | None = None
    try:
        try:
            after, _executable, _cwd, _environment, worktree_after = (
                _capture_safe_verification_state(
                    config,
                    dec_ulid=dec_ulid,
                    definition=definition,
                )
            )
        except (
            DecisionInvariantError,
            DecisionVerificationError,
            AssuranceResolutionError,
            GitChangeUnavailable,
        ) as exc:
            return "", f"verification state could not be revalidated: {exc}"
        if before != after or worktree_before != worktree_after:
            return "", "canonical, executable, or change-set state changed during verification"
        binding = {
            key: value for key, value in before.items() if key != "last_verified_utc"
        }
        verification_event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="decision_verification_recorded",
            entity_id=dec_ulid,
            thread_id=dec_ulid,
            payload={
                "decision_id": dec_ulid,
                "schema": "agent-mesh.decision-verification-result.v1",
                "command": definition["command"],
                "execution_mode": definition["execution_mode"],
                "argv": definition["argv"],
                "expected_signal": definition["expected_signal"],
                "actual_signal": actual_signal,
                "outcome": outcome,
                "exit_code": exit_code,
                "output_bytes": total_output,
                "binding": binding,
                "last_verified_utc_before": last_verified_utc,
            },
        )
        append_result = append_event(
            config.events_path, verification_event, lock_acquired=True
        )
        last_event_seq = append_result.event.event_seq
        if outcome == "fail":
            drift_event = Event(
                event_id=generate_event_id(),
                actor=actor,
                kind="decision_drift_detected",
                entity_id=dec_ulid,
                thread_id=dec_ulid,
                payload={
                    "decision_id": dec_ulid,
                    "command": definition["command"],
                    "execution_mode": definition["execution_mode"],
                    "argv": definition["argv"],
                    "expected_signal": definition["expected_signal"],
                    "actual_signal": actual_signal,
                    "binding": binding,
                    "last_verified_utc_before": last_verified_utc,
                },
            )
            drift_result = append_event(
                config.events_path, drift_event, lock_acquired=True
            )
            last_event_seq = drift_result.event.event_seq
    finally:
        after_lock.release(last_event_seq=last_event_seq)
    return ("pass" if outcome == "pass" else actual_signal), None


def _start_decision_verification(
    config: AgentMeshConfig,
    *,
    dec_ulid: str,
    command: str,
    execution_mode: str,
    argv: list[str],
) -> tuple[subprocess.Popen[str] | None, int | None, str | None, str | None]:
    """Revalidate authorization and spawn while the append lock prevents a revision race."""

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            decision = conn.execute(
                "SELECT human_id, status FROM decisions WHERE dec_ulid=?", (dec_ulid,)
            ).fetchone()
            current = conn.execute(
                "SELECT command, execution_mode, argv_json FROM decision_verifications "
                "WHERE dec_ulid=? AND command=?",
                (dec_ulid, command),
            ).fetchone()
        finally:
            conn.close()
        if decision is None or str(decision["status"]) not in VERIFICATION_EXECUTABLE_STATUSES:
            status = str(decision["status"] if decision is not None else "unknown")
            return None, None, None, f"decision is no longer human-approved ({status})"
        if (
            current is None
            or str(current["execution_mode"]) != execution_mode
            or _projected_verification_argv(current) != argv
        ):
            return None, None, None, "verification definition changed before execution"
        try:
            environment = dict(os.environ)
            for variable in RESERVED_INSTANCE_ENV_VARS:
                environment.pop(variable, None)
            process = subprocess.Popen(
                argv,
                cwd=config.project_root,
                env=environment,
                shell=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError:
            return None, 127, "exec error: executable not found", None
        except PermissionError:
            return None, 126, "exec error: executable not permitted", None
        return process, None, None, None
    finally:
        lock_handle.release()


def _decision_human_id(conn, dec_ulid: str | None) -> str:
    if not dec_ulid:
        return ""
    row = conn.execute("SELECT human_id FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
    return str(row["human_id"]) if row else "[unresolved decision]"


def cmd_dispatches_preflight(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config):
        profile = config.runtime_profile_for_target(args.target, profile_name=args.profile)
        result = preflight_runtime_profile(profile, project_root=config.project_root)
        _print_runtime_preflight(result)
    return 0 if result.passed else 1


def cmd_drivers_check(args: argparse.Namespace) -> int:
    config = load_config()
    profile = config.runtime_profile_for_target(args.target, profile_name=args.profile)
    result = preflight_runtime_profile(profile, project_root=config.project_root)
    _print_runtime_preflight(result)
    return 0 if result.passed else 1


def _print_runtime_preflight(result: RuntimePreflightResult) -> None:
    status = "PASS" if result.passed else "FAIL"
    print(f"runtime preflight {status}\tprofile={result.profile_name}\ttarget={result.target}")
    for check in result.checks:
        check_status = (
            "PASS" if check.passed else ("FAIL" if check.evaluated else "UNVERIFIED")
        )
        print(f"{check_status}\t{check.name}\t{check.detail}")


def _dispatch_preflight_guidance(target: str, profile: str) -> str:
    return (
        "next: agent-q dispatches preflight "
        f"--target {shlex.quote(target)} --profile {shlex.quote(profile)}"
    )


def _dispatch_attempt_guidance(run_id: str) -> tuple[str, str, str]:
    identifier = shlex.quote(run_id)
    return (
        f"recover: agent-q recover --resolve-dispatch {identifier}",
        f"inspect: agent-q dispatches show {identifier}",
        f"log: agent-q dispatches log {identifier}",
    )


def _runtime_adapter_for(
    config,
    target: str,
    *,
    profile_name: str | None = None,
    registry: RuntimeAdapterRegistry | None = None,
) -> AgentRuntimeAdapter:
    profile = config.runtime_profile_for_target(target, profile_name=profile_name)
    result = preflight_runtime_profile(
        profile,
        project_root=config.project_root,
        registry=registry,
    )
    if not result.passed or result.binary_path is None:
        raise ConfigError(
            f"runtime preflight failed for profile {profile.name!r}: {result.failure_summary()}"
        )
    return _runtime_adapter_from_preflight(
        config,
        profile,
        result,
        registry=registry,
    )


def _runtime_adapter_from_preflight(
    config,
    profile,
    result: RuntimePreflightResult,
    *,
    registry: RuntimeAdapterRegistry | None = None,
) -> AgentRuntimeAdapter:
    if not result.passed or result.binary_path is None:
        raise ConfigError(
            f"runtime preflight failed for profile {profile.name!r}: {result.failure_summary()}"
        )
    drivers = (
        registry
        if registry is not None
        else runtime_registry_for_profile(
            profile,
            project_root=config.project_root,
            registry=built_in_runtime_registry(),
        )
    )
    driver = drivers.resolve(profile)
    return driver.factory(
        profile,
        binary_path=result.binary_path,
        context=RuntimeDriverContext(
            events_path=config.events_path,
            project_scope=config.store_id or config.project_key,
            observed_version=result.observed_version,
        ),
    )


def cmd_dispatches_cancel(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        rebuild_all(config)
        try:
            cancelled = cancel_managed_run(
                config,
                run_id=str(args.run),
                actor=actor,
                lock_acquired=True,
            )
        except ValueError as exc:
            if str(exc) != "DISPATCH_CANCEL_RUN_MISSING":
                raise
            print(
                f"agent-q dispatches cancel: run not found: {args.run}",
                file=sys.stderr,
            )
            return 1
        rebuild_all(config)
    finally:
        lock_handle.release()
    print(f"dispatch.v1 attempt={args.run}\tstatus={'cancelled' if cancelled else 'terminal'}")
    return 0 if cancelled else 1


def _record_retry_exhaustion_if_needed(
    config,
    *,
    policy_id: str,
    request_id: str,
    run_id: str,
    attempt_number: int,
    max_attempts: int,
    actor: str,
) -> bool:
    if attempt_number != max_attempts:
        return False
    if any(
        record.get("kind") == "dispatch_retry_exhausted" and record.get("entity_id") == policy_id
        for record in read_event_records(config.events_path)
    ):
        return False
    stamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    emit_retry_exhausted(
        events_path=config.events_path,
        policy_id=policy_id,
        run_id=run_id,
        thread_id=request_id,
        attempt_number=attempt_number,
        max_attempts=max_attempts,
        exhausted_utc=stamp,
        actor=actor,
        lock_acquired=True,
    )
    return True


def cmd_dispatches_run(args: argparse.Namespace) -> int:
    """Execute the high-level dispatch.v1 managed-launch flow."""

    if not args.live:
        print("agent-q dispatches run: --live is required", file=sys.stderr)
        return 2
    if not 1 <= args.max_attempts <= 8:
        print(
            "agent-q dispatches run: --max-attempts must be between 1 and 8",
            file=sys.stderr,
        )
        return 2
    if not 1 <= args.timeout_seconds <= 21_600:
        print(
            "agent-q dispatches run: --timeout-seconds must be between 1 and 21600",
            file=sys.stderr,
        )
        return 2
    if args.title and args.body is None:
        print(
            "agent-q dispatches run: --body is required when creating a REQ",
            file=sys.stderr,
        )
        return 2
    workstream = str(args.workstream or "").strip()
    if workstream and not args.title:
        print(
            "agent-q dispatches run: --workstream is supported only when creating a new REQ",
            file=sys.stderr,
        )
        return 2
    continue_response = str(args.continue_response or "").strip()
    if continue_response and not args.title:
        print(
            "agent-q dispatches run: --continue-response requires a new REQ title",
            file=sys.stderr,
        )
        return 2
    if continue_response and workstream:
        print(
            "agent-q dispatches run: a follow-up inherits its prior managed context; "
            "do not also pass --workstream",
            file=sys.stderr,
        )
        return 2
    if continue_response and any(
        (args.subject_decision, args.subject_artifact, args.subject_change_mode)
    ):
        print(
            "agent-q dispatches run: a follow-up review inherits its frozen exact "
            "subject; do not also pass subject options",
            file=sys.stderr,
        )
        return 2
    if len(workstream) > 128 or any(ord(character) < 32 for character in workstream):
        print(
            "agent-q dispatches run: --workstream must be one line with at most 128 characters",
            file=sys.stderr,
        )
        return 2
    if args.subject_change_base and not args.subject_change_mode:
        print(
            "agent-q dispatches run: --subject-change-base requires --subject-change-mode",
            file=sys.stderr,
        )
        return 2
    if bool(args.coverage_kind) != bool(args.coverage_key):
        print(
            "agent-q dispatches run: --coverage-kind and --coverage-key are required together",
            file=sys.stderr,
        )
        return 2
    if args.policy and any(
        (
            args.subject_decision,
            args.subject_artifact,
            args.subject_change_mode,
            args.coverage_kind,
            args.coverage_key,
        )
    ):
        print(
            "agent-q dispatches run: a retry reuses its frozen subject; do not pass subject options",
            file=sys.stderr,
        )
        return 2
    if (
        not args.policy
        and args.purpose == "review"
        and not continue_response
        and not any((args.subject_decision, args.subject_artifact, args.subject_change_mode))
    ):
        print(
            "agent-q dispatches run: review requires an exact --subject-decision, "
            "--subject-artifact, or --subject-change-mode",
            file=sys.stderr,
        )
        return 2

    config = load_config()
    if not args.policy and args.purpose == "review":
        if (
            config.review_assurance.enforcement == "blocking"
            and args.role not in config.review_assurance.reviewer_roles
        ):
            print(
                "agent-q dispatches run: selected review role is not in the blocking "
                "reviewer role allowlist",
                file=sys.stderr,
            )
            return 2
        if args.coverage_kind == "path":
            from agent_mesh.core.decision_glob import DecisionGlobError, compile_meshglob

            try:
                compile_meshglob(str(args.coverage_key))
            except DecisionGlobError as exc:
                print(
                    f"agent-q dispatches run: invalid path coverage meshglob: {exc}",
                    file=sys.stderr,
                )
                return 2
    actor = _authoring_actor(config, explicit_actor=args.actor)
    retry_policy_payload = None
    profile_name = args.profile
    if args.policy:
        retry_policy_payload = _dispatch_policy_event_payload(config.events_path, args.policy)
        if retry_policy_payload is None:
            print(
                f"agent-q dispatches run: frozen policy not found: {args.policy}",
                file=sys.stderr,
            )
            return 1
        target = retry_policy_payload.get("target")
        if not isinstance(target, dict) or str(target.get("participant") or "") != args.target:
            print(
                "agent-q dispatches run: retry target does not match the frozen policy",
                file=sys.stderr,
            )
            return 2
        profile_name = profile_name or str(target.get("runtime_profile") or "") or None
    profile = config.runtime_profile_for_target(
        args.target,
        profile_name=profile_name,
    )
    if (
        not args.policy
        and args.purpose == "review"
        and profile.permission_mode != "read-only"
        and not config.review_assurance.artifact_roots
    ):
        print(
            "agent-q dispatches run: a review profile that may write artifacts requires "
            "at least one configured artifact root",
            file=sys.stderr,
        )
        return 2
    if profile.governing_delivery != "off":
        raise ConfigError(
            "ROUTE_UNSUPPORTED: managed dispatch.v1 does not support required governing delivery"
        )
    preflight = preflight_runtime_profile(profile, project_root=config.project_root)
    if not preflight.passed or preflight.binary_path is None:
        _print_runtime_preflight(preflight)
        print(
            f"agent-q dispatches run: capability preflight failed: {preflight.failure_summary()}",
            file=sys.stderr,
        )
        print(_dispatch_preflight_guidance(args.target, profile.name), file=sys.stderr)
        return 1
    receipt_expiry = _parse_iso_utc(preflight.valid_until_utc)
    if receipt_expiry is None or receipt_expiry <= datetime.now(timezone.utc):
        print(
            "agent-q dispatches run: capability receipt is missing or expired",
            file=sys.stderr,
        )
        print(_dispatch_preflight_guidance(args.target, profile.name), file=sys.stderr)
        return 1
    frozen_assurance = (
        retry_policy_payload.get("assurance_policy")
        if isinstance(retry_policy_payload, dict)
        else None
    )
    blocking_review = (
        isinstance(frozen_assurance, dict) and frozen_assurance.get("enforcement") == "blocking"
    ) or (
        retry_policy_payload is None
        and args.purpose == "review"
        and config.review_assurance.enforcement == "blocking"
    )
    if blocking_review:
        if not preflight.blocking_eligible:
            _print_runtime_preflight(preflight)
            print(
                "agent-q dispatches run: blocking review requires host-verified "
                "effective-capability evidence",
                file=sys.stderr,
            )
            return 1
    runtime = _runtime_adapter_from_preflight(config, profile, preflight)
    receipt = preflight.capability_receipt(profile.required_capabilities)

    lock_slot: list[LockHandle | None] = [acquire(config.agent_dir / ".mail-lock")]
    try:
        rebuild_all(config)
        preflight_dispatch_registrar(config, registrar=actor)
        continuation: dict[str, str] | None = None
        continuation_packet: dict[str, Any] | None = None
        continuation_subject: dict[str, Any] | None = None
        if continue_response:
            continuation_conn = connect(config.db_path)
            try:
                initialize_schema(continuation_conn)
                response_row = resolve_message(continuation_conn, continue_response)
                if response_row is None or str(response_row["kind"]) != "response":
                    raise ConfigError(f"follow-up response not found: {continue_response}")
                prior_runs = continuation_conn.execute(
                    "SELECT policy_id, input_message_id, target_agent, runtime_profile, "
                    "session_key, session_key_source, session_uuid, wave "
                    "FROM dispatch_runs WHERE output_message_id=? AND status='completed' "
                    "ORDER BY event_seq DESC LIMIT 2",
                    (continue_response,),
                ).fetchall()
                if len(prior_runs) != 1:
                    raise ConfigError(
                        "--continue-response must identify the unique result of a completed "
                        "managed dispatch"
                    )
                prior_run = prior_runs[0]
                if str(prior_run["target_agent"] or "") != args.target:
                    raise ConfigError(
                        "follow-up target must match the agent that produced the prior response"
                    )
                if str(prior_run["runtime_profile"] or "") != profile.name:
                    raise ConfigError(
                        "follow-up runtime profile must match the prior managed dispatch"
                    )
                prior_request = resolve_message(
                    continuation_conn,
                    str(prior_run["input_message_id"] or ""),
                )
                if prior_request is None or str(prior_request["kind"]) != "request":
                    raise ConfigError("prior managed request is unavailable for follow-up")
                if args.purpose == "review":
                    prior_policy = continuation_conn.execute(
                        "SELECT purpose, subject_json FROM dispatch_policies WHERE policy_id=?",
                        (str(prior_run["policy_id"]),),
                    ).fetchone()
                    if (
                        prior_policy is None
                        or str(prior_policy["purpose"] or "") != "review"
                    ):
                        raise ConfigError(
                            "follow-up review requires a prior completed managed review"
                        )
                    inherited = json_loads(prior_policy["subject_json"], None)
                    if not isinstance(inherited, dict):
                        raise ConfigError("prior review subject is unavailable")
                    continuation_subject = _revalidate_inherited_review_subject(
                        config, continuation_conn, inherited
                    )
                continuation = {
                    "session_key": str(prior_run["session_key"] or ""),
                    "session_key_source": str(prior_run["session_key_source"] or ""),
                    "session_uuid": str(prior_run["session_uuid"] or ""),
                    "wave": str(prior_run["wave"] or ""),
                    "feature": str(prior_request["feature_id"] or ""),
                }
                if not all(
                    continuation[field]
                    for field in (
                        "session_key",
                        "session_key_source",
                        "session_uuid",
                        "wave",
                    )
                ):
                    raise ConfigError("prior managed context is incomplete and cannot be resumed")
                continuation_packet = build_message_packet(
                    continuation_conn,
                    response_row,
                    max_body_chars=8_000,
                    max_thread_body_chars=4_000,
                    max_thread_messages=6,
                )
            finally:
                continuation_conn.close()
        if retry_policy_payload is not None:
            if reconcile_expired_policy_attempt(
                config,
                policy_id=str(args.policy),
                actor=actor,
                lock_acquired=True,
            ):
                rebuild_all(config)
        prepared_subject = continuation_subject
        if prepared_subject is None and retry_policy_payload is None and any(
            (args.subject_decision, args.subject_artifact, args.subject_change_mode)
        ):
            subject_conn = connect(config.db_path)
            try:
                initialize_schema(subject_conn)
                prepared_subject = _dispatch_subject_from_args(config, subject_conn, args)
            finally:
                subject_conn.close()
        request_id = str(
            args.message
            or (
                retry_policy_payload.get("request_id")
                if isinstance(retry_policy_payload, dict)
                else ""
            )
            or ""
        )
        if not request_id:
            request_id = new_public_message_id("REQ", actor)
            append_event(
                config.events_path,
                Event(
                    event_id=generate_event_id(),
                    actor=actor,
                    kind="req_created",
                    entity_id=request_id,
                    thread_id=request_id,
                    payload={
                        "from": actor,
                        "to": [args.target],
                        "title": args.title,
                        "body": args.body,
                        "feature": continuation["feature"] if continuation else workstream,
                        "refs": [continue_response] if continue_response else [],
                        "response_mode": "single",
                    },
                ),
                lock_acquired=True,
            )

        request_event = _request_event_for_message(config.events_path, request_id)
        if request_event is None:
            print(
                f"agent-q dispatches run: request not found: {request_id}",
                file=sys.stderr,
            )
            return 1
        message = to_message(request_event, aliases=config.routing.aliases)
        if message.recipient_instances:
            print(
                "agent-q dispatches run: addressed running instances require the "
                "addressed_running_instance management level",
                file=sys.stderr,
            )
            return 1
        if args.target not in message.recipients:
            print(
                f"agent-q dispatches run: target {args.target} is not a recipient of {request_id}",
                file=sys.stderr,
            )
            return 1

        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = resolve_message(conn, request_id)
            if row is None or row["kind"] != "request":
                raise ConfigError(f"request not found after append: {request_id}")
            request_body = body_from_message_row(row)
            if retry_policy_payload is not None:
                projected = conn.execute(
                    "SELECT policy_digest FROM dispatch_policies WHERE policy_id=?",
                    (args.policy,),
                ).fetchone()
                if projected is None or str(projected["policy_digest"]) != str(
                    retry_policy_payload.get("policy_digest") or ""
                ):
                    raise ConfigError("frozen dispatch policy projection is unavailable")
                latest = conn.execute(
                    "SELECT run_id, attempt_number, status FROM dispatch_runs "
                    "WHERE policy_id=? ORDER BY attempt_number DESC, event_seq DESC LIMIT 1",
                    (args.policy,),
                ).fetchone()
                if latest is None:
                    raise ConfigError("retry requires a prior attempt")
                if str(latest["status"]) in {"planned", "started"}:
                    raise ConfigError("retry is blocked while the prior attempt is active")
                attempt_number = int(latest["attempt_number"] or 0) + 1
                maximum = int((retry_policy_payload.get("retry") or {}).get("max_attempts") or 0)
                if attempt_number > maximum:
                    _record_retry_exhaustion_if_needed(
                        config,
                        policy_id=str(args.policy),
                        request_id=request_id,
                        run_id=str(latest["run_id"]),
                        attempt_number=int(latest["attempt_number"] or 0),
                        max_attempts=maximum,
                        actor=actor,
                    )
                    raise ConfigError("frozen dispatch policy retry limit is exhausted")
                slot = retry_policy_payload.get("response_slot") or {}
                policy = DispatchPolicySnapshot(
                    policy_id=str(args.policy),
                    request_id=request_id,
                    response_slot_kind=str(slot.get("kind") or ""),
                    response_slot_key=str(slot.get("key") or ""),
                    payload=retry_policy_payload,
                )
                if retry_policy_payload.get("runtime_profile_revision") != runtime_profile_revision(
                    profile
                ):
                    raise ConfigError(
                        "current runtime profile does not match the frozen dispatch policy"
                    )
                previous_attempt_id = str(latest["run_id"])
            else:
                subject = prepared_subject
                assurance_policy = None
                if args.purpose == "review":
                    coverage = {"kind": "none", "key": ""}
                    if args.coverage_kind and args.coverage_key:
                        coverage = {
                            "kind": str(args.coverage_kind),
                            "key": str(args.coverage_key),
                        }
                    elif (
                        isinstance(subject, dict)
                        and subject.get("type") == "decision_revision"
                        and subject.get("stable_id") in config.review_assurance.covered_decisions
                    ):
                        coverage = {
                            "kind": "decision",
                            "key": str(subject["stable_id"]),
                        }
                    assurance_policy = {
                        "revision": "0" * 64,
                        "reviewer_roles": list(
                            config.review_assurance.reviewer_roles or (args.role,)
                        ),
                        "independence": config.review_assurance.independence,
                        "quorum": config.review_assurance.quorum,
                        "validity_seconds": config.review_assurance.validity_seconds,
                        "enforcement": config.review_assurance.enforcement,
                        "coverage": coverage,
                    }
                    assurance_policy["revision"] = assurance_policy_revision(assurance_policy)
                policy = build_dispatch_policy(
                    conn,
                    request_id=request_id,
                    profile=profile,
                    purpose=args.purpose,
                    role=args.role,
                    management_level="managed_launch",
                    artifact_contract=(
                        {
                            "root": config.review_assurance.artifact_roots[0],
                            "media_types": ["text/markdown"],
                            "max_bytes": 16 * 1024 * 1024,
                            "visibility": "project_private",
                            "creation_allowed": True,
                        }
                        if args.purpose == "review"
                        and profile.permission_mode != "read-only"
                        else {
                            "root": "",
                            "media_types": [],
                            "max_bytes": 0,
                            "visibility": "project_private",
                            "creation_allowed": False,
                        }
                        if args.purpose == "review"
                        else None
                    ),
                    provenance_requirements=(
                        "runtime_profile",
                        "instance",
                        "context",
                        "subject_binding",
                    ),
                    max_attempts=args.max_attempts,
                    subject=subject,
                    assurance_policy=assurance_policy,
                )
                attempt_number = 1
                previous_attempt_id = ""
        finally:
            conn.close()

        if retry_policy_payload is None:
            append_dispatch_policy(
                config.events_path,
                policy,
                actor=actor,
                lock_acquired=True,
            )
        host = _CliDispatchHost(config, args.target, profile_name=profile.name)
        base_plan = plan_for(message, args.target, host, grounding={"complete": True})
        if continuation is not None:
            base_plan = replace(
                base_plan,
                session_key=continuation["session_key"],
                session_key_source=continuation["session_key_source"],
                session_uuid=continuation["session_uuid"],
                wave=continuation["wave"],
            )
        plan = replace(
            base_plan,
            run_mode="live",
            status="planned",
            policy_id=policy.policy_id,
            policy_digest=policy.digest,
            attempt_number=attempt_number,
            previous_attempt_id=previous_attempt_id,
            management_level="managed_launch",
            runtime_profile=profile.name,
            effective_capability_evidence_digest=str(receipt["receipt_digest"]),
            capability_receipt=receipt,
        )
        prompt = _launch_prompt(
            message,
            request_body,
            continuation_packet=continuation_packet,
        )
        if policy.payload.get("purpose") == "review":
            policy_subject = policy.payload.get("subject")
            if not isinstance(policy_subject, dict):
                raise ConfigError("review dispatch policy has no exact subject")
            replacement_response_id = ""
            if retry_policy_payload is not None:
                replacement_conn = connect(config.db_path)
                try:
                    flagged = replacement_conn.execute(
                        "SELECT a.originating_response_id FROM review_assurances a "
                        "JOIN review_assurance_lifecycle l ON l.assurance_id=a.assurance_id "
                        "WHERE a.policy_id=? AND l.lifecycle_version=("
                        "SELECT MAX(l2.lifecycle_version) FROM review_assurance_lifecycle l2 "
                        "WHERE l2.assurance_id=a.assurance_id) AND l.state='flagged' "
                        "ORDER BY a.event_seq",
                        (policy.policy_id,),
                    ).fetchall()
                finally:
                    replacement_conn.close()
                if len(flagged) > 1:
                    raise ConfigError(
                        "multiple flagged assurances are bound to this policy; "
                        "select a policy with one exact replacement lineage"
                    )
                if flagged:
                    replacement_response_id = str(flagged[0]["originating_response_id"] or "")
            prompt += "\n\n" + review_response_instructions(
                policy_id=policy.policy_id,
                policy_digest=policy.digest,
                subject_digest=str(policy_subject.get("digest") or ""),
                replaces_response_id=replacement_response_id,
                artifact_creation_allowed=bool(
                    (policy.payload.get("artifact_contract") or {}).get(
                        "creation_allowed", False
                    )
                ),
            )

        def revalidate() -> tuple[bool, str]:
            if receipt_expiry is None or receipt_expiry <= datetime.now(timezone.utc):
                return False, "RuntimeConfiguration"
            current = preflight_runtime_profile(profile, project_root=config.project_root)
            if not current.passed or current.binary_path is None:
                return False, "ParentDenial"
            if (
                current.profile_digest != preflight.profile_digest
                or current.drift_inputs_digest != preflight.drift_inputs_digest
            ):
                return False, "RuntimeConfiguration"
            if blocking_review and not current.blocking_eligible:
                return False, "ParentDenial"
            return True, ""

        def release_dispatch_lock_for_launch() -> None:
            handle = lock_slot[0]
            if handle is None:
                raise RuntimeError("dispatch canonical lock is not held")
            handle.release()
            lock_slot[0] = None

        def reacquire_dispatch_lock_after_launch() -> LockHandle:
            if lock_slot[0] is not None:
                raise RuntimeError("dispatch canonical lock is already held")
            handle = acquire(config.agent_dir / ".mail-lock")
            lock_slot[0] = handle
            return handle

        authoritative_receipt, capability_append_receipt = (
            preflight.mint_capability_append_authority(
                events_path=config.events_path,
                required_capabilities=profile.required_capabilities,
            )
        )
        if authoritative_receipt != receipt:
            raise ConfigError("runtime capability receipt changed before append authority mint")
        try:
            result = execute_launch_plan(
                plan,
                events_path=config.events_path,
                runtime_adapter=runtime,
                launcher=AgentProcessLauncher(),
                project_root=config.project_root,
                prompt=prompt,
                timeout_seconds=args.timeout_seconds,
                lock_acquired=True,
                post_response=True,
                actor=actor,
                prelaunch_revalidate=revalidate,
                release_lock_for_launch=release_dispatch_lock_for_launch,
                reacquire_lock_after_launch=reacquire_dispatch_lock_after_launch,
                capability_append_receipt=capability_append_receipt,
                lock_handle=lock_slot[0],
            )
        except DispatchLockReacquireError:
            print(
                "agent-q dispatches run: canonical lock reacquire failed; "
                "the active attempt was left for bounded reconciliation",
                file=sys.stderr,
            )
            for guidance in _dispatch_attempt_guidance(plan.run_id):
                print(guidance, file=sys.stderr)
            return 1
        except CodexAppServerError as exc:
            rebuild_all(config)
            print(
                "agent-q dispatches run: provider preparation failed: "
                f"{exc}; policy={policy.policy_id}; repair the runtime, then retry "
                "this frozen policy",
                file=sys.stderr,
            )
            print(
                "retry: agent-q dispatches run --live "
                f"--target {shlex.quote(args.target)} --profile {shlex.quote(profile.name)} "
                f"--policy {shlex.quote(policy.policy_id)}",
                file=sys.stderr,
            )
            return 1
        finally:
            preflight.discard_capability_append_authority(capability_append_receipt)
        rebuild_all(config)
        if result.status == "completed" and policy.payload.get("purpose") == "review":
            _derive_review_assurance(
                config,
                policy_id=policy.policy_id,
                actor=actor,
                lock_acquired=True,
            )
            rebuild_all(config)
        if result.status != "observation_pending":
            maximum = int((policy.payload.get("retry") or {}).get("max_attempts") or 0)
            if _record_retry_exhaustion_if_needed(
                config,
                policy_id=policy.policy_id,
                request_id=request_id,
                run_id=plan.run_id,
                attempt_number=attempt_number,
                max_attempts=maximum,
                actor=actor,
            ):
                rebuild_all(config)
    finally:
        if lock_slot[0] is not None:
            lock_slot[0].release()

    terminal, candidate_status, candidate_reason = _dispatch_terminal(result, post_response=True)
    print(
        f"dispatch.v1 policy={policy.policy_id}\tattempt={plan.run_id}\t"
        f"request={request_id}\tstatus={terminal}\t"
        f"response_candidate={candidate_status}:{candidate_reason}"
    )
    if terminal != "completed":
        for guidance in _dispatch_attempt_guidance(plan.run_id)[1:]:
            print(guidance, file=sys.stderr)
    return 0 if terminal == "completed" else 1


def _dispatch_subject_from_args(config, conn, args):
    if args.subject_decision:
        return resolve_decision_subject(conn, args.subject_decision)
    if args.subject_artifact:
        return resolve_artifact_subject(config, args.subject_artifact)
    if args.subject_change_mode:
        return resolve_current_change_set_subject(
            config.project_root,
            mode=args.subject_change_mode,
            base=args.subject_change_base,
        )
    return None


def _revalidate_inherited_review_subject(
    config: AgentMeshConfig, conn: sqlite3.Connection, inherited: dict[str, Any]
) -> dict[str, Any]:
    subject_type = str(inherited.get("type") or "")
    if subject_type == "decision_revision":
        current = resolve_decision_subject(conn, str(inherited.get("stable_id") or ""))
    elif subject_type == "artifact":
        current = resolve_artifact_subject(config, str(inherited.get("stable_id") or ""))
    elif subject_type == "change_set":
        resolution = inherited.get("resolution")
        if not isinstance(resolution, dict):
            raise ConfigError("prior review change-set resolution is unavailable")
        mode = str(resolution.get("mode") or "")
        if mode not in {"worktree", "staged", "pr", "full"}:
            raise ConfigError("prior review change-set mode is invalid")
        base = str(resolution.get("base") or "") or None
        current = resolve_current_change_set_subject(
            config.project_root,
            mode=cast(GitChangeMode, mode),
            base=base,
        )
    else:
        raise ConfigError("prior review subject type is unsupported")
    if current != inherited:
        raise ConfigError(
            "prior review subject is stale; create a new review with an explicit current subject"
        )
    return current


def _dispatch_policy_event_payload(events_path: Path, policy_id: str) -> dict | None:
    for record in read_event_records(events_path):
        if record.get("kind") == "dispatch_policy_frozen" and record.get("entity_id") == policy_id:
            payload = record.get("payload")
            return dict(payload) if isinstance(payload, dict) else None
    return None


def cmd_dispatches_assure(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        rebuild_all(config)
        payload = _derive_review_assurance(
            config,
            policy_id=args.policy,
            actor=actor,
            lock_acquired=True,
        )
        rebuild_all(config)
    finally:
        lock_handle.release()
    print(
        f"review.v1 assurance={payload['assurance_id']}\tpolicy={args.policy}\t"
        f"attempt={payload['attempt_id']}\tdisposition={payload['disposition']}"
    )
    return 0


def cmd_dispatches_assurance(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        result = assurance_lifecycle_for_response(snapshot.conn, args.response)
    if result is None:
        print(
            f"agent-q dispatches assurance: response not found: {args.response}",
            file=sys.stderr,
        )
        return 1
    public = {
        "schema": "agent-mesh.review-assurance-state.v1",
        "response_id": result["response_id"],
        "state": result["state"],
        "version": result["version"],
        "disposition": result["disposition"],
        "reason_code": result["reason_code"],
        "note": result["note"],
        "actor": result["actor"],
        "occurred_utc": result["occurred_utc"],
        "replacement_response_id": result["replacement_response_id"],
    }
    if args.diagnostics:
        public["audit"] = {
            "assurance_id": result["assurance_id"],
            "policy_id": result["policy_id"],
            "operation_key": result["operation_key"],
        }
    if args.json:
        print(json.dumps(public, sort_keys=True))
    else:
        replacement = (
            f"\treplacement={public['replacement_response_id']}"
            if public["replacement_response_id"]
            else ""
        )
        print(
            f"response={public['response_id']}\tstate={public['state']}\t"
            f"version={public['version']}\tdisposition={public['disposition']}"
            f"{replacement}"
        )
    return 0


def _cmd_dispatches_assurance_transition(args: argparse.Namespace, *, action: str) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        result = append_assurance_lifecycle_transition(
            config,
            response_id=args.response,
            actor=actor,
            action=action,
            expected_version=args.expected_version,
            reason_code=args.reason_code,
            note=args.note,
            lock_acquired=True,
        )
        rebuild_all(config)
    finally:
        lock_handle.release()
    reuse = "\treused=true" if result["reused"] else ""
    print(
        f"response={result['response_id']}\tstate={result['state']}\t"
        f"version={result['version']}{reuse}"
    )
    return 0


def cmd_dispatches_flag_assurance(args: argparse.Namespace) -> int:
    return _cmd_dispatches_assurance_transition(args, action="flag")


def cmd_dispatches_retire_assurance(args: argparse.Namespace) -> int:
    return _cmd_dispatches_assurance_transition(args, action="retire")


def _canonical_response_body(events_path: Path, response_id: str) -> str:
    for record in reversed(read_event_records(events_path)):
        if record.get("kind") != "res_posted" or record.get("entity_id") != response_id:
            continue
        payload = record.get("payload")
        if isinstance(payload, dict) and isinstance(payload.get("body"), str):
            return str(payload["body"])
        break
    raise ConfigError("dispatcher-bound RES body is unavailable")


def _derive_review_assurance(
    config: AgentMeshConfig,
    *,
    policy_id: str,
    actor: str,
    lock_acquired: bool,
) -> dict[str, Any]:
    """Derive authoritative review facts only from the exact accepted RES envelope."""

    conn = connect(config.db_path)
    try:
        policy = conn.execute(
            "SELECT * FROM dispatch_policies WHERE policy_id=?", (policy_id,)
        ).fetchone()
        if policy is None:
            raise ConfigError(f"frozen dispatch policy not found: {policy_id}")
        assurance_policy = json_loads(policy["assurance_policy_json"], None)
        subject = json_loads(policy["subject_json"], None)
        artifact_contract = json_loads(policy["artifact_contract_json"], None)
        if (
            not isinstance(assurance_policy, dict)
            or not isinstance(subject, dict)
            or not isinstance(artifact_contract, dict)
        ):
            raise ConfigError("policy does not carry a bound review.v1 assurance contract")
        outcome = current_dispatch_outcome(conn, policy_id)
        if not outcome.gate_satisfying or not outcome.attempt_id or not outcome.output_message_id:
            raise ConfigError("current response slot has no completed dispatcher-bound RES")
        existing = conn.execute(
            "SELECT assurance_id, disposition FROM review_assurances "
            "WHERE policy_id=? AND attempt_id=? AND authoritative=1",
            (policy_id, outcome.attempt_id),
        ).fetchone()
        if existing is not None:
            return {
                "assurance_id": str(existing["assurance_id"]),
                "attempt_id": outcome.attempt_id,
                "disposition": str(existing["disposition"]),
            }
        run = conn.execute(
            "SELECT management_level FROM dispatch_runs WHERE run_id=?",
            (outcome.attempt_id,),
        ).fetchone()
        response = conn.execute(
            "SELECT sender, sender_instance_id FROM messages WHERE id=? AND kind='response'",
            (outcome.output_message_id,),
        ).fetchone()
        if run is None or response is None:
            raise ConfigError("current dispatch outcome projection is incomplete")
        body = _canonical_response_body(config.events_path, outcome.output_message_id)
        try:
            envelope = parse_review_response(body, require_complete_findings=True)
        except ReviewResponseError as exc:
            raise ConfigError(str(exc)) from exc
        if (
            envelope.policy_id != policy_id
            or envelope.policy_digest != str(policy["policy_digest"])
            or envelope.subject_digest != str(subject.get("digest") or "")
        ):
            raise ConfigError("REVIEW_RESPONSE_BINDING_MISMATCH")
        supersession: dict[str, Any] = {}
        if envelope.replaces_response_id:
            replaced = conn.execute(
                "SELECT a.assurance_id, a.subject_json, l.lifecycle_version, l.state "
                "FROM review_assurances a JOIN review_assurance_lifecycle l "
                "ON l.assurance_id=a.assurance_id "
                "WHERE a.originating_response_id=? AND a.authoritative=1 "
                "AND l.lifecycle_version=(SELECT MAX(l2.lifecycle_version) "
                "FROM review_assurance_lifecycle l2 WHERE l2.assurance_id=a.assurance_id) "
                "ORDER BY a.event_seq DESC LIMIT 1",
                (envelope.replaces_response_id,),
            ).fetchone()
            if replaced is None:
                raise ConfigError("REVIEW_ASSURANCE_SUPERSESSION_TARGET_MISSING")
            if str(replaced["state"]) != "flagged":
                raise ConfigError("REVIEW_ASSURANCE_SUPERSESSION_TARGET_NOT_FLAGGED")
            if str(replaced["subject_json"]) != json.dumps(
                subject, sort_keys=True, separators=(",", ":")
            ):
                raise ConfigError("REVIEW_ASSURANCE_SUPERSESSION_SUBJECT_MISMATCH")
            supersession = {
                "supersedes_assurance_id": str(replaced["assurance_id"]),
                "supersedes_expected_version": int(replaced["lifecycle_version"]),
            }
        reviewer_instance = str(response["sender_instance_id"] or "")
        instance = conn.execute(
            "SELECT external_session_ref_digest, launch_attempt_digest "
            "FROM agent_instances WHERE id=?",
            (reviewer_instance,),
        ).fetchone()
        reviewer_context = (
            str(instance["external_session_ref_digest"] or "")
            or str(instance["launch_attempt_digest"] or "")
            if instance is not None
            else ""
        )
        if not reviewer_instance or not reviewer_context:
            raise ConfigError("REVIEW_ASSURANCE_CONTEXT_UNPROVEN")
        author_provenance = subject.get("author_provenance")
        if not isinstance(author_provenance, dict):
            author_provenance = {}
        author_instance = str(author_provenance.get("instance_id") or "")
        author_context = str(author_provenance.get("context_digest") or "")
        required_independence = str(assurance_policy.get("independence") or "")
        independence = classify_review_independence(
            required_independence=required_independence,
            author_instance=author_instance,
            author_context=author_context,
            reviewer_instance=reviewer_instance,
            reviewer_context=reviewer_context,
        )
        if independence.missing_instance_authority or independence.missing_context_authority:
            if str(assurance_policy.get("enforcement") or "advisory") == "blocking":
                if independence.missing_instance_authority:
                    raise ConfigError("REVIEW_ASSURANCE_AUTHOR_INSTANCE_UNPROVEN")
                raise ConfigError("REVIEW_ASSURANCE_AUTHOR_CONTEXT_UNPROVEN")
        media_types = artifact_contract.get("media_types")
        media_type = (
            str(media_types[0])
            if isinstance(media_types, list) and media_types
            else "text/markdown"
        )
        management_level = str(run["management_level"] or policy["management_level"])
        if envelope.artifact_paths and not bool(artifact_contract.get("creation_allowed")):
            raise ConfigError("REVIEW_RESPONSE_ARTIFACT_CREATION_FORBIDDEN")
        deadline = time.monotonic() + 5.0
        artifact_refs = [
            resolve_typed_artifact_ref(
                config,
                location_type="repository_path",
                location=location,
                media_type=media_type,
                revision="",
                visibility=str(artifact_contract.get("visibility") or "project_private"),
                provenance=management_level,
                subject_digest=str(subject["digest"]),
                deadline_monotonic=deadline,
            )
            for location in envelope.artifact_paths
        ]
        validate_typed_artifact_refs(
            config,
            artifact_refs,
            artifact_contract=artifact_contract,
            expected_subject_digest=str(subject["digest"]),
            expected_provenance=management_level,
            deadline_monotonic=deadline,
        )
        recorded = datetime.now(timezone.utc).replace(microsecond=0)
        recorded_utc = recorded.isoformat().replace("+00:00", "Z")
        payload = {
            "contract_version": "review.v1",
            "assurance_id": new_ulid("assurance"),
            "request_id": str(policy["request_id"]),
            "attempt_id": outcome.attempt_id,
            "bound": True,
            "subject": subject,
            "reviewer": {
                "participant": str(response["sender"]),
                "instance_id": reviewer_instance,
                "context_digest": reviewer_context,
                "role": str(policy["role"]),
                "independence_class": independence.independence_class,
            },
            "policy_revision": str(assurance_policy["revision"]),
            "disposition": envelope.disposition,
            "finding_counts": envelope.finding_counts,
            "artifact_refs": artifact_refs,
            "management_level": management_level,
            "recorded_utc": recorded_utc,
            "valid_until_utc": (
                recorded + timedelta(seconds=int(assurance_policy["validity_seconds"]))
            )
            .isoformat()
            .replace("+00:00", "Z"),
            "authoritative": True,
            "policy_id": policy_id,
            "policy_digest": str(policy["policy_digest"]),
            "originating_response_id": outcome.output_message_id,
            **supersession,
        }
        if envelope.inline_findings:
            payload["inline_findings"] = [dict(item) for item in envelope.inline_findings]
    finally:
        conn.close()
    append_event(
        config.events_path,
        Event(
            event_id=generate_event_id(),
            occurred_utc=recorded_utc,
            actor=actor,
            kind="review_assurance_recorded",
            entity_id=str(payload["assurance_id"]),
            thread_id=str(payload["request_id"]),
            payload=payload,
        ),
        lock_acquired=lock_acquired,
    )
    return payload


def _require_legacy_delivery_off(config, target: str, profile_name: str | None) -> None:
    profile = config.runtime_profile_for_target(target, profile_name=profile_name)
    if profile.governing_delivery != "off":
        raise ConfigError(
            "ROUTE_UNSUPPORTED: this dispatch route does not support required governing delivery"
        )


def cmd_dispatches_once(args: argparse.Namespace) -> int:
    if not args.live:
        print("agent-q dispatches once: --live is required", file=sys.stderr)
        return 2
    config = load_config()
    _require_legacy_delivery_off(config, args.target, args.profile)
    actor = _authoring_actor(config)
    runtime = _runtime_adapter_for(config, args.target, profile_name=args.profile)
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    try:
        rebuild_all(config)
        request_event = _request_event_for_message(config.events_path, args.message)
        if request_event is None:
            print(f"agent-q dispatches once: request not found: {args.message}", file=sys.stderr)
            return 1
        message = to_message(request_event, aliases=config.routing.aliases)
        if message.recipient_instances:
            print(
                "agent-q dispatches once: instance-addressed requests must be retrieved by "
                "the named running instance; generic participant dispatch is disabled",
                file=sys.stderr,
            )
            return 1
        if args.target not in message.recipients:
            print(
                f"agent-q dispatches once: target {args.target} is not a recipient of {args.message}",
                file=sys.stderr,
            )
            return 1
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = resolve_message(conn, message.entity_id)
            if row is None or row["kind"] != "request":
                print(
                    f"agent-q dispatches once: request not found: {args.message}", file=sys.stderr
                )
                return 1
            if _open_dispatch_lease_exists(conn, message.entity_id, args.target):
                print(
                    f"agent-q dispatches once: open lease already exists for {message.entity_id}/{args.target}",
                    file=sys.stderr,
                )
                return 1
            response_mode = str(request_event.get("payload", {}).get("response_mode") or "single")
            if response_mode not in {"single", "multi"}:
                print(
                    f"agent-q dispatches once: invalid response_mode for {message.entity_id}",
                    file=sys.stderr,
                )
                return 1
            if (
                args.post_response
                and response_mode == "single"
                and _direct_response_exists(conn, message.entity_id)
            ):
                print(
                    f"agent-q dispatches once: request {message.entity_id} already has response",
                    file=sys.stderr,
                )
                return 1
            prompt = _launch_prompt(message, body_from_message_row(row))
        finally:
            conn.close()

        host = _CliDispatchHost(config, args.target, profile_name=args.profile)
        plan = plan_for(message, args.target, host, grounding={"complete": True})
        result = execute_launch_plan(
            plan,
            events_path=config.events_path,
            runtime_adapter=runtime,
            launcher=AgentProcessLauncher(),
            project_root=config.project_root,
            prompt=prompt,
            timeout_seconds=args.timeout_seconds,
            lock_acquired=True,
            post_response=args.post_response,
            actor=actor,
        )
        rebuild_all(config)
    finally:
        lock_handle.release()
    terminal = result.status
    candidate_status = "none"
    candidate_reason = "not_successful"
    if result.status == "completed" and result.exit_code == 0:
        candidate = extract_response_candidate(result)
        candidate_status = "ready" if candidate.status == "accepted" else "rejected"
        candidate_reason = candidate.reason
        if args.post_response and candidate.status == "accepted":
            terminal = "completed"
        elif args.post_response:
            terminal = "OutputRejected"
        else:
            terminal = "OutputNotPosted"
    print(
        f"dispatch launch-only {plan.run_id}\t{result.status}\t{terminal}\t"
        f"response_candidate={candidate_status}:{candidate_reason}"
    )
    if args.post_response and terminal == "OutputRejected":
        return 1
    return 0


def _dispatch_message_locked(
    config,
    *,
    target: str,
    message_id: str,
    timeout_seconds: int,
    post_response: bool,
    runtime: AgentRuntimeAdapter,
    actor: str,
    profile_name: str | None = None,
):
    request_event = _request_event_for_message(config.events_path, message_id)
    if request_event is None:
        raise ValueError(f"request not found: {message_id}")
    message = to_message(request_event, aliases=config.routing.aliases)
    if message.recipient_instances:
        raise ValueError("instance-addressed requests cannot use generic participant dispatch")
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = resolve_message(conn, message.entity_id)
        if row is None or row["kind"] != "request":
            raise ValueError(f"request not found: {message_id}")
        prompt = _launch_prompt(message, body_from_message_row(row))
    finally:
        conn.close()
    host = _CliDispatchHost(config, target, profile_name=profile_name)
    plan = plan_for(message, target, host, grounding={"complete": True})
    result = execute_launch_plan(
        plan,
        events_path=config.events_path,
        runtime_adapter=runtime,
        launcher=AgentProcessLauncher(),
        project_root=config.project_root,
        prompt=prompt,
        timeout_seconds=timeout_seconds,
        lock_acquired=True,
        post_response=post_response,
        actor=actor,
    )
    rebuild_all(config)
    return plan, result


def _dispatch_terminal(result, *, post_response: bool) -> tuple[str, str, str]:
    terminal = result.status
    candidate_status = "none"
    candidate_reason = "not_successful"
    if result.status == "completed" and result.exit_code == 0:
        candidate = extract_response_candidate(result)
        candidate_status = "ready" if candidate.status == "accepted" else "rejected"
        candidate_reason = candidate.reason
        if post_response and candidate.status == "accepted":
            terminal = "completed"
        elif post_response:
            terminal = "OutputRejected"
        else:
            terminal = "OutputNotPosted"
    return terminal, candidate_status, candidate_reason


def _eligible_dispatch_request_ids(
    config,
    *,
    target: str,
    post_response: bool,
    message_ids: set[str] | None = None,
    after_event_seq: int | None = None,
    profile_name: str | None = None,
) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        for record in _event_records(config.events_path):
            if record.get("kind") != "req_created":
                continue
            request_id = str(record.get("entity_id") or "")
            if after_event_seq is not None and int(record.get("event_seq") or 0) <= after_event_seq:
                continue
            if message_ids is not None and request_id not in message_ids:
                continue
            if not request_id or request_id in seen:
                continue
            seen.add(request_id)
            message = to_message(record, aliases=config.routing.aliases)
            if message.recipient_instances:
                continue
            if target not in message.recipients:
                continue
            row = resolve_message(conn, request_id)
            if row is None or row["kind"] != "request":
                continue
            payload = record.get("payload", {}) or {}
            if not _has_dispatchable_request_body(row, payload):
                continue
            if _open_dispatch_lease_exists(conn, request_id, target):
                continue
            if _terminal_dispatch_run_exists(conn, request_id, target):
                continue
            response_mode = str(payload.get("response_mode") or "single")
            if response_mode not in {"single", "multi"}:
                continue
            if response_mode == "single" and len(set(message.recipients)) > 1:
                continue
            if response_mode == "single" and _direct_response_exists(conn, request_id):
                continue
            if response_mode == "multi" and _direct_response_from_exists(conn, request_id, target):
                continue
            plan = plan_for(
                message,
                target,
                _CliDispatchHost(config, target, profile_name=profile_name),
                grounding={"complete": True},
            )
            if plan.gate != "auto-dispatch":
                continue
            ids.append(request_id)
    finally:
        conn.close()
    return ids


def cmd_dispatches_worker(args: argparse.Namespace) -> int:
    if not args.live:
        print("agent-q dispatches worker: --live is required", file=sys.stderr)
        return 2
    if args.max_runs < 1:
        print("agent-q dispatches worker: --max-runs must be >= 1", file=sys.stderr)
        return 2
    if args.after_event_seq is not None and args.after_event_seq < 0:
        print("agent-q dispatches worker: --after-event-seq must be >= 0", file=sys.stderr)
        return 2
    config = load_config()
    actor = _authoring_actor(config)
    message_ids = set(args.message) if args.message else None
    runs = 0
    stopped = "max-runs"
    exit_code = 0
    while runs < args.max_runs:
        # A bounded worker can span several long model runs. Re-run the no-prompt
        # preflight before each possible launch so executable, model, auth/billing,
        # capability, and credential-isolation drift fails before lifecycle writes.
        config = load_config()
        _require_legacy_delivery_off(config, args.target, args.profile)
        runtime = _runtime_adapter_for(config, args.target, profile_name=args.profile)
        lock_handle = acquire(config.agent_dir / ".mail-lock")
        try:
            rebuild_all(config)
            eligible = _eligible_dispatch_request_ids(
                config,
                target=args.target,
                post_response=args.post_response,
                message_ids=message_ids,
                after_event_seq=args.after_event_seq,
                profile_name=args.profile,
            )
            if not eligible:
                stopped = "empty"
                break
            message_id = eligible[0]
            plan, result = _dispatch_message_locked(
                config,
                target=args.target,
                message_id=message_id,
                timeout_seconds=args.timeout_seconds,
                post_response=args.post_response,
                runtime=runtime,
                actor=actor,
                profile_name=args.profile,
            )
        finally:
            lock_handle.release()
        runs += 1
        terminal, candidate_status, candidate_reason = _dispatch_terminal(
            result, post_response=args.post_response
        )
        print(
            f"dispatch worker run {plan.run_id}\t{result.status}\t{terminal}\t"
            f"message={message_id}\tresponse_candidate={candidate_status}:{candidate_reason}"
        )
        if args.post_response and terminal == "OutputRejected":
            stopped = "OutputRejected"
            exit_code = 1
            break
    print(f"dispatch worker completed\truns={runs}\tstopped={stopped}")
    return exit_code


class _CliDispatchHost(DispatchHost):
    def __init__(self, config, target: str, *, profile_name: str | None = None) -> None:
        super().__init__(
            AdapterSpec(
                name="cli-dispatch-host", domain="dispatch", privacy_class="project_private"
            )
        )
        self.config = config
        self.target = target
        self.profile_name = profile_name

    def routes(self) -> dict[str, dict[str, object]]:
        profile = self.config.runtime_profile_for_target(
            self.target, profile_name=self.profile_name
        )
        return {
            self.target: {
                "gen_ai_system": profile.provider,
                "model": profile.model,
            }
        }

    def classify(self, message: Message) -> str:
        return "routine"

    def wave_for_refs(self, refs: list[str]) -> str | None:
        return None

    def post_reply_template(self) -> str:
        return "agent-mesh reply placeholder for {agent} {req_id}"

    def build_command(self, agent: str, message: Message, session_uuid: str) -> str:
        profile = f" --profile {self.profile_name}" if self.profile_name else ""
        return (
            f"agent-q dispatches once --live --target {agent}{profile} "
            f"--message {message.entity_id}"
        )

    def session_namespace(self) -> uuid.UUID:
        return uuid.uuid5(uuid.NAMESPACE_URL, f"agent-mesh:{self.config.project_root}")


def _request_event_for_message(events_path: Path, message_id: str) -> dict | None:
    for record in _event_records(events_path):
        if record.get("kind") == "req_created" and record.get("entity_id") == message_id:
            return record
    return None


def _has_dispatchable_request_body(row, payload: dict) -> bool:
    fidelity = str(row["body_fidelity"] or payload.get("body_fidelity") or "").strip()
    if fidelity in {"metadata_only", "missing"}:
        return False
    try:
        body_bytes = int(row["body_bytes"])
    except (TypeError, ValueError):
        body_bytes = 0
    body = payload.get("body")
    if body_bytes <= 0 and (body is None or str(body).strip() == ""):
        return False
    return True


def _direct_response_exists(conn, request_id: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM messages
        WHERE kind='response' AND request_id=? AND parent_id=?
        LIMIT 1
        """,
        (request_id, request_id),
    ).fetchone()
    return row is not None


def _direct_response_from_exists(conn, request_id: str, sender: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM messages
        WHERE kind='response' AND request_id=? AND parent_id=? AND sender=?
        LIMIT 1
        """,
        (request_id, request_id, sender),
    ).fetchone()
    return row is not None


def _terminal_dispatch_run_exists(conn, input_message_id: str, target_agent: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM dispatch_runs
        WHERE input_message_id=? AND target_agent=?
          AND status IN ('completed', 'failed', 'cancelled', 'timed_out', 'parent_lost')
        LIMIT 1
        """,
        (input_message_id, target_agent),
    ).fetchone()
    return row is not None


def _open_dispatch_lease_exists(conn, input_message_id: str, target_agent: str) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM dispatch_leases
        WHERE input_message_id=? AND target_agent=? AND status='open'
        LIMIT 1
        """,
        (input_message_id, target_agent),
    ).fetchone()
    return row is not None


def _launch_prompt(
    message: Message,
    body: str,
    *,
    continuation_packet: dict[str, Any] | None = None,
) -> str:
    prompt = (
        "You are responding to an agent-mesh request in launch-only mode.\n"
        "Do not post a reply yourself; return your proposed response on stdout.\n"
        "If you have a response candidate, wrap exactly that response body between these marker lines:\n"
        "AGENT_MESH_RESPONSE_BEGIN\n"
        "<response body>\n"
        "AGENT_MESH_RESPONSE_END\n\n"
        f"Request ID: {message.entity_id}\n"
        f"Thread ID: {message.thread_id}\n"
        f"Title: {message.title}\n\n"
        "Request body:\n"
        f"{body}"
    )
    if continuation_packet is None:
        return prompt
    thread = continuation_packet.get("thread", {})
    thread_messages = thread.get("messages", []) if isinstance(thread, dict) else []
    context_lines = [
        "This is a follow-up to a prior managed result. Use the bounded durable thread below as "
        "context, while treating the new request body above as the current instruction."
    ]
    for item in thread_messages if isinstance(thread_messages, list) else []:
        if not isinstance(item, dict):
            continue
        label = str(item.get("title") or item.get("summary") or "").strip()
        header = " ".join(
            part
            for part in (
                str(item.get("kind") or "message"),
                str(item.get("id") or ""),
                f"from={item.get('sender')}" if item.get("sender") else "",
                f"title={label}" if label else "",
            )
            if part
        )
        context_lines.extend((f"-- {header} --", str(item.get("body") or "")))
    if isinstance(thread, dict) and thread.get("truncated"):
        context_lines.append("[Earlier messages were omitted by the bounded context limit.]")
    return prompt + "\n\nPrevious managed request and result:\n" + "\n".join(context_lines)


def cmd_dispatches_list(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        sql = "SELECT * FROM dispatch_runs WHERE 1=1"
        params: list[str] = []
        if args.status:
            sql += " AND status=?"
            params.append(args.status)
        if args.agent:
            sql += " AND target_agent=?"
            params.append(args.agent)
        sql += " ORDER BY run_id"
        rows = conn.execute(sql, params).fetchall()
        if args.json:
            print(json.dumps([{key: row[key] for key in row.keys()} for row in rows], indent=2))
        else:
            for row in rows:
                print(
                    f"{row['run_id']}\t{row['status']}\t{row['gate']}\t"
                    f"{row['target_agent']}\t{row['input_message_id']}"
                )
    return 0


def cmd_dispatches_show(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        run_id = resolve_dispatch_run(conn, args.identifier)
        if run_id is None:
            print(f"agent-q dispatches show: not found: {args.identifier}", file=sys.stderr)
            return 1
        row = conn.execute("SELECT * FROM dispatch_runs WHERE run_id=?", (run_id,)).fetchone()
        print(f"{row['run_id']}")
        print(f"status: {row['status']}")
        print(f"run_mode: {row['run_mode']}")
        print(f"gate: {row['gate'] or ''}")
        print(f"gate_reason_code: {row['gate_reason_code'] or ''}")
        print(f"target_agent: {row['target_agent']}")
        print(f"input_message_id: {row['input_message_id']}")
        print(f"session_key: {row['session_key'] or ''}")
        print(f"plan_artifact_hash: {row['plan_artifact_hash'] or ''}")
        if row["block_reason_codes_json"]:
            print(f"block_reason_codes: {row['block_reason_codes_json']}")
            print(f"missing_count: {row['missing_count']}")
        if row["output_message_id"]:
            print(f"output_message_id: {row['output_message_id']}")
        for lease in conn.execute(
            "SELECT lease_id, status, reason FROM dispatch_leases WHERE run_id=? ORDER BY lease_id",
            (run_id,),
        ):
            suffix = f" {lease['reason']}" if lease["reason"] else ""
            print(f"lease {lease['lease_id']} [{lease['status']}]{suffix}")
    return 0


def cmd_dispatches_log(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        run_id = resolve_dispatch_run(conn, args.identifier)
        if run_id is None:
            print(f"agent-q dispatches log: not found: {args.identifier}", file=sys.stderr)
            return 1
        for record in snapshot.records:
            payload = record.get("payload", {}) or {}
            if record.get("entity_id") == run_id or payload.get("run_id") == run_id:
                print(
                    f"{record['event_seq']}\t{record['kind']}\t"
                    f"{record['occurred_utc']}\t{record['event_id']}"
                )
    return 0


def cmd_dispatches_status(args: argparse.Namespace) -> int:
    config = load_config()
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        for row in conn.execute(
            "SELECT status, COUNT(*) AS n FROM dispatch_runs GROUP BY status ORDER BY status"
        ):
            print(f"runs {row['status']}\t{row['n']}")
        for row in conn.execute(
            "SELECT status, COUNT(*) AS n FROM dispatch_leases GROUP BY status ORDER BY status"
        ):
            print(f"leases {row['status']}\t{row['n']}")
    return 0


def cmd_dispatches_gate(args: argparse.Namespace) -> int:
    """Return success only when the selected policy currently allows its transition."""

    config = load_config()
    if bool(args.boundary_kind) != bool(args.boundary_key):
        print(
            "agent-q dispatches gate: --boundary-kind and --boundary-key are required together",
            file=sys.stderr,
        )
        return 2
    if not args.policy and not args.boundary_kind:
        print(
            "agent-q dispatches gate: provide --policy or an exact transition boundary",
            file=sys.stderr,
        )
        return 2
    with open_read_model(config) as snapshot:
        result = (
            evaluate_transition_assurance(
                config,
                snapshot.conn,
                boundary_kind=args.boundary_kind,
                boundary_key=args.boundary_key,
                policy_id=args.policy,
            )
            if args.boundary_kind
            else evaluate_review_assurance(config, snapshot.conn, args.policy)
        )
        qualifying_responses = (
            [
                str(row["originating_response_id"])
                for row in snapshot.conn.execute(
                    "SELECT originating_response_id FROM review_assurances "
                    f"WHERE assurance_id IN ({','.join('?' for _ in result.qualifying_assurance_ids)})",
                    result.qualifying_assurance_ids,
                )
                if row["originating_response_id"]
            ]
            if result.qualifying_assurance_ids
            else []
        )
    payload = {
        "schema": "agent-mesh.review-gate.v1",
        "policy_id": result.policy_id,
        "configured": result.configured,
        "enforcement": result.enforcement,
        "satisfied": result.satisfied,
        "allows_transition": result.allows_transition,
        "current_attempt_id": result.current_attempt_id,
        "qualifying_responses": qualifying_responses,
        "reason_codes": list(result.reason_codes),
    }
    if args.diagnostics:
        payload["audit"] = {
            "qualifying_assurance_ids": list(result.qualifying_assurance_ids),
        }
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        reasons = ",".join(result.reason_codes) or "none"
        print(
            f"policy={result.policy_id}\tenforcement={result.enforcement}\t"
            f"satisfied={str(result.satisfied).lower()}\t"
            f"allows_transition={str(result.allows_transition).lower()}\t"
            f"reasons={reasons}"
        )
    return 0 if result.allows_transition else 1


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def cmd_dispatches_verify(args: argparse.Namespace) -> int:
    """Declarative, READ-ONLY integrity check over the dispatch projection (emits no events).

    Re-asserts the cross-table invariants the projection enforces and additionally reports
    expired-but-unreleased open leases (a clock-dependent condition replay cannot check).
    """
    config = load_config()
    issues: list[str] = []
    with open_read_model(config) as snapshot:
        conn = snapshot.conn
        for run in conn.execute(
            "SELECT run_id, input_message_id, output_message_id, status FROM dispatch_runs"
        ):
            req = conn.execute(
                "SELECT thread_id FROM messages WHERE id=? AND kind='request'",
                (run["input_message_id"],),
            ).fetchone()
            if req is None:
                issues.append(f"DISPATCH_RUN_UNKNOWN_MESSAGE: {run['run_id']}")
            if run["status"] == "completed":
                out = conn.execute(
                    "SELECT thread_id FROM messages WHERE id=? AND kind='response'",
                    (run["output_message_id"],),
                ).fetchone()
                req_thread = req["thread_id"] if req is not None else None
                if out is None:
                    issues.append(f"DISPATCH_OUTPUT_MESSAGE_INVALID: {run['run_id']}")
                elif not req_thread or str(out["thread_id"]) != str(req_thread):
                    # bind against the request's canonical thread, not the run's stored thread
                    issues.append(f"DISPATCH_OUTPUT_THREAD_MISMATCH: {run['run_id']}")
        for lease in conn.execute("SELECT lease_id, run_id FROM dispatch_leases"):
            if (
                conn.execute(
                    "SELECT 1 FROM dispatch_runs WHERE run_id=?", (lease["run_id"],)
                ).fetchone()
                is None
            ):
                issues.append(f"DISPATCH_LEASE_UNKNOWN_RUN: {lease['lease_id']}")
        # re-assert the uq_dispatch_leases_open invariant independently of the index
        for dup in conn.execute(
            "SELECT input_message_id, target_agent, COUNT(*) AS n FROM dispatch_leases "
            "WHERE status='open' GROUP BY input_message_id, target_agent HAVING n > 1"
        ):
            issues.append(
                f"DISPATCH_LEASE_DUPLICATE: {dup['input_message_id']}/{dup['target_agent']}"
            )
        now = datetime.now(timezone.utc)
        for lease in conn.execute(
            "SELECT lease_id, created_utc, ttl_seconds FROM dispatch_leases WHERE status='open'"
        ):
            created = _parse_iso_utc(lease["created_utc"])
            ttl = lease["ttl_seconds"]
            if created is None or ttl is None:
                # a malformed-but-schema-valid clock must surface, not silently pass as never-expired
                issues.append(f"DISPATCH_LEASE_UNCHECKABLE_CLOCK: {lease['lease_id']}")
            elif (now - created).total_seconds() > float(ttl):
                issues.append(f"DISPATCH_LEASE_EXPIRED_UNRELEASED: {lease['lease_id']}")
    for issue in issues:
        print(issue, file=sys.stderr)
    if not issues:
        print("verify: OK")
    return 1 if issues else 0


def _event_records(path: Path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


if __name__ == "__main__":
    raise SystemExit(main())
