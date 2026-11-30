"""agent-mesh CLI — write side."""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import hashlib
import importlib.metadata
import io
import json
import math
import os
import re
import secrets
import select
import shlex
import stat
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import tempfile
from zoneinfo import ZoneInfo

from agent_mesh import __version__, document_library
from agent_mesh.adoption import (
    CONTRACT_TARGETS,
    AdoptionContractError,
    contract_status,
    install_contract,
    remove_unselected_contracts,
    selected_contract_targets,
)
from agent_mesh.config import (
    AgentMeshConfig,
    ConfigError,
    STATE_SHARING_CHOICES,
    STATE_SHARING_LOCAL_ONLY,
    default_config_text,
    detect_local_timezone,
    ensure_adoption_contract_targets,
    ensure_project_identity_config,
    ensure_project_dirs,
    load_config,
    project_key_from_name,
    write_agent_dir_gitignore,
)
from agent_mesh.core.decision_schema import (
    DECISION_APPLICABILITY_SCOPES,
    DECISION_BODY_FORMAT_CUSTOM,
    DECISION_BODY_FORMAT_GENERATED_V1,
    DECISION_BODY_FORMAT_UNKNOWN,
    DECISION_CONTRACT_VERSION,
    DECISION_TIERS,
    DecisionBodyIntegrityError,
    DecisionVerificationError,
    applicability_scope_for,
    bind_decision_file_evidence,
    decision_applicability_issues,
    decision_completeness_issues,
    decision_file_evidence_references,
    generated_decision_body,
    decision_review_progress,
    decision_revision_digest,
    decision_verification_from_projection,
    normalize_decision_assumptions,
    normalize_decision_review_policy,
    normalize_decision_strings,
    normalize_decision_verification,
    normalize_decision_file_evidence_reference,
    parse_decision_evidence_entries,
    read_verified_decision_body,
    validate_decision_file_evidence_revision_reason,
)
from agent_mesh.core.decision_invariants import (
    DECISION_INVARIANT_ACTIVATION_EVENT,
    DECISION_INVARIANT_SCHEMA,
    DecisionInvariantError,
    invariant_activation_acceptance_issues,
    invariant_contract_activation,
    invariant_contract_self_check,
    invariant_resolution_issues,
    normalize_decision_invariants,
)
from agent_mesh.core.decision_applicability import DecisionPathError, normalize_candidate_paths
from agent_mesh.core.decision_context import (
    build_decision_context,
    build_unavailable_decision_context,
    render_bounded_decision_context_json,
)
from agent_mesh.core.context_delivery import capability_state_counts
from agent_mesh.core.context_budget import (
    CONTEXT_BUDGET_TIMEOUT_SECONDS,
    build_context_budget_report,
    render_context_budget_text,
)
from agent_mesh.core.git_changes import (
    GitChangeRequestError,
    GitChangeUnavailable,
    collect_git_changes,
    capture_git_snapshot_identity,
    read_bounded_git_diff_paths,
    read_bounded_git_tracked_paths,
)
from agent_mesh.core.agent_instances import (
    INSTANCE_ID_RE,
    AgentInstanceError,
    bind_agent_instance,
    normalize_new_instance_handle,
    reduce_agent_instances,
    resolve_agent_instance_from_records,
    resolve_authoring_actor,
    reset_agent_instance,
    selected_agent_instance,
    validate_external_session_ref_digest,
)
from agent_mesh.core.agent_rulings import (
    AGENT_RULING_SCHEMA,
    AgentRulingSchemaError,
    AgentRulingStopLine,
    append_agent_ruling_event,
    normalize_request_ruling_scope,
)
from agent_mesh.core.backlog_attention import (
    BACKLOG_HUMAN_ATTENTION_SCHEMA,
)
from agent_mesh.core.backlog_tracking import (
    BACKLOG_TRACKING_EVENT_KIND,
    BACKLOG_TRACKING_MAIL_SCHEMA_VERSION,
    BACKLOG_TRACKING_SCHEMA,
    EMPTY_REVISION_SHA256 as EMPTY_BACKLOG_TRACKING_REVISION,
    BacklogTrackingError,
    append_backlog_tracking_control,
    backlog_projection_revision_sha256,
    backlog_tracking_context,
    backlog_tracking_revision_sha256,
    normalize_backlog_tracking_payload,
)
from agent_mesh.core.backlog_referrals_v2 import target_item_id_for_referral
from agent_mesh.core.human_actions import (
    EMPTY_REVISION_SHA256,
    HUMAN_ACTION_CONFIG_SCHEMA,
    HUMAN_ACTION_MAINTENANCE_SCHEMA,
    HUMAN_ACTION_SCHEMA,
    HUMAN_ACTION_SCHEMA_V2,
    HUMAN_ACTION_SCHEMA_V3,
    HUMAN_ACTION_RESPONSE_SCHEMA_V3,
    HumanActionSchemaError,
    HumanActionStopLine,
    append_human_action_event,
    human_action_response_schema,
    require_human_action_write_readiness,
)
from agent_mesh.core.human_action_writer import HumanActionWriterError
from agent_mesh.core.handoff import (
    HANDOFF_SCHEMA,
    MAX_HANDOFF_RENDER_BYTES,
    HandoffSchemaError,
    HandoffStopLine,
    append_handoff,
)
from agent_mesh.core.provenance import BODY_AUTHORITY_VALUES, BODY_FIDELITY_VALUES
from agent_mesh.core.events import (
    Event,
    EventProtocolError,
    append_event,
    generate_event_id,
    utc_now,
)
from agent_mesh.core.lock import acquire
from agent_mesh.core.ids import new_public_message_id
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
    REFERENCE_RE,
    ReferenceOccurrence,
    extract_reference_occurrences,
)
from agent_mesh.core.recovery import recover
from agent_mesh.core.workflow_origin import WORKFLOW_ORIGINS, refs_with_workflow_origin
from agent_mesh.core.write_contract import (
    WriteOperation,
    WriteOperationError,
    find_write_operation,
    prepare_write_operation,
)
from agent_mesh.project_registry import (
    ProjectRegistryError,
    RegisteredProject,
    apply_project_unregistration,
    list_registered_projects,
    list_registered_projects_bounded,
    prepare_project_unregistration,
    register_project,
    read_project_registry_snapshot,
    registry_path,
    resolve_registered_project,
    validate_registered_project_storage,
)
from agent_mesh.skill import SUPPORTED_TARGETS, UnknownTargetError, render_skill
from agent_mesh.store.rebuild import (
    BACKLOG_ID_COLLISION,
    DECISION_ID_RE,
    PROJECTION_VERSION,
    AgentInstanceStopLine,
    BacklogStopLine,
    DecisionStopLine,
    read_event_records,
    rebuild_all,
    validate_decision_proposal_identity,
)
from agent_mesh.store.sqlite import (
    connect,
    initialize_schema,
    json_loads,
    resolve_agent_instance,
    resolve_decision,
    resolve_message,
)
from agent_mesh.store.read_model import ReadModelUnavailable, open_read_model
from agent_mesh.views import locate_message, render_all
from agent_mesh.dispatch.local_driver import scaffold_project_local_driver
from agent_mesh.workbench_freshness import WorkbenchCodeError, workbench_code_fingerprint
from agent_mesh.workbench_routes import (
    WORKBENCH_DETAIL_MODES,
    WORKBENCH_RECORD_VIEWS,
    WORKBENCH_VIEWS,
    WorkbenchRouteError,
    build_workbench_route_url,
)

MAX_DECISION_CHECK_TEXT_BYTES = 16 * 1024
MAX_REFERENCE_CHECK_FILE_BYTES = 4 * 1024 * 1024
MAX_REFERENCE_CHECK_INPUT_BYTES = 64 * 1024 * 1024
MAX_REFERENCE_CHECK_PATHS = 10_000
MAX_REFERENCE_CHECK_PATH_BYTES = 4_096
MAX_REFERENCE_CHECK_FILESYSTEM_ENTRIES = 50_000
MAX_REFERENCE_CHECK_FILESYSTEM_SECONDS = 5.0
REF_RE = REFERENCE_RE
WRITE_RECEIPT_SCHEMA = "agent-mesh.write-receipt.v1"
WRITE_ERROR_SCHEMA = "agent-mesh.cli-error.v1"
WRITE_EXIT_INVALID = 2
WRITE_EXIT_UNAVAILABLE = 3
WRITE_EXIT_NOT_FOUND = 4
WRITE_EXIT_INCOMPLETE = 5
WRITE_EXIT_COMMITTED_DERIVATION_UNAVAILABLE = 6
WRITE_EXIT_INDETERMINATE = 7
WRITE_EXIT_CONFLICT = 8
_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|bearer|password|secret)"
    r"(\s*[=:]\s*)([^\s,;&]+)"
)
_CREDENTIAL_TOKEN_RE = re.compile(
    r"(?i)\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,})"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}")
_URL_USERINFO_RE = re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@")

RULING_SCOPE_HELP = """\
Ruling authority example (save as ruling-scope.json or pass with --ruling-scope-json):
  {
    "schema": "agent-mesh.open-request-ruling-scope.v1",
    "instance_handle": "claude-chief",
    "allowed_dispositions": ["advice_only", "action_requires_separate_mandate"],
    "targets": [{"kind": "repository_path", "path": "src/example.py"}]
  }

The REQ is the authority record. A harness-native session message may wake the
addressed instance, but it does not replace the scoped REQ.
"""

RULING_CONTENT_HELP = """\
Content-file example (the CLI supplies schema, authority_basis, work_ref,
operation_key, and revision_sha256):
  {
    "question": "Which bounded implementation should this lane use?",
    "ruling": "Reuse the existing projection boundary.",
    "targets": [{"kind": "repository_path", "path": "src/example.py"}],
    "reversibility": "fully_reversible",
    "disposition": "advice_only",
    "assumptions": ["The projection remains the canonical read surface."],
    "assumptions_none": false,
    "rationale": "This keeps one authoritative store."
  }

Use agent-q rulings authority <REQ-ID> --json to obtain the exact authority
revision. The request must still be open when a ruling is recorded or revised.
"""

HUMAN_ACTION_CREATE_CONTENT_HELP = """\
Content JSON accepted by --json or --file:
  Required: recipient, kind, reason, ask, consequence, source_ref
  Optional: recommendation, choice_options, recommended_choice_id,
            questions (v2 grouped choice, 2-6 questions),
            assumption_refs, local_assumptions, evidence_refs, blockers,
            initial_attention, urgency

Evidence uses --action-schema agent-mesh.human-action.v3, --media PATH (repeatable),
or --text-diff PATH --artifact-revision REV with explicitly selected
--text-diff-asset PATH for each asset. V3 writes remain separately disabled until
their installed-reader contract is qualified; existing v2 enablement is separate.

--action-schema explicitly selects v1 (default) or v2. V2 preserves multiline
authored text and accepts grouped questions; v2 writes remain disabled until
installed-reader compatibility is verified.

The CLI supplies these fields; omit them from content JSON:
  schema, configuration_revision_sha256, operation_key, revision_sha256,
  expected_revision_sha256, revision_reason, human_authority_mode,
  human_authority_revision, human_source

--from takes a participant, not an AI-agent instance handle. When global
--instance is bound, omit --from and Agent Mesh derives the owning participant.
Repeating that same bound public handle is accepted as redundant input.

Canonical-reference domains are singular values even though query subcommands
are plural: decision, backlog, request, response, review_assurance,
human_action, agent_ruling, handoff.

Suggest A0 proactively when known facts warrant it, not to meet a quota or from
blocking_now alone. A validated direct blocker on admitted work that can wait
until the next review is A1.

Hypothetical A0 content fragment (not a current ask):
  {
    "ask": "Confirm renewal of the test certificate.",
    "consequence": "Missing the provider cutoff cancels the booked test slot.",
    "initial_attention": {
      "code": "A0",
      "reason": "Known provider cutoff: 2026-11-20 10:00 PST; next review: 2026-11-20 14:00 PST."
    }
  }

Complete A1 action example (replace IDs and digests with agent-q read values):
  {
    "recipient": "human",
    "kind": "action",
    "reason": "A human-only credential step blocks admitted release work.",
    "ask": "Complete the provider credential grant.",
    "consequence": "The release remains blocked until the grant is recorded.",
    "source_ref": {
      "kind": "canonical_reference",
      "domain": "backlog",
      "public_id": "BKL-20260920-01",
      "revision_sha256": "<64 lowercase hex>"
    },
    "blockers": [{
      "blocked_ref": {
        "kind": "canonical_reference",
        "domain": "decision",
        "public_id": "D029",
        "revision_sha256": "<64 lowercase hex>"
      },
      "reason": "D029 implementation cannot continue until the grant is complete."
    }],
    "initial_attention": {
      "code": "A1",
      "reason": "Active admitted work is waiting on this human-only step."
    },
    "urgency": {
      "value": "blocking_now",
      "reason": "The active release lane cannot proceed independently."
    }
  }

Complete typed-choice fields (merge with the required fields above and use
kind "choice"):
  {
    "choice_options": [
      {"id":"approve","label":"Approve","description":"Proceed with the bounded change."},
      {"id":"defer","label":"Defer","description":"Keep the current behavior for now."}
    ],
    "recommendation": "Proceed with the bounded change.",
    "recommended_choice_id": "approve",
    "initial_attention": {
      "code": "A2",
      "reason": "Ready for the next review window."
    }
  }

A choice without choice_options requests a free-form answer. Every typed option
requires id, label, and description; supply two to eight options.
"""


class CliWriteError(RuntimeError):
    """Stable write-side failure suitable for text or machine rendering."""

    def __init__(
        self,
        code: str,
        detail: str,
        *,
        exit_code: int = WRITE_EXIT_INVALID,
        outcome: str = "not_committed",
    ) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.exit_code = exit_code
        self.outcome = outcome


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    machine_parse = "--output=json" in raw_argv or any(
        raw_argv[index : index + 2] == ["--output", "json"]
        for index in range(max(0, len(raw_argv) - 1))
    )
    private_attribution_parse = "native-attribution" in raw_argv
    try:
        if machine_parse or private_attribution_parse:
            with contextlib.redirect_stderr(io.StringIO()):
                args = parser.parse_args(raw_argv)
        else:
            args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        exit_code = int(exc.code or 0)
        if private_attribution_parse and exit_code:
            _native_attribution_error("CLI_ARGUMENT_INVALID", output="json" if machine_parse else "text")
            return WRITE_EXIT_INVALID
        if machine_parse and exit_code:
            print(
                json.dumps(
                    {
                        "schema": WRITE_ERROR_SCHEMA,
                        "ok": False,
                        "code": "CLI_ARGUMENT_INVALID",
                        "message": "command arguments are invalid; inspect the command help",
                        "exit_code": WRITE_EXIT_INVALID,
                        "outcome": "not_committed",
                        "recovery": {"help_argv": ["agent-mesh", "--help"]},
                    },
                    sort_keys=True,
                )
            )
            return WRITE_EXIT_INVALID
        return exit_code
    explicit_instance = getattr(args, "instance", None) or ""
    if INSTANCE_ID_RE.fullmatch(selected_agent_instance(explicit_instance)):
        return _emit_cli_error(
            args,
            code="AGENT_INSTANCE_HANDLE_REQUIRED",
            detail="raw AI instance IDs are diagnostic-only; use the public instance handle",
            exit_code=WRITE_EXIT_INVALID,
        )
    instance_token = bind_agent_instance(getattr(args, "instance", None))
    try:
        return int(args.func(args))
    except CliWriteError as exc:
        return _emit_cli_error(
            args,
            code=exc.code,
            detail=exc.detail,
            exit_code=exc.exit_code,
            outcome=exc.outcome,
        )
    except WriteOperationError as exc:
        return _emit_cli_error(
            args,
            code=exc.code,
            detail=exc.detail,
            exit_code=(
                WRITE_EXIT_CONFLICT
                if exc.code == "WRITE_OPERATION_CONFLICT"
                else WRITE_EXIT_INVALID
            ),
        )
    except AdoptionContractError as exc:
        print(f"agent-mesh: {exc}", file=sys.stderr)
        return 2
    except (DecisionPathError, GitChangeRequestError) as exc:
        print(f"agent-mesh check decisions: invalid request: {exc}", file=sys.stderr)
        return 2
    except (GitChangeUnavailable, ReadModelUnavailable) as exc:
        if _machine_write_output(args):
            return _emit_cli_error(
                args,
                code="CONTEXT_UNAVAILABLE",
                detail=str(exc),
                exit_code=WRITE_EXIT_UNAVAILABLE,
            )
        if getattr(args, "func", None) is cmd_check_decisions and getattr(args, "json", False):
            mode = str(getattr(args, "mode", "full"))
            base = getattr(args, "base", None)
            if mode in {"pr", "full"} and base is None:
                base = "main"
            print(
                json.dumps(
                    build_unavailable_decision_context(
                        mode=mode,
                        base=base,
                        diagnostic=str(exc),
                    ),
                    sort_keys=True,
                )
            )
        else:
            print(f"agent-mesh check decisions: context unavailable: {exc}", file=sys.stderr)
        return 3
    except (
        AgentInstanceError,
        AgentRulingSchemaError,
        HumanActionSchemaError,
        BacklogTrackingError,
        HandoffSchemaError,
        ConfigError,
        document_library.DocumentLibraryError,
        DecisionVerificationError,
        HumanActionWriterError,
    ) as exc:
        code, exit_code = _classify_write_error(str(exc))
        return _emit_cli_error(
            args,
            code=code,
            detail=str(exc),
            exit_code=exit_code,
        )
    except ProjectRegistryError as exc:
        return _emit_cli_error(
            args,
            code="INVALID_SELECTOR",
            detail=str(exc),
            exit_code=WRITE_EXIT_INVALID,
        )
    except AgentRulingStopLine as exc:
        return _emit_cli_error(
            args,
            code=exc.code,
            detail=exc.detail,
            exit_code=WRITE_EXIT_INVALID,
        )
    except (
        AgentInstanceStopLine,
        HumanActionStopLine,
        HandoffStopLine,
        DecisionStopLine,
    ) as exc:
        print(f"agent-mesh: {exc.code}: {exc.detail}", file=sys.stderr)
        return 1
    except BacklogStopLine as exc:
        print(f"agent-mesh: {exc.code}: {exc.detail}", file=sys.stderr)
        return 1
    except EventProtocolError as exc:
        detail = str(exc)
        if detail.startswith("AGENT_RULING_") and ":" in detail:
            ruling_code, _separator, ruling_detail = detail.partition(":")
            return _emit_cli_error(
                args,
                code=ruling_code,
                detail=ruling_detail.strip() or ruling_code,
                exit_code=WRITE_EXIT_INVALID,
            )
        return _emit_cli_error(
            args,
            code=(
                "AGENT_INSTANCE_REQUIRED"
                if detail.startswith("AGENT_INSTANCE_REQUIRED:")
                else "CANONICAL_APPEND_REJECTED"
            ),
            detail=detail,
            exit_code=WRITE_EXIT_INVALID,
        )
    except (OSError, UnicodeError) as exc:
        return _emit_cli_error(
            args,
            code="INPUT_FILE_UNAVAILABLE",
            detail=str(exc),
            exit_code=WRITE_EXIT_INVALID,
        )
    finally:
        reset_agent_instance(instance_token)


def _machine_write_output(args: argparse.Namespace) -> bool:
    return getattr(args, "output", "text") == "json"


def _classify_write_error(detail: str) -> tuple[str, int]:
    lowered = detail.lower()
    if detail.startswith("AGENT_INSTANCE_REQUIRED:"):
        return "AGENT_INSTANCE_REQUIRED", WRITE_EXIT_INVALID
    if detail.startswith("AGENT_INSTANCE_REQUIRED:"):
        return "AGENT_INSTANCE_REQUIRED", WRITE_EXIT_INVALID
    if "not found" in lowered or "unknown:" in lowered:
        return "NOT_FOUND", WRITE_EXIT_NOT_FOUND
    if "must look like" in lowered or "invalid selector" in lowered:
        return "INVALID_SELECTOR", WRITE_EXIT_INVALID
    if "unavailable" in lowered:
        return "CONTEXT_UNAVAILABLE", WRITE_EXIT_UNAVAILABLE
    if "incomplete" in lowered:
        return "CONTEXT_INCOMPLETE", WRITE_EXIT_INCOMPLETE
    return "INVALID_REQUEST", WRITE_EXIT_INVALID


def _emit_cli_error(
    args: argparse.Namespace,
    *,
    code: str,
    detail: str,
    exit_code: int,
    outcome: str = "not_committed",
) -> int:
    recovery = _error_recovery(args, code=code, detail=detail)
    if _machine_write_output(args):
        safe_detail = _safe_receipt_detail(detail)
        print(
            json.dumps(
                {
                    "schema": WRITE_ERROR_SCHEMA,
                    "ok": False,
                    "code": code,
                    "message": safe_detail,
                    "exit_code": exit_code,
                    "outcome": outcome,
                    "recovery": recovery,
                },
                sort_keys=True,
            )
        )
    else:
        print(f"agent-mesh: {code}: {detail}", file=sys.stderr)
        if recovery.get("binding_argv_prefix"):
            print(
                "agent-mesh: bind this command with: " + " ".join(recovery["binding_argv_prefix"]),
                file=sys.stderr,
            )
    return exit_code


def _safe_receipt_detail(detail: str) -> str:
    value = _URL_USERINFO_RE.sub(r"\1[redacted]@", str(detail))
    value = _BEARER_TOKEN_RE.sub("Bearer [redacted]", value)
    value = _CREDENTIAL_ASSIGNMENT_RE.sub(r"\1\2[redacted]", value)
    return _CREDENTIAL_TOKEN_RE.sub("[redacted-token]", value)


def _error_recovery(args: argparse.Namespace, *, code: str, detail: str) -> dict[str, Any]:
    help_argv = ["agent-mesh", str(getattr(args, "command", ""))]
    if getattr(args, "command", "") == "ruling" and getattr(args, "ruling_command", ""):
        help_argv.append(str(args.ruling_command))
    help_argv.append("--help")
    recovery: dict[str, Any] = {"help_argv": help_argv}
    if code in {
        "WRITE_OUTCOME_INDETERMINATE",
        "WRITE_OPERATION_CONFLICT",
        "CONTEXT_UNAVAILABLE",
        "CONTEXT_INCOMPLETE",
    }:
        recovery["verify_argv"] = ["agent-q", "verify-chain"]
    operation_key = str(getattr(args, "operation_key", "") or "").strip()
    if operation_key and code != "WRITE_OPERATION_KEY_INVALID":
        recovery["retry"] = {
            "operation_key": operation_key,
            "instruction": "rerun the same command only with identical normalized input",
        }
    if code in {"AGENT_INSTANCE_REQUIRED", "AGENT_INSTANCE_HANDLE_REQUIRED"} or detail.startswith(
        "AGENT_INSTANCE_REQUIRED:"
    ):
        recovery.update(
            _instance_binding_recovery(detail, identifier=str(getattr(args, "instance", "") or ""))
        )
    if code.startswith("AGENT_RULING_AUTHORITY_"):
        request_id = str(getattr(args, "request_id", "") or "").strip()
        if request_id:
            recovery["inspect_authority_argv"] = [
                "agent-q",
                "rulings",
                "authority",
                request_id,
                "--json",
            ]
        if code in {
            "AGENT_RULING_AUTHORITY_REQUEST_UNKNOWN",
            "AGENT_RULING_AUTHORITY_REQUEST_CLOSED",
            "AGENT_RULING_AUTHORITY_SCOPE_MISSING",
            "AGENT_RULING_AUTHORITY_EXPIRED",
        }:
            handle = selected_agent_instance() or "<your-public-handle>"
            recovery["create_scoped_request_argv_prefix"] = [
                "agent-mesh",
                "--instance",
                handle,
                "request",
                "--to-instance",
                handle,
                "--ruling-scope-file",
                "<ruling-scope.json>",
                "--operation-key",
                "<stable-key>",
                "--output",
                "json",
            ]
    return recovery


def _instance_binding_recovery(detail: str, *, identifier: str = "") -> dict[str, Any]:
    match = re.search(r"participant ['\"]([^'\"]+)['\"]", detail)
    participant = match.group(1) if match else ""
    handles: list[str] = []
    if participant:
        try:
            config = load_config()
            instances = reduce_agent_instances(read_event_records(config.events_path))
            if identifier and identifier in instances:
                participant = instances[identifier].participant
            handles = sorted(
                instance.label
                for instance in instances.values()
                if instance.participant == participant and instance.status == "active"
            )
        except (AgentInstanceError, ConfigError, OSError):
            handles = []
    selected = handles[0] if len(handles) == 1 else "<your-public-handle>"
    result: dict[str, Any] = {
        "binding_argv_prefix": ["agent-mesh", "--instance", selected],
        "binding_env": {"name": "AGENT_MESH_INSTANCE_ID", "value": selected},
    }
    if handles:
        result["active_public_handles"] = handles
    return result


def _read_required_body(value: str | None, *, label: str) -> str:
    """Read an explicit body or immediately inspect already-readable stdin."""

    if value is not None:
        return value
    if sys.stdin.isatty():
        raise CliWriteError(
            "INPUT_BODY_REQUIRED",
            f"{label} is required as an argument or piped stdin",
        )
    try:
        fileno = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        try:
            body = sys.stdin.read()
        except (OSError, RuntimeError) as exc:
            raise CliWriteError(
                "INPUT_BODY_REQUIRED",
                f"{label} is required as an argument or already-readable piped stdin",
            ) from exc
    else:
        try:
            readable, _, _ = select.select([fileno], [], [], 0)
        except (OSError, ValueError) as exc:
            raise CliWriteError(
                "INPUT_BODY_REQUIRED",
                f"{label} is required as an argument or already-readable piped stdin",
            ) from exc
        if not readable:
            raise CliWriteError(
                "INPUT_BODY_REQUIRED",
                f"{label} is required; stdin has no data ready and was not read",
            )
        mode = os.fstat(fileno).st_mode
        if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
            chunks: list[bytes] = []
            was_blocking = os.get_blocking(fileno)
            try:
                os.set_blocking(fileno, False)
                while True:
                    try:
                        chunk = os.read(fileno, 64 * 1024)
                    except BlockingIOError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
            finally:
                os.set_blocking(fileno, was_blocking)
            try:
                body = b"".join(chunks).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CliWriteError(
                    "INPUT_BODY_INVALID",
                    f"{label} piped on stdin must be valid UTF-8",
                ) from exc
        else:
            body = sys.stdin.read()
    if not body.strip():
        raise CliWriteError("INPUT_BODY_REQUIRED", f"{label} must not be empty")
    return body


def _operation_from_args(
    args: argparse.Namespace,
    *,
    domain: str,
    action: str,
    input_value: Any,
) -> WriteOperation | None:
    return prepare_write_operation(
        domain=domain,
        action=action,
        key=getattr(args, "operation_key", None),
        input_value=input_value,
    )


def _event_payload_with_operation(
    payload: dict[str, Any], operation: WriteOperation | None
) -> dict[str, Any]:
    bound = dict(payload)
    if operation is not None:
        bound["write_operation"] = operation.to_payload()
    return bound


def _canonical_event_after_write(
    config: AgentMeshConfig,
    *,
    event: Event,
    operation: WriteOperation | None,
    lock_handle: Any,
    before_append: Any = None,
) -> tuple[dict[str, Any], bool, bool]:
    """Append once, or recover the exact committed operation after interruption.

    Returns ``(canonical_event, created_now, derived_state_available)``. The
    caller must hold the repository mesh lock continuously.
    """

    recover(config.events_path, config.agent_dir)
    existing = find_write_operation(read_event_records(config.events_path), operation)
    if existing is not None:
        try:
            rebuild_all(config)
        except Exception:
            return dict(existing), False, False
        return dict(existing), False, True
    if before_append is not None:
        before_append()
    bound_event = Event(
        event_id=event.event_id,
        schema_version=event.schema_version,
        occurred_utc=event.occurred_utc,
        event_seq=event.event_seq,
        actor=event.actor,
        actor_instance_id=event.actor_instance_id,
        kind=event.kind,
        entity_id=event.entity_id,
        thread_id=event.thread_id,
        prev_event_hash=event.prev_event_hash,
        payload=_event_payload_with_operation(event.payload, operation),
    )
    try:
        result = append_event(config.events_path, bound_event, lock_acquired=True)
        return result.event.to_dict(), True, True
    except Exception as exc:
        try:
            recover(config.events_path, config.agent_dir)
            records = read_event_records(config.events_path)
            committed = (
                find_write_operation(records, operation)
                if operation is not None
                else next(
                    (
                        record
                        for record in records
                        if record.get("event_id") == bound_event.event_id
                    ),
                    None,
                )
            )
        except Exception as recovery_exc:
            raise CliWriteError(
                "WRITE_OUTCOME_INDETERMINATE",
                "append failed and canonical recovery could not prove whether it committed",
                exit_code=WRITE_EXIT_INDETERMINATE,
                outcome="indeterminate",
            ) from recovery_exc
        if committed is None:
            if isinstance(
                exc,
                (
                    AgentInstanceStopLine,
                    AgentRulingStopLine,
                    HumanActionStopLine,
                    HandoffStopLine,
                    DecisionStopLine,
                    BacklogStopLine,
                    ConfigError,
                    EventProtocolError,
                    WriteOperationError,
                ),
            ):
                raise
            raise CliWriteError(
                "WRITE_OUTCOME_INDETERMINATE",
                "append failed and recovery found no canonical event, but the failure "
                "did not prove a pre-append validation boundary",
                exit_code=WRITE_EXIT_INDETERMINATE,
                outcome="indeterminate",
            ) from exc
        try:
            rebuild_all(config)
        except Exception:
            return dict(committed), True, False
        return dict(committed), True, True


def _emit_write_receipt(
    args: argparse.Namespace,
    config: AgentMeshConfig,
    *,
    record: dict[str, Any],
    domain: str,
    action: str,
    identifier: str,
    created: bool,
    derived_state_available: bool,
    text_result: str,
) -> int:
    outcome = "committed" if derived_state_available else "committed_derived_state_unavailable"
    if _machine_write_output(args):
        print(
            json.dumps(
                {
                    "schema": WRITE_RECEIPT_SCHEMA,
                    "ok": derived_state_available,
                    "outcome": outcome,
                    "committed": True,
                    "derived_state": ("available" if derived_state_available else "unavailable"),
                    "domain": domain,
                    "action": action,
                    "id": identifier,
                    "event_id": str(record.get("event_id") or ""),
                    "event_seq": record.get("event_seq"),
                    "created": created,
                    "operation_key": getattr(args, "operation_key", None),
                    "project": {
                        "key": str(config.project_key),
                        "store_id": str(config.store_id),
                    },
                    "next": _write_receipt_next(
                        domain=domain,
                        identifier=identifier,
                        store_id=str(config.store_id),
                        operation_key=str(getattr(args, "operation_key", "") or ""),
                        derived_state_available=derived_state_available,
                    ),
                },
                sort_keys=True,
            )
        )
    else:
        print(text_result)
        if not derived_state_available:
            print(
                "agent-mesh: WRITE_COMMITTED_DERIVED_STATE_UNAVAILABLE: "
                f"canonical event {record.get('event_id', '')} committed; repair or rebuild "
                "the derived state before retrying with changed input",
                file=sys.stderr,
            )
    return 0 if derived_state_available else WRITE_EXIT_COMMITTED_DERIVATION_UNAVAILABLE


def _write_receipt_next(
    *,
    domain: str,
    identifier: str,
    store_id: str,
    operation_key: str,
    derived_state_available: bool,
) -> dict[str, Any]:
    if domain in {"request", "reply"}:
        inspect_argv = ["agent-q", "packet", "--id", identifier]
        view, record_type = "messages", "message"
    elif domain == "decision":
        inspect_argv = ["agent-q", "decisions", "show", identifier]
        view, record_type = "decisions", "decision"
    elif domain == "agent_ruling":
        inspect_argv = [
            "agent-q",
            "rulings",
            "show",
            identifier,
            "--history",
            "--json",
        ]
        view, record_type = "decisions", "agent_ruling"
    else:
        inspect_argv = ["agent-q", "backlog", "get", identifier]
        view, record_type = "backlog", "backlog"
    result: dict[str, Any] = {
        "inspect_argv": inspect_argv,
        "workbench_argv": [
            "agent-mesh",
            "workbench",
            "link",
            "--repo-id",
            store_id,
            "--view",
            view,
            "--record-type",
            record_type,
            "--record",
            identifier,
        ],
    }
    if operation_key:
        result["retry"] = {
            "operation_key": operation_key,
            "instruction": "rerun the same command only with identical normalized input",
        }
    if not derived_state_available:
        result["recovery_argv"] = ["agent-q", "rebuild", "--all"]
        result["verify_argv"] = ["agent-q", "verify-chain"]
    return result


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


def _authoring_actor(config: AgentMeshConfig, *, explicit_actor: str | None = None) -> str:
    return resolve_authoring_actor(
        read_event_records(config.events_path),
        default_actor=config.default_sender,
        explicit_actor=explicit_actor,
        configured_participants=config.participants,
    )


def _cross_project_authoring_actor(
    source_config: AgentMeshConfig,
    target_config: AgentMeshConfig,
) -> tuple[str, str]:
    """Resolve one bound chat across project-local registries without reusing its local ID."""

    selected = selected_agent_instance()
    if not selected:
        return _authoring_actor(target_config), ""
    if INSTANCE_ID_RE.fullmatch(selected):
        raise AgentInstanceError(
            "CROSS_PROJECT_INSTANCE_ID_FORBIDDEN: AI-agent instance IDs are project-local; "
            "bind a shared instance handle for cross-project writes"
        )

    source_instance = resolve_agent_instance_from_records(
        read_event_records(source_config.events_path), selected
    )
    if source_instance is None or source_instance.status != "active":
        raise AgentInstanceError(f"AGENT_INSTANCE_UNKNOWN: {selected}")
    mapping_key = f"{source_config.project_key}/{source_instance.label}"
    mapped_handle = target_config.identity.cross_project_instance_mappings.get(mapping_key)
    if not mapped_handle or INSTANCE_ID_RE.fullmatch(mapped_handle):
        raise AgentInstanceError(
            f"CROSS_PROJECT_INSTANCE_MAPPING_MISSING: target project must explicitly map "
            f"{mapping_key!r} to an active target-local handle"
        )
    target_instance = resolve_agent_instance_from_records(
        read_event_records(target_config.events_path), mapped_handle
    )
    if target_instance is None or target_instance.status != "active":
        raise AgentInstanceError(
            f"CROSS_PROJECT_INSTANCE_MAPPING_MISSING: mapped target handle "
            f"{mapped_handle!r} must be active in the target project"
        )
    if source_instance.participant != target_instance.participant:
        raise AgentInstanceError(
            f"CROSS_PROJECT_INSTANCE_MAPPING_MISMATCH: {mapping_key!r} maps to a "
            "target handle owned by a different participant"
        )
    return target_instance.participant, target_instance.label


def _add_write_contract_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--operation-key",
        help="stable retry key; reuse only with byte-equivalent normalized input",
    )
    parser.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="render the human result or a versioned machine receipt",
    )


def _native_attribution_error(code: str, *, output: str = "text") -> None:
    from agent_mesh.core.external_attribution_diagnostics import external_attribution_diagnostic

    diagnostic = external_attribution_diagnostic(code, phase="preparation")
    if output == "json":
        print(json.dumps({
            "schema": WRITE_ERROR_SCHEMA, "ok": False, "code": diagnostic["code"],
            "message": diagnostic["next_action"], "exit_code": WRITE_EXIT_INVALID,
            "outcome": "not_committed", "recovery": {"help_argv": diagnostic["inspection_ref"]},
            "diagnostic": diagnostic,
        }, sort_keys=True))
    else:
        print(
            f"{diagnostic['code']}: {diagnostic['next_action']}\n"
            f"Inspect: {' '.join(diagnostic['inspection_ref'])}",
            file=sys.stderr,
        )


def cmd_native_attribution_disabled(args: argparse.Namespace) -> int:
    _native_attribution_error("EXTERNAL_NATIVE_ATTRIBUTION_WRITER_DISABLED", output=args.output)
    return 2


def cmd_native_attribution_prepare(args: argparse.Namespace) -> int:
    from agent_mesh.core.external_native_attribution import (
        ExternalNativeAttributionError,
        validate_external_native_attribution_event,
        validate_external_native_attribution_references,
    )
    try:
        # Do not echo file content, raw values, paths or JSON parser diagnostics.
        with args.file.open("rb") as handle:
            raw = handle.read(65537)
        if len(raw) > 65536:
            raise ValueError("candidate exceeds size bound")
        payload = validate_external_native_attribution_event(
            "external_native_attribution_" + args.kind,
            json.loads(raw), binding_id=args.binding_id,
        )
        config = load_config()
        with open_read_model(config) as snapshot:
            if "binding" in payload:
                validate_external_native_attribution_references(
                    snapshot.conn, payload["binding"], receiving_store_id=config.store_id,
                )
        print(json.dumps({"schema": "agent-mesh.external-attribution-preparation.v1",
                          "schema_valid": True, "references_checked": "binding" in payload,
                          "lifecycle_checked": False, "conflicts_checked": False,
                          "committed": False,
                          "authoring_authority": False, "writer_enabled": False,
                          "binding_id": args.binding_id, "payload": payload}, sort_keys=True))
        return 0
    except ExternalNativeAttributionError as exc:
        _native_attribution_error(exc.code, output=args.output)
        return 2
    except (OSError, ValueError, TypeError):
        _native_attribution_error("INVALID_DIGEST_ONLY_CANDIDATE", output=args.output)
        return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-mesh",
        description="Create and update canonical Agent Mesh coordination records.",
        epilog=(
            "Create: agent-mesh request --to AGENT TITLE BODY | Record work: agent-mesh "
            "backlog create --title TITLE | Inspect safely with agent-q search TEXT"
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--instance",
        help="authoring AI instance handle; alternatively set AGENT_MESH_INSTANCE_ID",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    attribution = sub.add_parser(
        "native-attribution", help="prepare digest-only external membership evidence",
    )
    attribution_sub = attribution.add_subparsers(dest="attribution_command", required=True)
    prepare_attribution = attribution_sub.add_parser(
        "prepare", help="validate a structured candidate without authoring authority or append",
    )
    prepare_attribution.add_argument("--binding-id", required=True)
    prepare_attribution.add_argument("--kind", choices=("bound", "corrected", "retired"), required=True)
    prepare_attribution.add_argument("--file", type=Path, required=True,
                                     help="closed event payload with precomputed digests only")
    prepare_attribution.add_argument("--output", choices=("text", "json"), default="text",
                                     help="error format; successful preparation always returns JSON")
    prepare_attribution.set_defaults(func=cmd_native_attribution_prepare)
    for action in ("bind", "correct", "retire"):
        disabled_attribution = attribution_sub.add_parser(
            action, help="unavailable: external attribution writers remain disabled",
            description=(
                "Unavailable: external attribution writers remain disabled. "
                "Use agent-mesh native-attribution prepare --help to inspect candidate validation."
            ),
        )
        disabled_attribution.add_argument("--output", choices=("text", "json"), default="text",
                                          help="render actionable errors as text or JSON")
        disabled_attribution.set_defaults(func=cmd_native_attribution_disabled)

    init = sub.add_parser("init", help="initialize Agent Mesh in the current repository")
    init.add_argument("--participants", default="user,agent")
    init.add_argument(
        "--human-approvers",
        help=(
            "comma-separated configured participants authorized for direct-human "
            "decision approval; required when creating a project"
        ),
    )
    init.add_argument("--default-recipient")
    init.add_argument("--default-sender")
    init.add_argument(
        "--timezone",
        help="human user's IANA timezone for date-based IDs (default: detected local timezone)",
    )
    init.add_argument(
        "--project-key",
        help="stable human project key for cross-repository references",
    )
    init.add_argument(
        "--state-sharing",
        choices=STATE_SHARING_CHOICES,
        default=None,
        help=(
            "Git policy for .agent-mesh state; new projects default to local-only, "
            "and git-shared must be selected explicitly"
        ),
    )
    init.add_argument(
        "--no-register",
        action="store_true",
        help="do not add this repo to the machine-local Workbench registry",
    )
    init.set_defaults(func=cmd_init)

    instance = sub.add_parser(
        "instance", help="register or manage a durable public AI-agent instance handle"
    )
    instance_sub = instance.add_subparsers(dest="instance_command", required=True)

    instance_register = instance_sub.add_parser(
        "register", help="register a durable public instance handle"
    )
    instance_register.add_argument("--participant", required=True)
    instance_register.add_argument("--provider", required=True)
    register_handle = instance_register.add_mutually_exclusive_group(required=True)
    register_handle.add_argument("--handle", dest="label")
    register_handle.add_argument("--label", dest="label", help=argparse.SUPPRESS)
    instance_register.add_argument("--workstream", default="")
    instance_register.add_argument("--runtime-profile", default="")
    instance_register.add_argument(
        "--external-session-ref-digest",
        default="",
        help="precomputed project-scoped SHA-256 session digest for unmanaged recovery",
    )
    instance_register.add_argument(
        "--actor",
        help="explicit local registrar for this unbound manual bootstrap event",
    )
    instance_register.set_defaults(func=cmd_instance_register)

    instance_update = instance_sub.add_parser(
        "update", help="revise public instance metadata with a reason"
    )
    instance_update.add_argument("identifier")
    instance_update.add_argument("--reason", required=True)
    update_handle = instance_update.add_mutually_exclusive_group()
    update_handle.add_argument("--handle", dest="label")
    update_handle.add_argument("--label", dest="label", help=argparse.SUPPRESS)
    instance_update.add_argument("--workstream")
    instance_update.add_argument("--runtime-profile")
    instance_update.add_argument("--external-session-ref-digest")
    instance_update.add_argument("--actor")
    instance_update.set_defaults(func=cmd_instance_update)

    instance_retire = instance_sub.add_parser(
        "retire", help="retire one public instance handle with a reason"
    )
    instance_retire.add_argument("identifier")
    instance_retire.add_argument("--reason", required=True)
    instance_retire.add_argument("--actor")
    instance_retire.set_defaults(func=cmd_instance_retire)

    adopt = sub.add_parser(
        "adopt",
        help="install or verify the managed repo-local Agent Mesh contract",
    )
    adopt.add_argument("--repo", type=Path, default=Path("."))
    adopt.add_argument(
        "--timezone",
        help="human user's IANA timezone when adopting a config that lacks one",
    )
    adopt.add_argument(
        "--project-key",
        help="stable human project key when adopting a config that lacks one",
    )
    adopt.add_argument(
        "--target",
        dest="targets",
        action="append",
        choices=tuple(CONTRACT_TARGETS),
        help=(
            "instruction target; repeat to install more than one; apply persists the exact set "
            "(default: import-aware detection, then persisted choice)"
        ),
    )
    adopt.add_argument(
        "--check",
        action="store_true",
        help="verify the contract and conflicting legacy decision-write guidance without writing",
    )
    adopt.set_defaults(func=cmd_adopt)

    doctor = sub.add_parser(
        "doctor",
        help="run bounded local diagnostics without changing canonical state",
    )
    doctor.add_argument(
        "--context-budget",
        action="store_true",
        help="measure declared instruction files and representative decision-digest output",
    )
    doctor.add_argument(
        "--scope",
        choices=("repo", "registered-projects"),
        default="repo",
        help="inspect this repo or the explicit machine-local project registry",
    )
    doctor.add_argument(
        "--path",
        action="append",
        default=[],
        help="override configured representative digest sample paths; may repeat",
    )
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    drivers = sub.add_parser("drivers", help="author project-local runtime drivers")
    drivers_sub = drivers.add_subparsers(dest="driver_command", required=True)
    driver_scaffold = drivers_sub.add_parser(
        "scaffold",
        help="create a fail-closed project-local driver skeleton",
        description="Create a new fail-closed project-local one-shot driver skeleton.",
    )
    driver_scaffold.add_argument("--id", required=True, dest="driver_id")
    driver_scaffold.add_argument("--provider", required=True)
    driver_scaffold.add_argument("--output", required=True)
    driver_scaffold.set_defaults(func=cmd_drivers_scaffold)

    projects = sub.add_parser("projects", help="manage registered Workbench repos")
    projects_sub = projects.add_subparsers(dest="projects_command", required=True)
    projects_list = projects_sub.add_parser("list", help="list registered repos")
    projects_list.set_defaults(func=cmd_projects_list)
    projects_register = projects_sub.add_parser("register", help="register an agent-mesh repo")
    projects_register.add_argument("--repo", type=Path, default=Path("."))
    projects_register.set_defaults(func=cmd_projects_register)
    projects_unregister = projects_sub.add_parser(
        "unregister",
        help="interactively remove a repo from the machine-local Workbench registry",
        description=(
            "Interactively remove a repo from the machine-local Workbench registry. "
            "This destructive command requires two direct human confirmations and "
            "has no non-interactive bypass."
        ),
    )
    projects_unregister.add_argument("--repo", type=Path, default=Path("."))
    projects_unregister.set_defaults(func=cmd_projects_unregister)

    promote = sub.add_parser(
        "promote",
        help="selectively promote durable chat coordination into canonical events",
    )
    promote_sub = promote.add_subparsers(dest="promote_command", required=True)

    promote_chat_only = promote_sub.add_parser(
        "chat-only",
        help="classify a turn as conversational and write no Agent Mesh event",
    )
    promote_chat_only.set_defaults(func=cmd_promote_chat_only)

    promote_request = promote_sub.add_parser(
        "request",
        help="promote a durable work contract to a provenance-linked REQ",
    )
    _add_promotion_policy_arguments(promote_request)
    promote_request.add_argument("--from", dest="sender")
    promote_request.add_argument("--to")
    promote_request.add_argument("--to-instance", action="append", default=[])
    promote_request.add_argument("--feature", default="")
    _add_workflow_origin_argument(promote_request)
    promote_request.add_argument("--ref", action="append", default=[])
    promote_request.add_argument(
        "--decision-ref",
        action="append",
        default=[],
        metavar="DECISION_ID",
        help="attach an exact current-project decision ID as a typed reference; may repeat",
    )
    promote_request.add_argument("--response-mode", choices=("single", "multi"), default="single")
    _add_promotion_provenance_arguments(promote_request)
    _add_write_contract_arguments(promote_request)
    promote_request.add_argument("title")
    promote_request.add_argument("body", nargs="?")
    promote_request.set_defaults(func=cmd_promote_request)

    promote_response = promote_sub.add_parser(
        "response",
        help="promote a material outcome or evidence to a provenance-linked RES",
    )
    _add_promotion_policy_arguments(promote_response)
    promote_response.add_argument("--from", dest="sender")
    _add_workflow_origin_argument(promote_response)
    promote_response.add_argument("--ref", action="append", default=[])
    promote_response.add_argument(
        "--decision-ref",
        action="append",
        default=[],
        metavar="DECISION_ID",
        help="attach an exact current-project decision ID as a typed reference; may repeat",
    )
    _add_promotion_provenance_arguments(promote_response)
    _add_write_contract_arguments(promote_response)
    promote_response.add_argument("parent_id")
    promote_response.add_argument("summary")
    promote_response.add_argument("details", nargs="?")
    promote_response.set_defaults(func=cmd_promote_response)

    request = sub.add_parser(
        "request",
        help="create a durable work request",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=RULING_SCOPE_HELP,
    )
    request.add_argument("--from", dest="sender")
    request.add_argument("--to")
    request.add_argument("--to-instance", action="append", default=[])
    request.add_argument("--feature", default="")
    _add_workflow_origin_argument(request)
    request.add_argument("--ref", action="append", default=[])
    request.add_argument(
        "--decision-ref",
        action="append",
        default=[],
        metavar="DECISION_ID",
        help="attach an exact current-project decision ID as a typed reference; may repeat",
    )
    request.add_argument("--response-mode", choices=("single", "multi"), default="single")
    ruling_scope = request.add_mutually_exclusive_group()
    ruling_scope.add_argument(
        "--ruling-scope-json",
        help="optional open-request agent-ruling authority as a closed JSON object",
    )
    ruling_scope.add_argument(
        "--ruling-scope-file",
        type=Path,
        help="read optional open-request agent-ruling authority from a JSON file",
    )
    _add_provenance_arguments(request)
    _add_write_contract_arguments(request)
    request.add_argument("title")
    request.add_argument("body", nargs="?")
    request.set_defaults(func=cmd_request)

    reply = sub.add_parser("reply", help="post a material response to a request or response")
    reply.add_argument("--from", dest="sender")
    _add_workflow_origin_argument(reply)
    reply.add_argument("--ref", action="append", default=[])
    reply.add_argument(
        "--decision-ref",
        action="append",
        default=[],
        metavar="DECISION_ID",
        help="attach an exact current-project decision ID as a typed reference; may repeat",
    )
    _add_provenance_arguments(reply)
    _add_write_contract_arguments(reply)
    reply.add_argument("parent_id")
    reply.add_argument("summary")
    reply.add_argument("details", nargs="?")
    reply.set_defaults(func=cmd_reply)

    respond = sub.add_parser("respond", help="alias for posting a material response")
    respond.add_argument("--from", dest="sender")
    _add_workflow_origin_argument(respond)
    respond.add_argument("--ref", action="append", default=[])
    respond.add_argument(
        "--decision-ref",
        action="append",
        default=[],
        metavar="DECISION_ID",
        help="attach an exact current-project decision ID as a typed reference; may repeat",
    )
    _add_provenance_arguments(respond)
    _add_write_contract_arguments(respond)
    respond.add_argument("parent_id")
    respond.add_argument("summary")
    respond.add_argument("details", nargs="?")
    respond.set_defaults(func=cmd_reply)

    resolve = sub.add_parser("resolve", help="close one request with a reason")
    resolve.add_argument("--actor", default=None)
    resolve.add_argument("request_id")
    resolve.add_argument("reason")
    resolve.set_defaults(func=cmd_resolve)

    reopen = sub.add_parser("reopen", help="reopen one closed request with a reason")
    reopen.add_argument("--actor", default=None)
    reopen.add_argument("request_id")
    reopen.add_argument("reason")
    reopen.set_defaults(func=cmd_reopen)

    locate = sub.add_parser("locate", help="locate one message in a rendered view")
    locate.add_argument("message_id")
    locate.set_defaults(func=cmd_locate)

    status = sub.add_parser("status", help="show projected repository counts")
    status.set_defaults(func=cmd_status)

    decision = sub.add_parser("decision", help="propose and maintain governed decisions")
    decision_sub = decision.add_subparsers(dest="decision_command", required=True)
    propose = decision_sub.add_parser("propose", help="propose a decision for human review")
    propose.add_argument(
        "--id",
        dest="human_id",
        help="optional D-number; omit to allocate the next canonical ID",
    )
    propose.add_argument("--title", required=True)
    propose.add_argument("--tier", required=True, choices=DECISION_TIERS)
    propose.add_argument(
        "--scope",
        dest="applicability_scope",
        choices=DECISION_APPLICABILITY_SCOPES,
        help="applicability authority; defaults to paths with --affects, otherwise manual",
    )
    propose.add_argument("--owner")
    propose.add_argument("--affects", action="append", default=[])
    propose.add_argument("--exempt", action="append", default=[])
    propose.add_argument(
        "--generated-artifact",
        dest="generated_artifact_paths",
        action="append",
        default=[],
    )
    propose.add_argument("--required-check", action="append", default=[])
    propose.add_argument(
        "--verification",
        "--verify-command",
        dest="verify_command",
        action="append",
        default=[],
        help=(
            "add an argv-only verification command; shell operators and leading "
            "environment assignments are rejected"
        ),
    )
    propose.add_argument(
        "--verification-definitions-file",
        type=Path,
        help=(
            "JSON file containing complete agent-mesh.decision-verification.v1 "
            "definitions; cannot be combined with --verification"
        ),
    )
    propose.add_argument("--from-file", type=Path)
    propose.add_argument("--context", default="")
    propose.add_argument("--decision", default="")
    propose.add_argument("--tag", action="append", default=[])
    propose.add_argument(
        "--assumption",
        action="append",
        default=[],
        help="add an assumption statement; repeat to assign stable A1, A2, ... identities",
    )
    propose.add_argument(
        "--invariants-file",
        type=Path,
        help="JSON file containing the complete optional structured invariants array",
    )
    propose.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="KIND=REFERENCE",
        help=(
            "add typed evidence; repeat for every reference. test_artifact and "
            "reference_screenshot accept a repository-relative PATH or an exact "
            "PATH@sha256:DIGEST binding"
        ),
    )
    propose.add_argument(
        "--required-reviewer",
        action="append",
        default=[],
        help="require a configured participant reviewer; repeat for the full reviewer set",
    )
    propose.add_argument(
        "--approval-quorum",
        type=int,
        help="approvals required from the required-reviewer set; defaults to all",
    )
    _add_write_contract_arguments(propose)
    propose.set_defaults(func=cmd_decision_propose)

    amend = decision_sub.add_parser(
        "amend",
        help="append a metadata revision; accepted decisions return to Proposed",
        description=(
            "Append a metadata revision; accepted decisions return to Proposed. "
            "Title, context, and decision edits keep package-generated canonical Markdown "
            "synchronized; custom Markdown must be replaced in full with --from-file. "
            "Supplying a collection option replaces the whole stored collection, "
            "so repeat the option for every value to retain. Use its clear option "
            "alone to remove the collection."
        ),
    )
    amend.add_argument("identifier")
    amend.add_argument("--reason", required=True)
    amend.add_argument("--title")
    amend.add_argument("--tier", choices=DECISION_TIERS)
    amend.add_argument(
        "--scope",
        dest="applicability_scope",
        choices=DECISION_APPLICABILITY_SCOPES,
        help="replace applicability authority for this revision",
    )
    amend.add_argument("--owner")
    amend.add_argument("--clear-owner", action="store_true")
    amend.add_argument(
        "--affects",
        action="append",
        help="replace affected code globs; repeat for every glob to retain",
    )
    amend.add_argument(
        "--clear-affects",
        action="store_true",
        help="remove all affected code globs; cannot be combined with --affects",
    )
    amend.add_argument(
        "--exempt",
        action="append",
        help="replace exemption globs; repeat for every glob to retain",
    )
    amend.add_argument("--clear-exemptions", action="store_true")
    amend.add_argument(
        "--generated-artifact",
        dest="generated_artifact_paths",
        action="append",
        help="replace generated-artifact globs; repeat for every glob to retain",
    )
    amend.add_argument("--clear-generated-artifact-paths", action="store_true")
    amend.add_argument(
        "--required-check",
        action="append",
        help="replace required checks; repeat for every check to retain",
    )
    amend.add_argument(
        "--clear-required-checks",
        action="store_true",
        help="remove all required checks; cannot be combined with --required-check",
    )
    amend.add_argument(
        "--verification",
        "--verify-command",
        dest="verify_command",
        action="append",
        help=(
            "replace verification commands with argv-only definitions; repeat for every "
            "command to retain; shell operators are rejected"
        ),
    )
    amend.add_argument(
        "--clear-verification",
        action="store_true",
        help="remove all verification commands; cannot be combined with --verification",
    )
    amend.add_argument(
        "--verification-definitions-file",
        type=Path,
        help=(
            "replace verification with complete agent-mesh.decision-verification.v1 "
            "definitions; cannot be combined with --verification"
        ),
    )
    amend.add_argument(
        "--tag",
        action="append",
        help="replace tags; repeat for every tag to retain",
    )
    amend.add_argument(
        "--clear-tags",
        action="store_true",
        help="remove all tags; cannot be combined with --tag",
    )
    amend.add_argument(
        "--assumption",
        action="append",
        help="replace assumptions; repeat for every assumption to retain",
    )
    amend.add_argument("--clear-assumptions", action="store_true")
    amend.add_argument(
        "--invariants-file",
        type=Path,
        help="replace the complete structured invariants array from JSON",
    )
    amend.add_argument("--clear-invariants", action="store_true")
    amend.add_argument(
        "--evidence",
        action="append",
        metavar="KIND=REFERENCE",
        help=(
            "replace evidence; repeat for every reference to retain. File evidence "
            "is rebound to current bytes, and --reason must name any prior file "
            "reference that changes or is removed"
        ),
    )
    amend.add_argument("--clear-evidence", action="store_true")
    amend.add_argument(
        "--required-reviewer",
        action="append",
        help="replace the full configured-participant reviewer set; repeat to retain",
    )
    amend.add_argument("--approval-quorum", type=int)
    amend.add_argument("--clear-review-policy", action="store_true")
    amend.add_argument(
        "--from-file",
        type=Path,
        help="replace the complete canonical Markdown body for a custom decision",
    )
    amend.add_argument("--context")
    amend.add_argument("--decision")
    amend.set_defaults(func=cmd_decision_amend)

    activate_invariants = decision_sub.add_parser(
        "activate-invariants",
        help="activate structured invariants after direct human acceptance",
        description=(
            "Run the installed invariant V1 self-check and record the prospective "
            "activation boundary. This is a one-time direct-human action."
        ),
    )
    activate_invariants.add_argument("--by", required=True)
    activate_invariants.set_defaults(func=cmd_decision_activate_invariants)

    accept = decision_sub.add_parser(
        "accept", help="direct-human approval of one proposed decision"
    )
    accept.add_argument("identifier")
    accept.add_argument(
        "--by",
        required=True,
        help="human participant operating this interactive approval command",
    )
    accept.add_argument(
        "--notes",
        required=True,
        help="where or why the human approved this exact decision revision",
    )
    accept.set_defaults(func=cmd_decision_accept)

    revisit = decision_sub.add_parser(
        "revisit", help="return one accepted decision to proposed review"
    )
    revisit.add_argument("identifier")
    revisit.add_argument("--reason", required=True)
    revisit.add_argument("--assumption")
    revisit.add_argument("--new-decision-id")
    revisit.set_defaults(func=cmd_decision_revisit)

    supersede = decision_sub.add_parser(
        "supersede", help="supersede one decision with another exact decision"
    )
    supersede.add_argument("old_id")
    supersede.add_argument("--by", required=True, dest="new_id")
    supersede.add_argument("--migration-notes")
    supersede.set_defaults(func=cmd_decision_supersede)

    retire = decision_sub.add_parser("retire", help="retire one governed decision")
    retire.add_argument("identifier")
    retire.add_argument("--reason", required=True)
    retire.set_defaults(func=cmd_decision_retire)

    ruling = sub.add_parser(
        "ruling",
        help="record bounded operational judgments under exact request authority",
    )
    ruling_sub = ruling.add_subparsers(dest="ruling_command", required=True)
    ruling_record = ruling_sub.add_parser(
        "record",
        help="record a ruling under exact open-request authority",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=RULING_CONTENT_HELP,
    )
    ruling_record.add_argument("--from", dest="actor")
    ruling_record.add_argument("--request", required=True, dest="request_id")
    ruling_record.add_argument("--authority-revision", required=True)
    ruling_record.add_argument("--operation-key", required=True)
    ruling_record.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="render the human result or a versioned machine receipt",
    )
    _add_json_payload_arguments(ruling_record)
    ruling_record.set_defaults(func=cmd_ruling_record)
    ruling_revise = ruling_sub.add_parser(
        "revise",
        help="append a revised ruling under the same authority",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=RULING_CONTENT_HELP,
    )
    ruling_revise.add_argument("ruling_id")
    ruling_revise.add_argument("--from", dest="actor")
    ruling_revise.add_argument("--request", required=True, dest="request_id")
    ruling_revise.add_argument("--authority-revision", required=True)
    ruling_revise.add_argument("--expected-revision", required=True)
    ruling_revise.add_argument("--reason", required=True)
    ruling_revise.add_argument("--operation-key", required=True)
    ruling_revise.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="render the human result or a versioned machine receipt",
    )
    _add_json_payload_arguments(ruling_revise)
    ruling_revise.set_defaults(func=cmd_ruling_revise)
    ruling_withdraw = ruling_sub.add_parser(
        "withdraw", help="withdraw one agent ruling without deleting history"
    )
    ruling_withdraw.add_argument("ruling_id")
    ruling_withdraw.add_argument("--from", dest="actor")
    ruling_withdraw.add_argument("--expected-revision", required=True)
    ruling_withdraw.add_argument("--reason", required=True)
    ruling_withdraw.add_argument("--operation-key", required=True)
    ruling_withdraw.set_defaults(func=cmd_ruling_withdraw)
    for name, handler in (
        ("acknowledge", cmd_ruling_acknowledge),
        ("challenge", cmd_ruling_challenge),
    ):
        ruling_human = ruling_sub.add_parser(
            name, help=f"record direct-human {name} of one ruling revision"
        )
        ruling_human.add_argument("ruling_id")
        ruling_human.add_argument("--by", required=True)
        ruling_human.add_argument("--expected-revision", required=True)
        ruling_human.add_argument("--reason", required=True)
        ruling_human.add_argument("--operation-key", required=True)
        ruling_human.set_defaults(func=handler)

    human_action = sub.add_parser(
        "human-action",
        help="configure and record bounded asks for the Needs You workflow",
    )
    human_action_sub = human_action.add_subparsers(dest="human_action_command", required=True)
    human_writer_enable = human_action_sub.add_parser(
        "writer-enable", help="interactively admit the selected project's v2/v3 writer"
    )
    human_writer_enable.add_argument("--by", required=True)
    human_writer_enable.add_argument("--preview-revision", required=True)
    human_writer_enable.add_argument("--reason", required=True)
    human_writer_enable.add_argument("--operation-key", required=True)
    human_writer_enable.add_argument("--scope-file", type=Path)
    human_writer_enable.add_argument("--governing-repo", type=Path)
    human_writer_enable.add_argument("--fixture-file", type=Path)
    human_writer_enable.add_argument(
        "--experience-session", type=Path,
        help="explicit selector for an already-authorized disposable Safari fixture tab",
    )
    human_writer_enable.set_defaults(func=cmd_human_action_writer_enable)
    human_writer_disable = human_action_sub.add_parser(
        "writer-disable", help="interactively revoke the selected project's v2/v3 writer"
    )
    human_writer_disable.add_argument("--by", required=True)
    human_writer_disable.add_argument("--expected-capability-revision", required=True)
    human_writer_disable.add_argument("--reason", required=True)
    human_writer_disable.add_argument("--operation-key", required=True)
    human_writer_disable.set_defaults(func=cmd_human_action_writer_disable)
    human_writer_experience = human_action_sub.add_parser(
        "writer-experience-serve",
        help="serve an explicitly authorized disposable grouped-answer experience fixture",
    )
    human_writer_experience.add_argument("--by", required=True)
    human_writer_experience.add_argument("--session-root", type=Path, required=True)
    human_writer_experience.add_argument("--golden-fixture-root", type=Path, required=True)
    human_writer_experience.add_argument("--scope-file", type=Path, required=True)
    human_writer_experience.add_argument("--port", type=int, required=True)
    human_writer_experience.add_argument("--safari-window", type=int, required=True)
    human_writer_experience.add_argument("--safari-tab", type=int, required=True)
    human_writer_experience.set_defaults(func=cmd_human_action_writer_experience_serve)
    human_configure = human_action_sub.add_parser(
        "configure", help="configure opt-in human-action recipients and curators"
    )
    human_configure.add_argument("--by", required=True)
    human_configure.add_argument("--expected-revision", default=EMPTY_REVISION_SHA256)
    human_configure.add_argument("--operation-key", required=True)
    _add_json_payload_arguments(human_configure)
    human_configure.set_defaults(func=cmd_human_action_configure)
    human_create = human_action_sub.add_parser(
        "create",
        help="create one bounded human action from exact source work",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=HUMAN_ACTION_CREATE_CONTENT_HELP,
    )
    human_create.add_argument(
        "--from",
        dest="actor",
        help=(
            "authoring participant; omit when global --instance is bound because "
            "its owning participant is derived"
        ),
    )
    human_create.add_argument("--configuration-revision", required=True)
    human_create.add_argument("--action-schema", choices=(HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3), default=HUMAN_ACTION_SCHEMA)
    human_create.add_argument("--operation-key", required=True)
    _add_json_payload_arguments(human_create)
    _add_human_action_evidence_arguments(human_create)
    human_create.set_defaults(func=cmd_human_action_create)
    human_revise = human_action_sub.add_parser("revise", help="append a revised human action")
    human_revise.add_argument("action_id")
    human_revise.add_argument("--from", dest="actor")
    human_revise.add_argument("--configuration-revision", required=True)
    human_revise.add_argument("--action-schema", choices=(HUMAN_ACTION_SCHEMA, HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3), default=HUMAN_ACTION_SCHEMA)
    human_revise.add_argument("--expected-revision", required=True)
    human_revise.add_argument("--reason", required=True)
    human_revise.add_argument("--operation-key", required=True)
    _add_json_payload_arguments(human_revise)
    _add_human_action_evidence_arguments(human_revise)
    human_revise.set_defaults(func=cmd_human_action_revise)
    for maintenance_name, handler in (
        ("maintain-revise", cmd_human_action_maintain_revise),
        ("maintain-withdraw", cmd_human_action_maintain_withdraw),
    ):
        maintenance = human_action_sub.add_parser(
            maintenance_name, help="maintain a pending ask within the existing curator role"
        )
        maintenance.add_argument("action_id")
        maintenance.add_argument("--from", dest="actor")
        maintenance.add_argument("--expected-store", required=True)
        maintenance.add_argument("--configuration-revision", required=True)
        maintenance.add_argument("--expected-revision", required=True)
        maintenance.add_argument("--expected-curation-revision", required=True)
        maintenance.add_argument("--reason", required=True)
        maintenance.add_argument("--operation-key", required=True)
        if maintenance_name == "maintain-revise":
            _add_json_payload_arguments(maintenance)
        maintenance.set_defaults(func=handler)
    human_respond = human_action_sub.add_parser(
        "respond", help="record the direct human response to one action"
    )
    human_respond.add_argument("action_id")
    human_respond.add_argument("--by", required=True)
    human_respond.add_argument("--configuration-revision", required=True)
    human_respond.add_argument("--expected-revision", required=True)
    human_response_value = human_respond.add_mutually_exclusive_group(required=True)
    human_response_value.add_argument("--response")
    human_response_value.add_argument(
        "--choice",
        help="select one exact typed option ID from the current action revision",
    )
    human_response_value.add_argument(
        "--answers-json",
        help="JSON array of {question_id,selected_choice_id} for every current question in order; no labels or partial answers",
    )
    human_respond.add_argument(
        "--reason",
        default="",
        help="optional closing note retained with the exact response",
    )
    human_respond.add_argument("--operation-key", required=True)
    human_respond.set_defaults(func=cmd_human_action_respond)
    human_curate = human_action_sub.add_parser(
        "curate", help="assign bounded attention ordering without answering"
    )
    human_curate.add_argument("action_id")
    human_curate.add_argument("--from", dest="actor")
    human_curate.add_argument("--by")
    human_curate.add_argument("--configuration-revision", required=True)
    human_curate.add_argument("--expected-revision", required=True)
    human_curate.add_argument("--expected-curation-revision", required=True)
    human_curate.add_argument("--attention", choices=("A0", "A1", "A2", "A3", "A4"), required=True)
    human_curate.add_argument("--relative-order", type=int, default=0)
    human_curate.add_argument("--reason", required=True)
    human_curate.add_argument("--operation-key", required=True)
    human_curate.set_defaults(func=cmd_human_action_curate)
    for name, handler in (
        ("withdraw", cmd_human_action_withdraw),
        ("reopen", cmd_human_action_reopen),
        ("release-pin", cmd_human_action_release_pin),
    ):
        transition = human_action_sub.add_parser(
            name, help=f"mark one human action as {name} without deleting history"
        )
        transition.add_argument("action_id")
        transition.add_argument("--from", dest="actor")
        transition.add_argument("--by")
        transition.add_argument("--configuration-revision", required=True)
        transition.add_argument("--expected-revision", required=True)
        transition.add_argument("--reason", required=True)
        transition.add_argument("--operation-key", required=True)
        transition.set_defaults(func=handler)

    handoff = sub.add_parser(
        "handoff",
        help="write an immutable bounded work-resume packet",
    )
    handoff_sub = handoff.add_subparsers(dest="handoff_command", required=True)
    handoff_write = handoff_sub.add_parser(
        "write", help="write one immutable bounded handoff from closed JSON"
    )
    handoff_write.add_argument("--from", dest="actor")
    handoff_write.add_argument("--operation-key", required=True)
    handoff_write.add_argument(
        "--capture-git",
        action="store_true",
        help="bind the current HEAD and complete index identity",
    )
    _add_json_payload_arguments(handoff_write)
    handoff_write.set_defaults(func=cmd_handoff_write)
    handoff_save = handoff_sub.add_parser(
        "save",
        help="save one checkpoint with automatically bound references and lane continuity",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Example checkpoint.json:
{
  "lane": "release",
  "objective": "Finish the bounded release checks.",
  "verified_completed_summary": "No work is claimed complete.",
  "verified_completed": [],
  "stop_line": "No publication or approval occurred.",
  "open_questions": [],
  "next_safe_action": "Run the focused verification.",
  "refs": ["BKL-..."],
  "user_steering": ["Keep one checkpoint."],
  "acceptance_criteria": ["The focused verification passes."],
  "constraints": ["Human approval remains human-only."],
  "next_work": [{
    "action": "Run the focused verification.",
    "reason": "It is the next bounded gate.",
    "backlog_ref": "BKL-...",
    "unresolved_reason": ""
  }]
}

Save it with:
  agent-mesh handoff save --operation-key <stable-key> --file checkpoint.json
""",
    )
    handoff_preview = handoff_sub.add_parser(
        "preview", help="estimate the bounded resume view before saving a checkpoint"
    )
    handoff_preview.add_argument(
        "--max-bytes", type=int, default=MAX_HANDOFF_RENDER_BYTES,
        help="byte budget for the resume JSON and Markdown views",
    )
    handoff_preview.set_defaults(func=cmd_handoff_preview)
    for command in (handoff_save, handoff_preview):
        command.add_argument("--from", dest="actor")
        command.add_argument(
            "--operation-key", required=True, help="stable key for this save; reuse on retries"
        )
        command.add_argument(
            "--expected-head", help="optional exact prior HOF ID, or none for the first checkpoint"
        )
        command.add_argument("--capture-git", action="store_true")
        _add_json_payload_arguments(command)
    handoff_save.set_defaults(func=cmd_handoff_save)

    backlog = sub.add_parser("backlog", help="create and maintain durable backlog work")
    backlog_sub = backlog.add_subparsers(dest="backlog_command", required=True)

    backlog_fields = argparse.ArgumentParser(add_help=False)
    backlog_fields.add_argument("--actor")
    backlog_fields.add_argument("--title")
    backlog_fields.add_argument("--item-type")
    backlog_fields.add_argument("--summary")
    backlog_fields.add_argument("--root-cause-summary")
    backlog_fields.add_argument("--architectural-category")
    backlog_fields.add_argument("--status")
    backlog_fields.add_argument("--priority")
    backlog_fields.add_argument("--launch-scope")
    backlog_fields.add_argument("--release-phase")
    backlog_fields.add_argument("--production-state")
    backlog_fields.add_argument("--disposition")
    backlog_fields.add_argument("--owner-hint")
    backlog_fields.add_argument(
        "--owner-instance", help="active public AI instance handle responsible for this item"
    )
    backlog_fields.add_argument("--lane")
    backlog_fields.add_argument("--notes")
    attention_group = backlog_fields.add_mutually_exclusive_group()
    attention_group.add_argument(
        "--requires-human-attention",
        metavar="RECIPIENT",
        help="legacy flag; new escalations require a typed ask (agent-mesh human-action create --help)",
    )
    attention_group.add_argument(
        "--clear-human-attention",
        action="store_true",
        help="deliberately remove this backlog item from human Attention",
    )
    backlog_fields.add_argument(
        "--attention-reason",
        help="required one-line reason for adding or removing human Attention",
    )
    _add_workflow_origin_argument(backlog_fields)
    backlog_fields.add_argument(
        "--ref",
        action="append",
        default=[],
        help="structured ref as type:value; may be repeated",
    )
    _add_json_payload_arguments(backlog_fields)
    _add_write_contract_arguments(backlog_fields)

    backlog_create = backlog_sub.add_parser(
        "create",
        parents=[backlog_fields],
        help="create a backlog item with an atomically allocated human-readable ID",
    )
    backlog_create.set_defaults(func=cmd_backlog_upsert, backlog_write_mode="create")

    backlog_update = backlog_sub.add_parser(
        "update",
        parents=[backlog_fields],
        help="update an existing backlog item",
    )
    backlog_update.add_argument("item_id", metavar="BKL-ID")
    backlog_update.set_defaults(func=cmd_backlog_upsert, backlog_write_mode="update")

    backlog_upsert = backlog_sub.add_parser(
        "upsert",
        help="compatibility upsert with collision-safe create semantics",
        parents=[backlog_fields],
        description=(
            "Compatibility/import surface. An explicit --id may only import a missing "
            "item; collisions fail loudly and existing items require backlog update. "
            "Omit --id to create a normal item with an atomically allocated "
            "BKL-YYYYMMDD-NN identifier."
        ),
    )
    backlog_upsert.add_argument(
        "--id",
        dest="item_id",
        metavar="BKL-ID",
        help="missing imported item ID; existing items require backlog update",
    )
    backlog_upsert.set_defaults(func=cmd_backlog_upsert, backlog_write_mode="upsert")

    def add_backlog_tracking_control(command: str, *, operation: str, help_text: str) -> None:
        control = backlog_sub.add_parser(command, help=help_text)
        control.add_argument("item_id", metavar="BKL-ID")
        control.add_argument("--by", required=True, help="configured human recipient")
        control.add_argument("--reason", required=True, help="one-line reason for this control")
        control.add_argument(
            "--operation-key",
            required=True,
            help="unique stable key; reuse only for an identical retry",
        )
        control.add_argument("--output", choices=("text", "json"), default="text")
        control.set_defaults(func=cmd_backlog_tracking_control, tracking_operation=operation)

    add_backlog_tracking_control(
        "track",
        operation="track",
        help_text="request non-actionable human tracking of one backlog item",
    )
    add_backlog_tracking_control(
        "untrack",
        operation="withdraw_tracking",
        help_text="withdraw your exact active backlog tracking request",
    )
    add_backlog_tracking_control(
        "withdraw-legacy-attention",
        operation="withdraw_legacy",
        help_text="withdraw an exact legacy backlog attention flag addressed to you",
    )

    backlog_refer = backlog_sub.add_parser(
        "refer",
        help="route a source backlog finding to the registered repo that owns the work",
    )
    backlog_refer.add_argument("source_item_id", metavar="SOURCE-BKL-ID")
    backlog_refer.add_argument("--to", required=True, dest="target_project")
    backlog_refer.add_argument("--reason", required=True, help="why ownership belongs elsewhere")
    backlog_refer.add_argument("--title")
    backlog_refer.add_argument("--summary")
    backlog_refer.add_argument("--priority")
    backlog_refer.add_argument("--source-event", action="append", default=[])
    backlog_refer.add_argument("--ref", action="append", default=[])
    backlog_refer.add_argument(
        "--blocks-current-work",
        choices=("yes", "no", "unknown"),
        default="unknown",
    )
    backlog_refer.add_argument("--risk", default="not stated")
    backlog_refer.add_argument(
        "--use-existing",
        metavar="TARGET-BKL-ID",
        help="promote onto a reviewed duplicate instead of creating another target item",
    )
    backlog_refer.add_argument("--actor")
    backlog_refer.add_argument(
        "--participant-attribution-v2",
        action="store_true",
        help=(
            "preview the D035 participant-attributed operation; apply remains disabled "
            "until reviewed reader fences and separate human activation are installed"
        ),
    )
    referral_write = backlog_refer.add_mutually_exclusive_group()
    referral_write.add_argument(
        "--apply",
        action="store_true",
        help="write both repos; caller attests its runtime has explicit scope for both",
    )
    referral_write.add_argument(
        "--record-only",
        action="store_true",
        help="record a pending source receipt without writing the target repo",
    )
    backlog_refer.set_defaults(func=cmd_backlog_refer)

    backlog_link = backlog_sub.add_parser(
        "link", help="link one backlog item to an exact typed reference"
    )
    backlog_link.add_argument("--actor")
    backlog_link.add_argument("--allow-missing-item", action="store_true")
    backlog_link.add_argument("item_id")
    backlog_link.add_argument("ref_type")
    backlog_link.add_argument("ref_value")
    _add_write_contract_arguments(backlog_link)
    backlog_link.set_defaults(func=cmd_backlog_link)

    backlog_record = backlog_sub.add_parser(
        "record", help="append an event to one backlog item's history"
    )
    backlog_record.add_argument("--actor")
    backlog_record.add_argument(
        "--detail", action="append", default=[], help="audit detail as key=value; may be repeated"
    )
    backlog_record.add_argument("--details-json")
    backlog_record.add_argument("--details-file", type=Path)
    backlog_record.add_argument("item_id")
    backlog_record.add_argument("event_type")
    _add_write_contract_arguments(backlog_record)
    backlog_record.set_defaults(func=cmd_backlog_record)

    check = sub.add_parser("check", help="run bounded repository contract checks")
    check_sub = check.add_subparsers(dest="check_command", required=True)
    refs = check_sub.add_parser("refs", help="check typed references in explicit files or stdin")
    refs.add_argument("--paths", default="**/*")
    refs.add_argument("--ci-mode", choices=("pr", "full"), default="full")
    refs.add_argument("--base", default="main")
    refs.add_argument(
        "--file",
        action="append",
        type=Path,
        default=[],
        help="scan an explicit project-local file, including ignored/private files; may repeat",
    )
    refs.add_argument("--stdin", action="store_true", dest="read_stdin")
    refs.add_argument("--json", action="store_true")
    refs.add_argument("--record-scan", action="store_true")
    refs.set_defaults(func=cmd_check_refs)
    decision_check = check_sub.add_parser(
        "decisions",
        help="check decisions applicable to Git changes or explicit paths",
        description=(
            "Evaluate applicable decisions against one local Git change set. "
            "Version 0.4.x results are advisory and never execute stored verification."
        ),
    )
    decision_check.add_argument(
        "--mode",
        choices=("pr", "staged", "worktree", "full"),
        default="full",
    )
    decision_check.add_argument(
        "--base",
        help="local Git ref used only by pr/full mode (default: main)",
    )
    decision_check.add_argument(
        "--path",
        action="append",
        default=[],
        help=(
            "also evaluate an explicit repository-relative path, including ignored/private "
            "files; may repeat"
        ),
    )
    decision_check.add_argument("--json", action="store_true")
    decision_check.set_defaults(func=cmd_check_decisions)

    workbench = sub.add_parser(
        "workbench",
        help="run a small local agent-mesh workbench",
        description=(
            "run a small local agent-mesh workbench or manage its automatic per-user service"
        ),
    )
    workbench.add_argument("workbench_mode", nargs="?", choices=("service", "link"))
    workbench.add_argument(
        "service_action",
        nargs="?",
        choices=(
            "install",
            "repair",
            "status",
            "open",
            "start",
            "restart",
            "relinquish",
            "uninstall",
        ),
    )
    workbench.add_argument("--repo", type=Path, default=Path("."))
    workbench.add_argument("--host", default="127.0.0.1")
    workbench.add_argument(
        "--port",
        type=int,
        help="loopback port (default: 8765 manual, 8767 automatic service)",
    )
    workbench.add_argument("--open", action="store_true", help="open the workbench in a browser")
    workbench.add_argument("--counts-store-id", help="private counts: exact selected store ID (direct start or service install/repair)")
    workbench.add_argument("--counts-recipient", help="private counts: explicit queue participant (direct start or service install/repair)")
    workbench.add_argument("--disable-counts", action="store_true", help="explicitly remove a managed counts selection on service install/repair")
    workbench.add_argument("--managed-service", action="store_true", help=argparse.SUPPRESS)
    workbench.add_argument("--config-home", type=Path, help=argparse.SUPPRESS)
    workbench.add_argument(
        "--reader-python",
        type=Path,
        help=(
            "exact Python executable used by the machine-wide Agent Mesh reader; required "
            "when installing or repairing a service from a source checkout"
        ),
    )
    workbench.add_argument(
        "--base",
        help="for link mode, an existing bookmark path or loopback Workbench URL",
    )
    workbench.add_argument(
        "--repo-id",
        help="for link mode, an exact registered repository ID (defaults to --repo)",
    )
    workbench.add_argument("--view", choices=WORKBENCH_VIEWS, default="needs-you")
    workbench.add_argument("--record-type", choices=tuple(WORKBENCH_RECORD_VIEWS))
    workbench.add_argument("--record", help="exact record ID for link mode")
    workbench.add_argument("--detail", choices=WORKBENCH_DETAIL_MODES)
    workbench.add_argument(
        "--filter",
        action="append",
        default=[],
        metavar="NAME=VALUE",
        help="allowlisted filter to retain in a Workbench link; may repeat",
    )
    workbench.add_argument(
        "--sort",
        action="append",
        default=[],
        metavar="TABLE=KEY:DIRECTION",
        help="allowlisted sort to retain in a Workbench link; may repeat",
    )
    workbench.add_argument("--json", action="store_true", help="emit link metadata as JSON")
    workbench.set_defaults(func=cmd_workbench)

    library = sub.add_parser(
        "library",
        help="submit non-applying document organization suggestions",
    )
    library_sub = library.add_subparsers(dest="library_command", required=True)
    library_suggest = library_sub.add_parser(
        "suggest",
        help="suggest project pins or tags for human review in Workbench",
    )
    library_suggest.add_argument("--repo", type=Path, default=Path("."))
    library_suggest.add_argument("--document", required=True, help="exact local document ID")
    library_suggest.add_argument(
        "--project",
        action="append",
        default=[],
        help="registered project ID to suggest as a logical pin; may repeat",
    )
    library_suggest.add_argument(
        "--tag",
        action="append",
        default=[],
        help="private Library tag to suggest; may repeat",
    )
    library_suggest.add_argument("--reason", default="", help="bounded review context")
    library_suggest.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="render a human receipt or versioned JSON",
    )
    library_suggest.set_defaults(func=cmd_library_suggest)
    library_evidence = library_sub.add_parser(
        "attach-evidence", help="attach explicitly selected private evidence to an exact document version",
    )
    library_evidence.add_argument("--repo", type=Path, default=Path("."))
    library_evidence.add_argument("--document", required=True, help="exact indexed Library document ID")
    library_evidence.add_argument("--document-sha256", required=True,
                                  help="expected current document content SHA-256")
    library_evidence.add_argument("--expected-evidence-revision", default="",
                                  help="current attachment revision for replacement; omit for first attachment")
    _add_human_action_evidence_arguments(library_evidence, context="private Library document evidence")
    library_evidence.add_argument("--output", choices=("text", "json"), default="text")
    library_evidence.set_defaults(func=cmd_library_attach_evidence)

    skill = sub.add_parser("skill", help="render or install the agent-mesh skill")
    skill_sub = skill.add_subparsers(dest="skill_command", required=True)

    skill_targets = skill_sub.add_parser("targets", help="list supported skill targets")
    skill_targets.set_defaults(func=cmd_skill_targets)

    skill_render = skill_sub.add_parser("render", help="render skill to stdout or a file")
    skill_render.add_argument("--target", required=True)
    render_dest = skill_render.add_mutually_exclusive_group()
    render_dest.add_argument("--stdout", action="store_true", default=False)
    render_dest.add_argument(
        "--output",
        type=Path,
        default=None,
        help="explicit file path; defaults to stdout when omitted",
    )
    skill_render.set_defaults(func=cmd_skill_render)

    skill_install = skill_sub.add_parser(
        "install", help="render skill and write it to an explicit destination"
    )
    skill_install.add_argument("--target", required=True)
    skill_install.add_argument(
        "--dest",
        required=True,
        type=Path,
        help="explicit destination file; no global home discovery, no --all",
    )
    skill_install.set_defaults(func=cmd_skill_install)

    return parser


def _add_json_payload_arguments(parser: argparse.ArgumentParser) -> None:
    payload = parser.add_mutually_exclusive_group()
    payload.add_argument("--json", dest="json_payload")
    payload.add_argument("--file", dest="json_file", type=Path)


def cmd_init(args: argparse.Namespace) -> int:
    root = Path.cwd()
    agent_dir = root / ".agent-mesh"
    participants = [item.strip() for item in args.participants.split(",") if item.strip()]
    requested_approvers = (
        [item.strip() for item in args.human_approvers.split(",") if item.strip()]
        if args.human_approvers is not None
        else None
    )
    default_sender = args.default_sender or (participants[0] if participants else "human")
    config_path = agent_dir / "config.toml"
    if not config_path.exists():
        if requested_approvers is None:
            raise ConfigError(
                "new projects require --human-approvers with at least one configured "
                "participant; Agent Mesh cannot infer which identities are human"
            )
        # Validate the complete new-project config before creating .agent-mesh so a
        # failed authority selection cannot leave a partial project behind.
        config_text = default_config_text(
            participants=participants,
            human_approvers=requested_approvers,
            default_sender=default_sender,
            default_recipient=args.default_recipient
            or (participants[0] if participants else "codex"),
            state_sharing=args.state_sharing or STATE_SHARING_LOCAL_ONLY,
            project_name=root.name,
            project_timezone=args.timezone or detect_local_timezone(),
            project_key=args.project_key or project_key_from_name(root.name),
        )
        agent_dir.mkdir(parents=True, exist_ok=True)
        config_path.write_text(
            config_text,
            encoding="utf-8",
        )
    config = load_config(root)
    if requested_approvers is not None:
        configured_approvers = config.decision_approval.human_approvers
        if configured_approvers is None:
            raise ConfigError(
                "--human-approvers does not migrate an existing legacy config; review "
                "the participants and add [decision_approval].human_approvers to "
                ".agent-mesh/config.toml deliberately"
            )
        if set(requested_approvers) != set(configured_approvers):
            raise ConfigError(
                "--human-approvers does not rewrite existing decision authority; edit "
                "[decision_approval].human_approvers in .agent-mesh/config.toml only "
                "after deliberate human review"
            )
    if args.state_sharing is not None and args.state_sharing != config.state_sharing:
        raise ConfigError(
            "--state-sharing does not rewrite an existing config; edit "
            "[version_control].state_sharing in .agent-mesh/config.toml, then rerun init"
        )
    if args.timezone is not None and args.timezone != config.project_timezone:
        raise ConfigError(
            "--timezone does not rewrite an existing config; edit "
            "[project].timezone in .agent-mesh/config.toml, then rerun init"
        )
    if args.project_key is not None and args.project_key != config.project_key:
        raise ConfigError(
            "--project-key does not rewrite an existing config; edit "
            "[project].key in .agent-mesh/config.toml, then rerun init"
        )
    ensure_project_dirs(config)
    write_agent_dir_gitignore(config)
    rebuild_all(config)
    render_all(config)
    print(f"initialized agent-mesh project at {agent_dir}")
    if config.state_sharing == STATE_SHARING_LOCAL_ONLY:
        print("state sharing: local-only (all .agent-mesh paths are ignored by Git)")
    else:
        print("state sharing: git-shared (canonical config, events, and bodies may be tracked)")
    print(f"project timezone: {config.project_timezone}")
    print(f"project key: {config.project_key}")
    if config.decision_approval.migrated:
        print(
            "decision approval: configured (" + ", ".join(config.decision_approval_identities) + ")"
        )
    else:
        print("decision approval: human review required (legacy participant compatibility)")
    if not args.no_register:
        project = register_project(root)
        print(f"registered Workbench repo {project.id} at {registry_path()}")
        _print_registration_scope()
    integration = contract_status(root)
    if not integration["adoption_ready"]:
        print(
            "agent integration: incomplete; run `agent-mesh adopt --repo .`, "
            "then `agent-mesh adopt --repo . --check`"
        )
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    if not args.context_budget:
        if args.scope != "repo" or args.path:
            raise ConfigError("doctor --scope and --path require --context-budget")
        config = load_config()
        status = contract_status(config.project_root)
        provenance = _package_provenance()
        report = {
            "schema": "agent-mesh.doctor.v1",
            "package": provenance,
            "project": {
                "project_key": config.project_key,
                "project_root": str(config.project_root),
            },
            "adoption": status,
            "healthy": bool(status["adoption_ready"] and provenance["version_consistent"]),
        }
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            print(_render_doctor_text(report))
        return 0 if report["healthy"] else 1
    deadline = time.monotonic() + CONTEXT_BUDGET_TIMEOUT_SECONDS
    current = load_config()
    configs: dict[Path, AgentMeshConfig] = {
        current.project_root.resolve(): current,
    }
    if args.scope == "registered-projects":
        projects = list_registered_projects_bounded(max_entries=64, deadline=deadline)
        for project in projects:
            if time.monotonic() >= deadline:
                raise ProjectRegistryError(
                    "Context-budget project enumeration exceeded its time bound"
                )
            root = project.root.resolve()
            if root not in configs:
                configs[root] = load_config(root)
    report = build_context_budget_report(
        [configs[root] for root in sorted(configs, key=str)],
        scope=args.scope,
        sample_paths=args.path or None,
        deadline_monotonic=deadline,
    )
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(render_context_budget_text(report))
    return 0 if report["complete"] else 3


def _package_provenance() -> dict[str, Any]:
    module_path = Path(__file__).resolve().parents[1]
    distribution_version: str | None = None
    distribution_location: str | None = None
    install_kind = "source_tree"
    distributions = list(importlib.metadata.distributions(name="my-agent-mesh"))
    matching = [item for item in distributions if item.version == __version__]
    distribution = matching[0] if matching else (distributions[0] if distributions else None)
    if distribution is not None:
        distribution_version = distribution.version
        distribution_root = Path(str(distribution.locate_file(""))).resolve()
        distribution_location = str(distribution_root)
        install_kind = "installed_distribution"
        try:
            direct_url = json.loads(distribution.read_text("direct_url.json") or "{}")
        except (json.JSONDecodeError, UnicodeError):
            direct_url = {}
        if isinstance(direct_url, dict) and bool(
            (direct_url.get("dir_info") or {}).get("editable")
            if isinstance(direct_url.get("dir_info"), dict)
            else False
        ):
            install_kind = "editable"
        elif not module_path.is_relative_to(distribution_root):
            install_kind = "editable_or_linked_source"
    code_fingerprint: str | None
    code_fingerprint_status = "verified"
    code_fingerprint_diagnostic: str | None = None
    try:
        code_fingerprint = workbench_code_fingerprint(module_path)
    except WorkbenchCodeError as exc:
        code_fingerprint = None
        code_fingerprint_status = "unavailable"
        code_fingerprint_diagnostic = str(exc)[:300]
    return {
        "name": "my-agent-mesh",
        "version": __version__,
        "distribution_version": distribution_version,
        "distribution_versions": sorted({item.version for item in distributions}),
        "version_consistent": not distributions or bool(matching),
        "install_kind": install_kind,
        "module_path": str(module_path),
        "distribution_location": distribution_location,
        "python_executable": sys.executable,
        "projection_version": PROJECTION_VERSION,
        "code_fingerprint": code_fingerprint,
        "code_fingerprint_status": code_fingerprint_status,
        "code_fingerprint_diagnostic": code_fingerprint_diagnostic,
    }


def _render_doctor_text(report: dict[str, Any]) -> str:
    package = report["package"]
    status = report["adoption"]
    lines = [
        f"Agent Mesh doctor: {'HEALTHY' if report['healthy'] else 'NEEDS ATTENTION'}",
        (
            f"package: {package['name']} {package['version']} "
            f"({package['install_kind']}; version_consistent="
            f"{str(bool(package['version_consistent'])).lower()})"
        ),
        f"module: {package['module_path']}",
        f"python: {package['python_executable']}",
        f"projection: {package['projection_version']}",
        (
            "code fingerprint: "
            + (
                str(package["code_fingerprint"])
                if package["code_fingerprint"] is not None
                else "unavailable"
            )
        ),
        (
            "contract targets: "
            + ", ".join(status["selected_targets"])
            + f" ({status['target_source']})"
        ),
    ]
    if len(package["distribution_versions"]) > 1:
        lines.append(
            "distribution metadata versions: " + ", ".join(package["distribution_versions"])
        )
    if package["code_fingerprint_diagnostic"]:
        lines.append("code fingerprint diagnostic: " + package["code_fingerprint_diagnostic"])
    for item in status["files"]:
        lines.append(f"  {item['target']}\t{item['status']}\t{item['path']}")
    lines.append(
        "agent contract: "
        + ("healthy" if status["healthy"] else "incomplete or conflicting")
        + f" (v{status['version']} {status['digest']})"
    )
    health = status["decision_health"]
    if health["complete"]:
        migrations = health["migration_required"]
        lines.append(
            "canonical decision schema: "
            + (
                "current "
                f"({health.get('authoritative_decisions_checked', 0)} authoritative checked)"
                if not migrations
                else f"migration required ({len(migrations)})"
            )
        )
        for item in migrations:
            lines.append(
                f"  {item['id']}\t{item['status']}\t{item['tier']}\t" + "; ".join(item["issues"])
            )
            lines.append(f"    repair: {item['remediation']}")
    else:
        lines.append(
            "canonical decision schema: unavailable ("
            + "; ".join(health.get("diagnostics", []))
            + ")"
        )
    lines.append(
        "legacy-source inventory: not evaluated by this command "
        "(see docs/migration.md for existing decisions and chat history)"
    )
    approval = status["decision_approval"]
    if approval["configured"]:
        lines.append(
            "decision approval: configured (" + ", ".join(approval["human_approvers"]) + ")"
        )
    else:
        lines.append("decision approval: human review required (legacy participant compatibility)")
        lines.append(f"  repair: {approval['remediation']}")
    return "\n".join(lines)


def cmd_instance_register(args: argparse.Namespace) -> int:
    config = load_config()
    participant = args.participant.strip()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, participant, role="instance participant")
    _ensure_participant(config, actor, role="actor")
    label = normalize_new_instance_handle(args.label, participant=participant)
    provider = args.provider.strip().lower()
    if not provider:
        raise ConfigError("instance provider must be non-empty")
    _validate_instance_runtime_profile(config, args.runtime_profile, participant)

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        occurred_utc = utc_now()
        instance_id = _allocate_agent_instance_id(config, occurred_utc=occurred_utc)
        event = Event(
            event_id=generate_event_id(),
            occurred_utc=occurred_utc,
            actor=actor,
            kind="agent_instance_registered",
            entity_id=instance_id,
            thread_id=instance_id,
            payload={
                "id": instance_id,
                "participant": participant,
                "provider": provider,
                "label": label,
                "workstream": args.workstream.strip(),
                "runtime_profile": args.runtime_profile.strip(),
                "registration_origin": "manual",
                "registrar": actor,
                "external_session_ref_digest": validate_external_session_ref_digest(
                    args.external_session_ref_digest
                ),
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    print(f"registered {label}\tactive")
    return 0


def cmd_instance_update(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="actor")
    if not args.reason.strip():
        raise ConfigError("instance update requires a non-empty reason")

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    did_update = False
    instance_id = args.identifier
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        current = _agent_instance_snapshot(config, args.identifier, require_active=True)
        instance_id = current["id"]
        fields_changed: dict[str, list[str]] = {}
        if args.label is not None:
            label = normalize_new_instance_handle(
                args.label, participant=str(current["participant"])
            )
            if label != current["label"]:
                fields_changed["label"] = [current["label"], label]
        if args.workstream is not None:
            workstream = args.workstream.strip()
            if workstream != current["workstream"]:
                fields_changed["workstream"] = [current["workstream"], workstream]
        if args.runtime_profile is not None:
            runtime_profile = args.runtime_profile.strip()
            _validate_instance_runtime_profile(config, runtime_profile, current["participant"])
            if runtime_profile != current["runtime_profile"]:
                fields_changed["runtime_profile"] = [
                    current["runtime_profile"],
                    runtime_profile,
                ]
        if args.external_session_ref_digest is not None:
            digest = validate_external_session_ref_digest(args.external_session_ref_digest)
            if digest != current["external_session_ref_digest"]:
                fields_changed["external_session_ref_digest"] = [
                    current["external_session_ref_digest"],
                    digest,
                ]
        if fields_changed:
            event = Event(
                event_id=generate_event_id(),
                actor=actor,
                kind="agent_instance_metadata_updated",
                entity_id=instance_id,
                thread_id=instance_id,
                payload={
                    "id": instance_id,
                    "reason": args.reason.strip(),
                    "fields_changed": fields_changed,
                },
            )
            result = append_event(config.events_path, event, lock_acquired=True)
            last_event_seq = result.event.event_seq
            did_update = True
        else:
            last_event_seq = int(current["event_seq"])
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    print(f"{'updated' if did_update else 'unchanged'} {current['label']}")
    return 0


def cmd_instance_retire(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="actor")
    reason = args.reason.strip()
    if not reason:
        raise ConfigError("instance retirement requires a non-empty reason")

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        current = _agent_instance_snapshot(config, args.identifier, require_active=True)
        instance_id = current["id"]
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="agent_instance_retired",
            entity_id=instance_id,
            thread_id=instance_id,
            payload={"id": instance_id, "reason": reason},
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    print(f"retired {current['label']}")
    return 0


def cmd_adopt(args: argparse.Namespace) -> int:
    root = args.repo.expanduser().resolve()
    if args.check:
        status = contract_status(root, targets=args.targets)
        for item in status["files"]:
            print(f"{item['target']}\t{item['status']}\t{item['path']}")
        for conflict in status["conflicts"]:
            print(f"conflict\t{conflict['path']}:{conflict['line']}\t{conflict['text']}")
        identity = status["project_identity"]
        if identity.get("complete"):
            print(
                "project identity: current "
                f"({identity['project_key']} {identity['timezone']} {identity['store_id']})"
            )
        elif identity.get("migration_kind"):
            detail = identity.get("error") or ",".join(identity.get("missing", []))
            print(
                "project identity: migration required "
                f"({detail}; run `agent-mesh adopt --repo {shlex.quote(str(root))}`)"
            )
        else:
            detail = identity.get("error") or ",".join(identity.get("missing", []))
            print(f"project identity: error ({detail}; edit .agent-mesh/config.toml)")
        print(
            "agent contract: "
            + ("healthy" if status["healthy"] else "incomplete or conflicting")
            + f" (v{status['version']} {status['digest']})"
        )
        _print_decision_migration_status(status)
        _print_decision_approval_status(status)
        _print_context_delivery_status(status)
        return 0 if status["adoption_ready"] else 1

    identity_update = ensure_project_identity_config(
        root,
        timezone_name=args.timezone,
        project_key=args.project_key,
    )
    identity_action = "updated" if identity_update.changed else "current"
    print(
        f"{identity_action}\tproject-identity\t.agent-mesh/config.toml\t"
        f"{identity_update.project_key}\t{identity_update.timezone}"
    )
    ensure_project_dirs(load_config(root))
    selected_targets = selected_contract_targets(root, args.targets)
    results = install_contract(root, targets=selected_targets)
    for result in results:
        action = "updated" if result.changed else "current"
        print(f"{action}\t{result.target}\t{result.path}")
    removed = remove_unselected_contracts(root, selected_targets=selected_targets)
    for result in removed:
        if result.changed:
            print(f"removed\t{result.target}\t{result.path}")
    targets_changed = ensure_adoption_contract_targets(root, selected_targets)
    print(
        f"{'updated' if targets_changed else 'current'}\tcontract-targets\t"
        + ",".join(selected_targets)
    )
    status = contract_status(root)
    for conflict in status["conflicts"]:
        print(
            f"warning: conflicting legacy decision-write guidance at "
            f"{conflict['path']}:{conflict['line']}: {conflict['text']}"
        )
    if status["conflicts"]:
        print(
            "managed contract installed, but adoption remains incomplete until the "
            "conflicting legacy write guidance is removed"
        )
        return 1
    print(f"agent contract: healthy (v{status['version']} {status['digest']})")
    _print_decision_migration_status(status)
    _print_decision_approval_status(status)
    _print_context_delivery_status(status)
    return 0 if status["adoption_ready"] else 1


def _print_decision_migration_status(status: dict[str, Any]) -> None:
    health = status.get("decision_health", {})
    if not health.get("complete"):
        diagnostics = health.get("diagnostics", [])
        detail = diagnostics[0] if diagnostics else "canonical decision state unavailable"
        print(f"canonical decision schema: unavailable ({detail})")
        _print_legacy_inventory_scope()
        return
    migrations = health.get("migration_required", [])
    if not migrations:
        print(
            "canonical decision schema: current "
            f"({health.get('authoritative_decisions_checked', 0)} authoritative checked)"
        )
        _print_legacy_inventory_scope()
        return
    print(
        "canonical decision schema: migration required "
        f"({len(migrations)} authoritative decision(s))"
    )
    for item in migrations:
        print(f"  {item['id']}\t{item['status']}\t{item['tier']}\t" + "; ".join(item["issues"]))
        print(f"    repair: {item['remediation']}")
    _print_legacy_inventory_scope()


def _print_legacy_inventory_scope() -> None:
    print(
        "legacy-source inventory: not evaluated by this command "
        "(see docs/migration.md for existing decisions and chat history)"
    )


def _print_decision_approval_status(status: dict[str, Any]) -> None:
    approval = status.get("decision_approval", {})
    if approval.get("configured"):
        print(
            "decision approval: configured (" + ", ".join(approval.get("human_approvers", [])) + ")"
        )
        return
    print("decision approval: human review required (legacy participant compatibility)")
    remediation = approval.get("remediation")
    if remediation:
        print(f"  repair: {remediation}")


def _print_context_delivery_status(status: dict[str, Any]) -> None:
    report = status.get("context_delivery")
    if not isinstance(report, dict):
        print("context delivery: unavailable (does not change agent-contract health)")
        return
    counts = capability_state_counts(report)
    print(
        "context delivery: available "
        f"(unreported={counts['unreported']}, unsupported={counts['unsupported']}, "
        f"reported={counts['reported']}, verified={counts['verified']}; "
        "does not change agent-contract health)"
    )


def cmd_drivers_scaffold(args: argparse.Namespace) -> int:
    config = load_config()
    result = scaffold_project_local_driver(
        project_root=config.project_root,
        output=args.output,
        driver_id=args.driver_id,
        provider=args.provider,
    )
    manifest = result.manifest_path.relative_to(config.project_root)
    print(f"created\t{result.entrypoint_path.relative_to(config.project_root)}")
    print(f"created\t{manifest}")
    print('driver_source = "project-local"')
    print('driver_protocol = "agent-mesh.runtime-driver.v1"')
    print(f'driver_manifest = "{manifest.as_posix()}"')
    print(f'driver_manifest_sha256 = "{result.manifest_sha256}"')
    print("scaffold is fail-closed until probe and launch are implemented")
    return 0


def cmd_projects_list(args: argparse.Namespace) -> int:
    for project in list_registered_projects():
        print(f"{project.key}\t{project.id}\t{project.name}\t{project.root}")
    _ = args
    return 0


def cmd_projects_register(args: argparse.Namespace) -> int:
    project = register_project(args.repo)
    print(f"registered {project.id}\t{project.name}\t{project.root}")
    _print_registration_scope()
    return 0


def _print_registration_scope() -> None:
    """Keep Workbench enrollment distinct from the rest of repository adoption."""

    print(
        "registration scope: Workbench enrollment only; managed instructions, "
        "legacy-source inventory, and human decision acceptance are separate"
    )


def _confirm_destructive_cli_action(
    *,
    title: str,
    scope: str,
    consequences: tuple[str, ...],
    confirmation: str,
) -> bool:
    if not sys.stdin.isatty():
        raise ConfigError(
            f"{title} requires direct human action in an interactive terminal; "
            "automation flags cannot bypass destructive confirmation"
        )
    print(f"Destructive action: {title}")
    print(f"Scope: {scope}")
    for consequence in consequences:
        print(f"Consequence: {consequence}")
    try:
        first_confirmation = input("Continue to the final confirmation? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        print("destructive action cancelled; no information was removed", file=sys.stderr)
        return False
    if first_confirmation.strip().casefold() not in {
        "y",
        "yes",
    }:
        print("destructive action cancelled; no information was removed", file=sys.stderr)
        return False
    try:
        final_confirmation = input(f"Type {confirmation} to confirm this exact scope: ")
    except (EOFError, KeyboardInterrupt):
        print("destructive action cancelled; no information was removed", file=sys.stderr)
        return False
    if final_confirmation.strip() != confirmation:
        print("destructive action cancelled; no information was removed", file=sys.stderr)
        return False
    return True


def cmd_projects_unregister(args: argparse.Namespace) -> int:
    root = args.repo.expanduser().resolve()
    plan = prepare_project_unregistration(root)
    if not plan.records:
        print("not registered")
        return 0
    registered_ids = ", ".join(plan.record_ids)
    escaped_root = json.dumps(str(root), ensure_ascii=True)
    if not _confirm_destructive_cli_action(
        title="unregister an Agent Mesh project",
        scope=(
            f"the machine-local Workbench registry entry IDs {registered_ids} "
            f"for path {escaped_root}"
        ),
        consequences=(
            "the project will disappear from this user's Workbench registry until registered again",
            "no repository file or canonical Agent Mesh event will be deleted",
            "other registries, clones, caches, backups, and external copies are not changed",
        ),
        confirmation=f"UNREGISTER {registered_ids}",
    ):
        return 1
    removed = apply_project_unregistration(plan)
    print("unregistered" if removed else "not registered")
    return 0


def _add_promotion_policy_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--classification",
        choices=("promotion-candidate", "durable-event"),
        default="promotion-candidate",
        help=(
            "ambiguous candidates require --confirmed-by; durable-event is for an "
            "unambiguous work contract or material outcome"
        ),
    )
    parser.add_argument(
        "--confirmed-by",
        help="human participant who explicitly confirmed an ambiguous promotion",
    )


def _add_promotion_provenance_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--source-channel", required=True)
    parser.add_argument("--source-uri", required=True)
    parser.add_argument("--source-confidence", type=float, default=1.0)
    parser.add_argument(
        "--body-fidelity",
        choices=sorted(BODY_FIDELITY_VALUES),
        default="full",
    )


def cmd_promote_chat_only(args: argparse.Namespace) -> int:
    load_config()
    _ = args
    print("chat-only: no Agent Mesh event written")
    return 0


def _prepare_chat_promotion(
    args: argparse.Namespace,
    *,
    body_authority: str,
    causal_relation: str,
) -> bool:
    config = load_config()
    sender = _authoring_actor(config, explicit_actor=args.sender)
    confirmed_by = (args.confirmed_by or "").strip()
    if args.classification == "promotion-candidate" and not confirmed_by:
        print(
            "agent-mesh: promotion-candidate is ambiguous; no event written. "
            "Ask the human, then rerun with --confirmed-by <participant>.",
            file=sys.stderr,
        )
        return False
    if confirmed_by:
        _ensure_participant(config, confirmed_by, role="confirming human")

    args.source_role = "authoritative_body"
    args.body_authority = body_authority
    args._causal_relation = causal_relation
    args._source_selection = {
        "mode": "manual",
        "confidence": args.source_confidence,
        "selected_by": confirmed_by or sender,
        "requires_review": False,
    }
    return True


def cmd_promote_request(args: argparse.Namespace) -> int:
    if not _prepare_chat_promotion(
        args,
        body_authority="human_chat",
        causal_relation="caused",
    ):
        return 1
    return cmd_request(args)


def cmd_promote_response(args: argparse.Namespace) -> int:
    if not _prepare_chat_promotion(
        args,
        body_authority="agent_summary",
        causal_relation="derived_from",
    ):
        return 1
    return cmd_reply(args)


def cmd_request(args: argparse.Namespace) -> int:
    config = load_config()
    body = _read_required_body(args.body, label="request body")
    sender = _authoring_actor(config, explicit_actor=args.sender)
    _ensure_participant(config, sender, role="sender")
    decision_refs = _decision_refs_for_authoring(config, list(getattr(args, "decision_ref", [])))
    provenance = _provenance_payload_from_args(args)
    if provenance is None:
        return 2
    raw_to = (args.to or "").strip()
    instance_addresses = list(args.to_instance or [])
    if not raw_to and not instance_addresses:
        raise ConfigError("request requires --to or at least one --to-instance")
    recipients = config.canonical_recipients(raw_to) if raw_to else []
    recipient_instance_ids: list[str] = []
    if instance_addresses:
        _rebuild_all_locked(config)
        for address in instance_addresses:
            instance = _agent_instance_snapshot(config, address, require_active=True)
            recipient_instance_ids.append(str(instance["id"]))
            recipients.append(str(instance["participant"]))
    recipients = list(dict.fromkeys(recipients))
    _ensure_participants(config, recipients, role="recipient")
    request_id = new_public_message_id("REQ", sender)
    refs = refs_with_workflow_origin([*args.ref, *decision_refs], args.workflow_origin)
    payload: dict[str, Any] = {
        "from": sender,
        "to": recipients,
        "title": args.title,
        "body": body,
        "feature": args.feature,
        "refs": refs,
        "response_mode": args.response_mode,
    }
    if recipient_instance_ids:
        payload["to_instances"] = recipient_instance_ids
        payload["original_to_instances"] = instance_addresses
    if args.workflow_origin:
        payload["workflow_origin"] = args.workflow_origin
    payload.update(provenance)
    if config.routing.preserve_raw_to and raw_to:
        payload["original_to"] = raw_to
    ruling_scope = _request_ruling_scope_from_args(args)
    if ruling_scope is not None:
        payload["ruling_scope"] = ruling_scope
    operation = _operation_from_args(
        args,
        domain="request",
        action="create",
        input_value=payload,
    )
    event = Event(
        event_id=generate_event_id(),
        actor=str(payload["from"]),
        kind="req_created",
        entity_id=request_id,
        thread_id=request_id,
        payload=payload,
    )
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        record, created, derived_state_available = _canonical_event_after_write(
            config,
            event=event,
            operation=operation,
            lock_handle=lock_handle,
        )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    request_id = str(record["entity_id"])
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="request",
        action="create",
        identifier=request_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=request_id,
    )


def _request_ruling_scope_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    raw = None
    ruling_scope_json = getattr(args, "ruling_scope_json", None)
    ruling_scope_file = getattr(args, "ruling_scope_file", None)
    if ruling_scope_json:
        raw = ruling_scope_json
    elif ruling_scope_file:
        raw = _read_utf8_file(ruling_scope_file, label="ruling scope")
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid ruling scope JSON: {exc.msg}") from exc
    return normalize_request_ruling_scope(value)


def _add_provenance_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--source-channel")
    parser.add_argument("--source-uri")
    parser.add_argument("--source-role", default="authoritative_body")
    parser.add_argument("--source-confidence", type=float, default=1.0)
    parser.add_argument("--body-authority", choices=sorted(BODY_AUTHORITY_VALUES))
    parser.add_argument("--body-fidelity", choices=sorted(BODY_FIDELITY_VALUES))


def _add_workflow_origin_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--origin",
        dest="workflow_origin",
        choices=WORKFLOW_ORIGINS,
        help="workflow provenance, independent of status/lane scheduling fields",
    )


def _provenance_payload_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    source_channel = args.source_channel.strip() if args.source_channel is not None else None
    source_uri = args.source_uri.strip() if args.source_uri is not None else None
    source_ref_was_provided = args.source_channel is not None or args.source_uri is not None
    if source_ref_was_provided and (not source_channel or not source_uri):
        print(
            "agent-mesh: --source-channel and --source-uri must be provided together and non-empty",
            file=sys.stderr,
        )
        return None
    if not math.isfinite(args.source_confidence) or not 0.0 <= args.source_confidence <= 1.0:
        print(
            "agent-mesh: --source-confidence must be a finite number from 0.0 to 1.0",
            file=sys.stderr,
        )
        return None
    source_role = args.source_role.strip()
    if (source_channel or source_uri) and not source_role:
        print(
            "agent-mesh: --source-role must be non-empty when source refs are provided",
            file=sys.stderr,
        )
        return None
    if (
        source_channel
        and source_uri
        and (args.body_authority is None or args.body_fidelity is None)
    ):
        print(
            "agent-mesh: --body-authority and --body-fidelity are required when source refs are provided",
            file=sys.stderr,
        )
        return None
    no_source_metadata_requested = not source_channel and (
        args.body_authority is not None or args.body_fidelity is not None
    )
    if no_source_metadata_requested and (
        args.body_authority != "unknown" or args.body_fidelity is None
    ):
        print(
            "agent-mesh: --body-authority must be unknown and --body-fidelity must be provided "
            "when no source context refs are provided",
            file=sys.stderr,
        )
        return None

    payload: dict[str, Any] = {}
    if source_channel and source_uri:
        payload["source_context_refs"] = [
            {
                "channel": source_channel,
                "source_uri": source_uri,
                "role": source_role,
                "confidence": args.source_confidence,
            }
        ]
    if args.body_authority:
        payload["body_authority"] = args.body_authority
    if args.body_fidelity:
        payload["body_fidelity"] = args.body_fidelity
    if not source_channel and (args.body_authority or args.body_fidelity):
        payload["source_context_status"] = "no_source_context_available"
    causal_relation = getattr(args, "_causal_relation", None)
    if causal_relation:
        payload["causal_edges"] = [
            {
                "relation": causal_relation,
                "from_ref": source_uri,
                "confidence": args.source_confidence,
            }
        ]
    source_selection = getattr(args, "_source_selection", None)
    if source_selection:
        payload["source_selection"] = source_selection
    return payload


def cmd_reply(args: argparse.Namespace) -> int:
    config = load_config()
    body = _read_required_body(args.details, label="response body")
    sender = _authoring_actor(config, explicit_actor=args.sender)
    _ensure_participant(config, sender, role="sender")
    decision_refs = _decision_refs_for_authoring(config, list(getattr(args, "decision_ref", [])))
    provenance = _provenance_payload_from_args(args)
    if provenance is None:
        return 2
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        parent = _resolve_reply_parent(config, args.parent_id)
        if parent is None:
            raise CliWriteError(
                "NOT_FOUND",
                f"parent not found: {args.parent_id}",
                exit_code=WRITE_EXIT_NOT_FOUND,
            )
        request_payload = None
        if parent["parent_kind"] == "request":
            request_payload = _ensure_request_event_exists(config, parent["request_id"])
        response_id = new_public_message_id("RES", sender)
        refs = refs_with_workflow_origin([*args.ref, *decision_refs], args.workflow_origin)
        payload = {
            "from": sender,
            "request_id": parent["request_id"],
            "parent_id": parent["parent_id"],
            "parent_kind": parent["parent_kind"],
            "summary": args.summary,
            "body": body,
            "response_id": response_id,
            "refs": refs,
            **provenance,
        }
        if args.workflow_origin:
            payload["workflow_origin"] = args.workflow_origin
        operation_input = dict(payload)
        operation_input.pop("response_id", None)
        operation = _operation_from_args(
            args,
            domain="reply",
            action="create",
            input_value=operation_input,
        )
        event = Event(
            event_id=generate_event_id(),
            actor=sender,
            kind="res_posted",
            entity_id=response_id,
            thread_id=parent["thread_id"],
            payload=payload,
        )
        before_append = None
        if request_payload is not None:

            def validate_response_allowed() -> None:
                _ensure_response_allowed(
                    config,
                    request_id=parent["request_id"],
                    request_payload=request_payload,
                )

            before_append = validate_response_allowed
        record, created, derived_state_available = _canonical_event_after_write(
            config,
            event=event,
            operation=operation,
            lock_handle=lock_handle,
            before_append=before_append,
        )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    response_id = str(record["entity_id"])
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="reply",
        action="create",
        identifier=response_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=response_id,
    )


def cmd_resolve(args: argparse.Namespace) -> int:
    config = load_config()
    _ensure_request_exists(config, args.request_id)
    _status_event(config, args, to_status="closed")
    print(f"resolved {args.request_id}")
    return 0


def cmd_reopen(args: argparse.Namespace) -> int:
    config = load_config()
    _ensure_request_exists(config, args.request_id)
    _status_event(config, args, to_status="open")
    print(f"reopened {args.request_id}")
    return 0


def cmd_locate(args: argparse.Namespace) -> int:
    config = load_config()
    _render_all_locked(config)
    found = locate_message(config, args.message_id)
    if not found:
        print(f"agent-mesh locate: not found: {args.message_id}", file=sys.stderr)
        return 1
    path, start, end = found
    print(f"{path}:{start}-{end}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    config = load_config()
    _rebuild_all_locked(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        open_count = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE kind='request' AND status='open'"
        ).fetchone()[0]
        response_count = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE kind='response'"
        ).fetchone()[0]
        decision_count = conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
        last_seq = conn.execute("SELECT last_event_seq FROM events_seen").fetchone()[0]
    finally:
        conn.close()
    print(f"project: {config.project_root}")
    print(f"events: {last_seq}")
    print(f"open_requests: {open_count}")
    print(f"responses: {response_count}")
    print(f"decisions: {decision_count}")
    _ = args
    return 0


def cmd_workbench(args: argparse.Namespace) -> int:
    counts_store_id = getattr(args, "counts_store_id", None)
    counts_recipient = getattr(args, "counts_recipient", None)
    disable_counts = getattr(args, "disable_counts", False)
    selection_supplied = counts_store_id is not None or counts_recipient is not None
    if selection_supplied and (not counts_store_id or not counts_recipient):
        raise ConfigError("counts mode requires both --counts-store-id and --counts-recipient")
    if disable_counts and selection_supplied:
        raise ConfigError("--disable-counts cannot be combined with counts selectors")
    if (selection_supplied or disable_counts) and args.workbench_mode is not None:
        if args.workbench_mode != "service" or args.service_action not in {"install", "repair"}:
            raise ConfigError("managed counts options are valid only for service install or repair")
    if disable_counts and args.workbench_mode != "service":
        raise ConfigError("--disable-counts is valid only for service install or repair")
    if args.workbench_mode == "service":
        return _cmd_workbench_service(args)
    if args.workbench_mode == "link":
        return _cmd_workbench_link(args)
    if args.service_action is not None:
        print("agent-mesh: Workbench service action requires 'workbench service'", file=sys.stderr)
        return 2
    command = [
        sys.executable,
        "-m",
        "agent_mesh.workbench_runner",
        "--repo",
        str(args.repo),
        "--host",
        str(args.host),
        "--port",
        str(args.port if args.port is not None else 8765),
    ]
    if counts_store_id and counts_recipient is not None:
        command.extend(("--counts-store-id", counts_store_id, "--counts-recipient", counts_recipient))
    if args.open:
        command.append("--open")
    if args.managed_service:
        command.append("--managed-service")
    if args.config_home is not None:
        command.extend(("--config-home", str(args.config_home)))
    if args.reader_python is not None:
        command.extend(("--reader-python", str(args.reader_python)))
    os.execv(sys.executable, command)
    return 2  # pragma: no cover - os.execv replaces the process


def _workbench_link_assignments(
    values: list[str],
    *,
    label: str,
) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in values:
        name, separator, value = raw.partition("=")
        name = name.strip()
        value = value.strip()
        if not separator or not name or not value:
            raise ConfigError(f"Workbench {label} must use NAME=VALUE")
        if name in parsed:
            raise ConfigError(f"duplicate Workbench {label}: {name}")
        parsed[name] = value
    return parsed


def _cmd_workbench_link(args: argparse.Namespace) -> int:
    if args.service_action is not None:
        raise ConfigError("Workbench link mode does not accept a service action")
    if args.reader_python is not None:
        raise ConfigError("Workbench link mode does not accept --reader-python")
    from agent_mesh.workbench import managed_workbench_bookmark_path, workbench_bookmark_path

    config = load_config(args.repo)
    repo_id = (args.repo_id or config.store_id).strip()
    if repo_id != config.store_id:
        registered_ids = {
            project.id
            for project in list_registered_projects_bounded(
                max_entries=10_000,
                deadline=time.monotonic() + 5.0,
            )
        }
        if repo_id not in registered_ids:
            raise ConfigError(f"Workbench repository is not registered: {repo_id}")
    if args.base:
        raw_base = str(args.base).strip()
        base: str | Path = (
            raw_base if raw_base.startswith(("file:", "http:")) else Path(raw_base).expanduser()
        )
    else:
        managed = managed_workbench_bookmark_path()
        project = workbench_bookmark_path(config)
        base = managed if managed.is_file() else project
        if not Path(base).is_file():
            raise ConfigError(
                "no Workbench bookmark is available; start the project Workbench or install "
                "the managed service first"
            )
    filters = _workbench_link_assignments(args.filter, label="filter")
    raw_sorts = _workbench_link_assignments(args.sort, label="sort")
    sorts: dict[str, tuple[str, str]] = {}
    for table, raw_sort in raw_sorts.items():
        key, separator, direction = raw_sort.rpartition(":")
        if not separator:
            raise ConfigError("Workbench sort must use TABLE=KEY:DIRECTION")
        sorts[table] = (key, direction)
    try:
        url = build_workbench_route_url(
            base,
            repo_id=repo_id,
            view=args.view,
            record_type=args.record_type or "",
            record_id=args.record or "",
            detail_mode=args.detail or "",
            filters=filters,
            sorts=sorts,
        )
    except WorkbenchRouteError as exc:
        raise ConfigError(str(exc)) from exc
    if args.json:
        print(
            json.dumps(
                {
                    "url": url,
                    "repo_id": repo_id,
                    "view": args.view,
                    "record_type": args.record_type or "",
                    "record_id": args.record or "",
                    "detail_mode": args.detail or "",
                    "filters": filters,
                    "sorts": sorts,
                },
                sort_keys=True,
            )
        )
    else:
        print(url)
    return 0


def cmd_library_attach_evidence(args: argparse.Namespace) -> int:
    """Private author intake, with no canonical event or browse grant creation."""
    config = load_config(args.repo)
    handle = selected_agent_instance()
    if not handle:
        raise AgentInstanceError("AGENT_INSTANCE_REQUIRED: bind the current public agent handle")
    instance = resolve_agent_instance_from_records(read_event_records(config.events_path), handle)
    if instance is None or instance.status != "active":
        raise AgentInstanceError(f"AGENT_INSTANCE_UNKNOWN: {handle}")
    def current_projects():
        snapshot = read_project_registry_snapshot(
            max_entries=document_library.MAX_ROOTS, deadline=time.monotonic() + 8.0)
        row = next((row for row in snapshot.entries if row.id == config.store_id), None)
        if row is None or row.root != config.project_root.resolve():
            raise document_library.DocumentLibraryError("Library evidence requires the exact registered owning project")
        current = load_config(row.root)
        validate_registered_project_storage(current)
        if current.store_id != row.id or current.project_root.resolve() != row.root:
            raise document_library.DocumentLibraryError("Library evidence project identity changed")
        author = resolve_agent_instance_from_records(read_event_records(current.events_path), handle)
        if author is None or author.status != "active":
            raise AgentInstanceError(f"AGENT_INSTANCE_UNKNOWN: {handle}")
        return [RegisteredProject(id=row.id, key=row.key, name=row.name, root=row.root)]
    projects = current_projects()
    result = document_library.attach_document_evidence(
        args.document, project_id=config.store_id,
        expected_document_sha256=args.document_sha256, projects=projects,
        updated_by=instance.label, media_paths=args.media,
        text_diff_path=args.text_diff, artifact_revision=args.artifact_revision,
        text_diff_asset_paths=args.text_diff_asset, for_agent=True,
        expected_evidence_revision_sha256=args.expected_evidence_revision,
        current_projects=current_projects,
    )
    if args.output == "json":
        print(json.dumps(result, sort_keys=True))
    else:
        print(f"document: {result['document_id']}")
        print(f"evidence revision: {result['evidence_revision_sha256']}")
        print("scope: machine-local private; canonical events written: false")
    return 0


def cmd_library_suggest(args: argparse.Namespace) -> int:
    """Record one private, non-applying organization suggestion for human review."""

    config = load_config(args.repo)
    handle = selected_agent_instance()
    if not handle:
        raise AgentInstanceError(
            "AGENT_INSTANCE_REQUIRED: bind the current public agent handle before suggesting "
            "Library organization"
        )
    instance = resolve_agent_instance_from_records(read_event_records(config.events_path), handle)
    if instance is None or instance.status != "active":
        raise AgentInstanceError(f"AGENT_INSTANCE_UNKNOWN: {handle}")
    projects = list(
        list_registered_projects_bounded(
            max_entries=document_library.MAX_ROOTS,
            deadline=time.monotonic() + 8.0,
        )
    )
    if not any(project.id == config.store_id for project in projects):
        projects.append(
            RegisteredProject(
                id=config.store_id,
                key=config.project_key,
                name=config.project_name or config.project_key,
                root=config.project_root,
            )
        )
    result = document_library.suggest_document_organization(
        args.document,
        suggested_by=instance.label,
        projects=projects,
        project_ids=args.project,
        tags=args.tag,
        reason=args.reason,
    )
    review_argv = [
        "agent-mesh",
        "workbench",
        "link",
        "--repo",
        str(config.project_root),
        "--repo-id",
        config.store_id,
        "--view",
        "library",
        "--record-type",
        "document",
        "--record",
        args.document,
    ]
    receipt = {
        "schema": "agent-mesh.document-organization-suggestion.v1",
        **result,
        "review_argv": review_argv,
    }
    if args.output == "json":
        print(json.dumps(receipt, sort_keys=True))
    else:
        print(f"suggestion: {result['suggestion']['suggestion_id']}")
        print("applied: false")
        print(f"review: {shlex.join(review_argv)}")
    return 0


def _cmd_workbench_service(args: argparse.Namespace) -> int:
    import webbrowser

    from agent_mesh.workbench import (
        WorkbenchError,
        _validate_workbench_host,
        managed_workbench_bookmark_path,
        write_managed_bookmark_pointer,
    )
    from agent_mesh.workbench_service import (
        WorkbenchServiceError,
        install_workbench_service,
        installed_package_identity,
        managed_workbench_authority,
        make_service_spec,
        relinquish_workbench_service,
        restart_workbench_service,
        start_workbench_service,
        uninstall_workbench_service,
        validate_workbench_service_selection,
        wait_for_managed_workbench,
        workbench_service_status,
    )
    from agent_mesh.workbench_freshness import discover_machine_reader_python

    action = args.service_action
    if action is None:
        print(
            "agent-mesh: choose a Workbench service action: "
            "install, repair, status, open, start, restart, relinquish, or uninstall",
            file=sys.stderr,
        )
        return 2

    bookmark_path: Path | None = None
    anchor_config: AgentMeshConfig | None = None
    try:
        if action in {"install", "repair"}:
            _validate_workbench_host(args.host)
            config = load_config(args.repo)
            anchor_config = config
            _package_root, source_checkout = installed_package_identity()
            reader_python = args.reader_python
            if source_checkout is not None and reader_python is None:
                reader_python = discover_machine_reader_python()
                if reader_python is None:
                    raise WorkbenchServiceError(
                        "source-checkout Workbench service install or repair requires "
                        "--reader-python pointing to the machine-wide compatible reader runtime"
                    )
            spec = make_service_spec(
                repo=config.project_root,
                host=args.host,
                port=args.port if args.port is not None else 8767,
                reader_python_executable=reader_python,
                counts_store_id=("" if getattr(args, "disable_counts", False) else getattr(args, "counts_store_id", None)),
                counts_recipient=("" if getattr(args, "disable_counts", False) else getattr(args, "counts_recipient", None)),
            )
            authority = managed_workbench_authority(include_health=False)
            reactivating = authority.mode == "relinquished"
            if reactivating and action == "repair":
                raise WorkbenchServiceError(
                    "relinquished ownership must be reactivated with the explicit "
                    "service start or service install action"
                )
            if reactivating and not _confirm_workbench_reactivation(action):
                return 2
            validate_workbench_service_selection(spec)
            register_project(config.project_root)
            if action == "repair":
                status = install_workbench_service(spec, repair=True)
            elif reactivating:
                status = install_workbench_service(
                    spec,
                    direct_human_reactivation=True,
                )
            else:
                status = install_workbench_service(spec)
            bookmark_path = managed_workbench_bookmark_path(spec.config_home)
        elif action == "status":
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            status = workbench_service_status()
        elif action == "open":
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            status = workbench_service_status()
            if not status.installed:
                raise WorkbenchServiceError(
                    "Workbench service is not installed; run "
                    "'agent-mesh workbench service install --repo . --open'"
                )
            if status.running is not True:
                status = start_workbench_service()
        elif action == "start":
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            authority = managed_workbench_authority(include_health=False)
            reactivating = authority.mode == "relinquished"
            if reactivating and not _confirm_workbench_reactivation(action):
                return 2
            status = start_workbench_service(
                direct_human_reactivation=reactivating,
            )
        elif action == "restart":
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            status = restart_workbench_service()
        elif action == "relinquish":
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            if not _confirm_workbench_relinquish(action):
                return 2
            status = relinquish_workbench_service()
        else:
            if args.reader_python is not None:
                raise WorkbenchServiceError("--reader-python is only valid for install or repair")
            if not _confirm_workbench_relinquish(action):
                return 2
            status = uninstall_workbench_service()
    except (ConfigError, ProjectRegistryError, WorkbenchServiceError, WorkbenchError) as exc:
        print(f"agent-mesh: {exc}", file=sys.stderr)
        return 2

    if bookmark_path is None:
        bookmark_path = _service_bookmark_path(status, managed_workbench_bookmark_path)
    _print_workbench_service_status(status, bookmark_path=bookmark_path)
    if action in {"install", "repair", "open", "start", "restart"}:
        if bookmark_path is not None:
            if not wait_for_managed_workbench(bookmark_path):
                print(
                    "agent-mesh: the automatic Workbench service was registered but did not "
                    "become reachable within 10 seconds; check service status and logs",
                    file=sys.stderr,
                )
                return 2
            if anchor_config is None:
                anchor_config = _service_anchor_config(status)
            _write_registered_managed_bookmark_pointers(
                bookmark_path,
                anchor_config=anchor_config,
                pointer_writer=lambda config, path: write_managed_bookmark_pointer(
                    config,
                    path,
                    _validated=True,
                ),
            )
            if args.open or action == "open":
                webbrowser.open(bookmark_path.resolve().as_uri())
        elif args.open:
            print(
                "agent-mesh: the service is registered, but its project bookmark could not "
                "be resolved from local metadata",
                file=sys.stderr,
            )
            return 2
    return 0


def _confirm_workbench_relinquish(action: str) -> bool:
    prompt = (
        f"{action} disables automatic Workbench ownership and restores manual server access. "
        "Type RELINQUISH to continue: "
    )
    try:
        answer = input(prompt)
    except (EOFError, KeyboardInterrupt):
        print("agent-mesh: Workbench ownership was not changed", file=sys.stderr)
        return False
    if answer.strip() != "RELINQUISH":
        print("agent-mesh: Workbench ownership was not changed", file=sys.stderr)
        return False
    return True


def _confirm_workbench_reactivation(action: str) -> bool:
    prompt = (
        f"{action} will reclaim managed Workbench ownership after explicit relinquishment. "
        "Type ACTIVATE to continue: "
    )
    try:
        answer = input(prompt)
    except (EOFError, KeyboardInterrupt):
        print("agent-mesh: Workbench ownership was not changed", file=sys.stderr)
        return False
    if answer.strip() != "ACTIVATE":
        print("agent-mesh: Workbench ownership was not changed", file=sys.stderr)
        return False
    return True


def _service_bookmark_path(status: Any, resolver: Any) -> Path | None:
    if not status.metadata:
        return None
    raw_config_home = status.metadata.get("config_home")
    if not isinstance(raw_config_home, str) or not raw_config_home:
        return None
    try:
        return resolver(Path(raw_config_home))
    except OSError:
        return None


def _service_anchor_config(status: Any) -> AgentMeshConfig | None:
    if not status.metadata:
        return None
    raw_repo = status.metadata.get("repo")
    if not isinstance(raw_repo, str) or not raw_repo:
        return None
    try:
        return load_config(Path(raw_repo))
    except ConfigError:
        return None


def _write_registered_managed_bookmark_pointers(
    bookmark_path: Path,
    *,
    anchor_config: AgentMeshConfig | None,
    pointer_writer: Any,
) -> None:
    """Route every valid registered repo bookmark to one managed bookmark."""

    from agent_mesh.workbench_service import (
        MAX_REGISTERED_POINTERS,
        REGISTERED_POINTER_DEADLINE_SECONDS,
        _managed_bookmark_target,
    )

    configs: dict[Path, AgentMeshConfig] = {}
    deadline = time.monotonic() + REGISTERED_POINTER_DEADLINE_SECONDS
    if _managed_bookmark_target(bookmark_path) is None:
        print(
            "agent-mesh: warning: managed bookmark validation failed; project pointers were "
            "not changed",
            file=sys.stderr,
        )
        return
    if time.monotonic() >= deadline:
        print(
            "agent-mesh: warning: managed bookmark validation reached the pointer time bound; "
            "project pointers were not changed",
            file=sys.stderr,
        )
        return
    if anchor_config is not None:
        configs[anchor_config.project_root.resolve()] = anchor_config
    try:
        projects = list_registered_projects_bounded(
            max_entries=MAX_REGISTERED_POINTERS,
            deadline=deadline,
        )
    except ProjectRegistryError as exc:
        print(
            f"agent-mesh: warning: could not enumerate registered project bookmarks: {exc}",
            file=sys.stderr,
        )
        projects = []
    for project in projects:
        if time.monotonic() >= deadline:
            print(
                "agent-mesh: warning: registered project bookmark update reached its time bound; "
                "remaining pointers were not changed",
                file=sys.stderr,
            )
            break
        root = project.root.resolve()
        if root in configs:
            continue
        if len(configs) >= MAX_REGISTERED_POINTERS:
            print(
                "agent-mesh: warning: registered project bookmark update reached its entry "
                f"bound ({MAX_REGISTERED_POINTERS}); remaining pointers were not changed",
                file=sys.stderr,
            )
            break
        try:
            configs[root] = load_config(root)
        except ConfigError as exc:
            print(
                f"agent-mesh: warning: could not load registered project {project.key}: {exc}",
                file=sys.stderr,
            )
    for root in sorted(configs, key=str):
        if time.monotonic() >= deadline:
            print(
                "agent-mesh: warning: registered project bookmark update reached its time bound; "
                "remaining pointers were not changed",
                file=sys.stderr,
            )
            break
        try:
            pointer_writer(configs[root], bookmark_path)
        except OSError as exc:
            print(
                f"agent-mesh: warning: could not update project bookmark for {root}: {exc}",
                file=sys.stderr,
            )


def _print_workbench_service_status(
    status: Any,
    *,
    bookmark_path: Path | None = None,
) -> None:
    if not status.installed:
        summary = "not installed"
    elif status.running is True:
        summary = "running"
    elif status.running is False:
        summary = status.state
    else:
        summary = status.state
    print(f"workbench service: {summary}")
    if status.api_state is not None:
        print(f"api: {status.api_state}")
    if status.ownership is not None:
        print(f"ownership: {status.ownership.state}")
        if status.ownership.generation:
            print(f"ownership generation: {status.ownership.generation}")
            print(f"ownership revision: {status.ownership.ownership_revision}")
    print(f"platform: {status.platform}")
    print(f"definition: {status.definition}")
    if status.metadata:
        print(f"repo: {status.metadata.get('repo', '')}")
        print(f"url: http://{status.metadata.get('host', '')}:{status.metadata.get('port', '')}")
    if status.installed and bookmark_path is not None:
        print(f"bookmark: {bookmark_path}")
        print("open: agent-mesh workbench service open")


def cmd_decision_propose(args: argparse.Namespace) -> int:
    config = load_config()
    requested_human_id = (args.human_id or "").strip()
    if requested_human_id and not DECISION_ID_RE.fullmatch(requested_human_id):
        raise ConfigError("decision ID must look like D001, D038-S1, or D076-E")
    if not args.title.strip():
        raise ConfigError("decision title must not be empty")
    if args.verification_definitions_file is not None and args.verify_command:
        raise ConfigError("--verification-definitions-file cannot be combined with --verification")
    verification = (
        _decision_verification_from_file(args.verification_definitions_file)
        if args.verification_definitions_file is not None
        else normalize_decision_verification(args.verify_command, reject_unsafe=True)
    )
    try:
        assumptions = normalize_decision_assumptions(args.assumption)
        evidence = parse_decision_evidence_entries(args.evidence)
        review_policy = normalize_decision_review_policy(
            {
                "required_reviewers": args.required_reviewer,
                "approval_quorum": args.approval_quorum,
            },
            participants=config.decision_approval_identities,
        )
        invariants = _decision_invariants_from_file(args.invariants_file)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    applicability_scope = applicability_scope_for(args.applicability_scope, args.affects)
    applicability_issues = decision_applicability_issues(
        applicability_scope=applicability_scope,
        tier=args.tier,
        affected_code_globs=args.affects,
        exemptions=args.exempt,
        generated_artifact_paths=args.generated_artifact_paths,
    )
    if applicability_issues:
        raise ConfigError("; ".join(applicability_issues))
    custom_body = (
        _read_utf8_file(args.from_file, label="decision body")
        if args.from_file is not None
        else None
    )
    actor = _authoring_actor(config)
    operation = _operation_from_args(
        args,
        domain="decision",
        action="propose",
        input_value={
            "actor": actor,
            "human_id": requested_human_id or None,
            "title": args.title,
            "tier": args.tier,
            "applicability_scope": applicability_scope,
            "context": args.context,
            "decision": args.decision,
            "affected_code_globs": normalize_decision_strings(args.affects),
            "exemptions": normalize_decision_strings(args.exempt),
            "generated_artifact_paths": normalize_decision_strings(args.generated_artifact_paths),
            "assumptions": assumptions,
            "invariants": invariants,
            "evidence": evidence,
            "owner": args.owner,
            "review_policy": review_policy,
            "required_checks": normalize_decision_strings(args.required_check),
            "verification": verification,
            "tags": normalize_decision_strings(args.tag),
            "custom_body": custom_body,
        },
    )
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        existing = find_write_operation(read_event_records(config.events_path), operation)
        if existing is not None:
            record = dict(existing)
            created = False
            derived_state_available = True
        else:
            try:
                bound_evidence = bind_decision_file_evidence(config.project_root, evidence)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            human_id = requested_human_id or _allocate_decision_human_id(config)
            dec_ulid = _new_decision_id()
            body = (
                custom_body
                if custom_body is not None
                else generated_decision_body(
                    human_id,
                    title=args.title,
                    context=args.context,
                    decision=args.decision,
                )
            )
            conn = connect(config.db_path)
            try:
                initialize_schema(conn)
                validate_decision_proposal_identity(
                    conn,
                    human_id,
                    dec_ulid=dec_ulid,
                )
            finally:
                conn.close()

            body_path, body_sha, body_bytes = _write_body(config, body)
            payload = {
                "decision_contract_version": DECISION_CONTRACT_VERSION,
                "human_id": human_id,
                "aliases": [],
                "title": args.title,
                "tier": args.tier,
                "applicability_scope": applicability_scope,
                "context": args.context,
                "decision": args.decision,
                "rejected_alternatives": [],
                "consequences": [],
                "affected_code_globs": normalize_decision_strings(args.affects),
                "exemptions": normalize_decision_strings(args.exempt),
                "generated_artifact_paths": normalize_decision_strings(
                    args.generated_artifact_paths
                ),
                "assumptions": assumptions,
                "invariants": invariants,
                "evidence": bound_evidence,
                "supersedes": None,
                "owner": args.owner,
                "review_policy": review_policy,
                "required_checks": normalize_decision_strings(args.required_check),
                "verification": verification,
                "tags": normalize_decision_strings(args.tag),
                "body_sha": body_sha,
                "body_path": body_path,
                "body_bytes": body_bytes,
                "body_format": (
                    DECISION_BODY_FORMAT_CUSTOM
                    if args.from_file is not None
                    else DECISION_BODY_FORMAT_GENERATED_V1
                ),
            }
            event = Event(
                event_id=generate_event_id(),
                actor=actor,
                kind="decision_proposed",
                entity_id=dec_ulid,
                thread_id=dec_ulid,
                payload=payload,
            )
            record, created, derived_state_available = _canonical_event_after_write(
                config,
                event=event,
                operation=operation,
                lock_handle=lock_handle,
            )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    payload = record.get("payload", {})
    human_id = str(payload.get("human_id") or "")
    dec_ulid = str(record["entity_id"])
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="decision",
        action="propose",
        identifier=human_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=f"{human_id} {dec_ulid}",
    )


def cmd_decision_amend(args: argparse.Namespace) -> int:
    config = load_config()
    reason = args.reason.strip()
    if not reason:
        raise ConfigError("decision amendment requires a non-empty reason")
    _reject_conflicting_clear_flag(args, "owner")
    _reject_conflicting_clear_flag(args, "affects")
    _reject_conflicting_clear_flag(args, "exemptions", value_name="exempt")
    _reject_conflicting_clear_flag(args, "generated_artifact_paths")
    _reject_conflicting_clear_flag(args, "required_checks", value_name="required_check")
    _reject_conflicting_clear_flag(args, "verification", value_name="verify_command")
    if args.verification_definitions_file is not None and args.verify_command is not None:
        raise ConfigError("--verification-definitions-file cannot be combined with --verification")
    if args.clear_verification and args.verification_definitions_file is not None:
        raise ConfigError(
            "--verification-definitions-file cannot be combined with --clear-verification"
        )
    _reject_conflicting_clear_flag(args, "tags", value_name="tag")
    _reject_conflicting_clear_flag(args, "assumptions", value_name="assumption")
    if args.clear_invariants and args.invariants_file is not None:
        raise ConfigError("--clear-invariants cannot be combined with --invariants-file")
    _reject_conflicting_clear_flag(args, "evidence")
    evidence_replacement_requested = args.evidence is not None or args.clear_evidence
    if args.clear_review_policy and (
        args.required_reviewer is not None or args.approval_quorum is not None
    ):
        raise ConfigError(
            "--clear-review-policy cannot be combined with --required-reviewer or --approval-quorum"
        )
    if args.approval_quorum is not None and args.required_reviewer is None:
        raise ConfigError(
            "--approval-quorum requires the full replacement reviewer set via --required-reviewer"
        )

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    human_id = args.identifier
    did_update = False
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        current = _decision_metadata_snapshot(config, args.identifier)
        if current["contract_version"] == 8:
            raise ConfigError(
                "DECISION_V8_WRITER_DISABLED: V8 decisions are read-only in this release"
            )
        human_id = current["human_id"]
        status = current["status"]
        if status in {"superseded", "retired", "rejected"}:
            raise ConfigError(
                f"{human_id} is {status}; create a successor decision instead of amending it"
            )

        fields_changed: dict[str, list[Any]] = {}
        for field_name in ("title", "tier", "context", "decision"):
            requested = getattr(args, field_name)
            if requested is None:
                continue
            normalized = requested.strip()
            if field_name in {"title", "tier"} and not normalized:
                raise ConfigError(f"decision {field_name} must not be empty")
            if normalized != current[field_name]:
                fields_changed[field_name] = [current[field_name], normalized]

        requested_owner = "" if args.clear_owner else args.owner
        if requested_owner is not None:
            normalized_owner = requested_owner.strip()
            if normalized_owner != current["owner"]:
                fields_changed["owner"] = [current["owner"], normalized_owner]

        if (
            args.applicability_scope is not None
            and args.applicability_scope != current["applicability_scope"]
        ):
            fields_changed["applicability_scope"] = [
                current["applicability_scope"],
                args.applicability_scope,
            ]

        requested_verification = (
            _decision_verification_from_file(args.verification_definitions_file)
            if args.verification_definitions_file is not None
            else ([] if args.clear_verification else args.verify_command)
        )
        collection_requests = (
            (
                "affected_code_globs",
                [] if args.clear_affects else args.affects,
                normalize_decision_strings,
            ),
            (
                "required_checks",
                [] if args.clear_required_checks else args.required_check,
                normalize_decision_strings,
            ),
            (
                "exemptions",
                [] if args.clear_exemptions else args.exempt,
                normalize_decision_strings,
            ),
            (
                "generated_artifact_paths",
                ([] if args.clear_generated_artifact_paths else args.generated_artifact_paths),
                normalize_decision_strings,
            ),
            (
                "verification",
                requested_verification,
                lambda values: normalize_decision_verification(values, reject_unsafe=True),
            ),
            (
                "assumptions",
                [] if args.clear_assumptions else args.assumption,
                normalize_decision_assumptions,
            ),
            (
                "evidence",
                [] if args.clear_evidence else args.evidence,
                parse_decision_evidence_entries,
            ),
            ("tags", [] if args.clear_tags else args.tag, normalize_decision_strings),
        )
        for field_name, requested, normalizer in collection_requests:
            if requested is None:
                continue
            try:
                normalized_values = normalizer(requested)
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if normalized_values != current[field_name]:
                fields_changed[field_name] = [current[field_name], normalized_values]

        requested_invariants = (
            []
            if args.clear_invariants
            else (
                _decision_invariants_from_file(args.invariants_file)
                if args.invariants_file is not None
                else None
            )
        )
        if requested_invariants is not None and requested_invariants != current["invariants"]:
            fields_changed["invariants"] = [current["invariants"], requested_invariants]

        if args.clear_review_policy:
            requested_review_policy: dict[str, Any] | None = {}
        elif args.required_reviewer is not None:
            try:
                requested_review_policy = normalize_decision_review_policy(
                    {
                        "required_reviewers": args.required_reviewer,
                        "approval_quorum": args.approval_quorum,
                    },
                    participants=config.decision_approval_identities,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
        else:
            requested_review_policy = None
        if (
            requested_review_policy is not None
            and requested_review_policy != current["review_policy"]
        ):
            fields_changed["review_policy"] = [
                current["review_policy"],
                requested_review_policy,
            ]

        prospective_scope = fields_changed.get(
            "applicability_scope", [None, current["applicability_scope"]]
        )[1]
        prospective_tier = fields_changed.get("tier", [None, current["tier"]])[1]
        prospective_globs = fields_changed.get(
            "affected_code_globs", [None, current["affected_code_globs"]]
        )[1]
        prospective_exemptions = fields_changed.get("exemptions", [None, current["exemptions"]])[1]
        prospective_generated = fields_changed.get(
            "generated_artifact_paths", [None, current["generated_artifact_paths"]]
        )[1]
        applicability_issues = decision_applicability_issues(
            applicability_scope=prospective_scope,
            tier=str(prospective_tier),
            affected_code_globs=prospective_globs,
            exemptions=prospective_exemptions,
            generated_artifact_paths=prospective_generated,
        )
        if applicability_issues:
            raise ConfigError("; ".join(applicability_issues))

        canonical_fields_requested = any(
            getattr(args, field_name) is not None for field_name in ("title", "context", "decision")
        )
        if args.from_file is not None:
            body = args.from_file.read_text(encoding="utf-8")
        elif canonical_fields_requested:
            body_missing = not current["body_path"] and int(current["body_bytes"] or 0) == 0
            if current["body_format"] != DECISION_BODY_FORMAT_GENERATED_V1 and not body_missing:
                raise ConfigError(
                    f"{human_id} has custom canonical Markdown; amend title, context, or "
                    "decision with --from-file so the metadata and reviewed body change together"
                )
            body = generated_decision_body(
                human_id,
                title=str(fields_changed.get("title", [None, current["title"]])[1]),
                context=str(fields_changed.get("context", [None, current["context"]])[1]),
                decision=str(fields_changed.get("decision", [None, current["decision"]])[1]),
            )
        else:
            body = current["body"]

        body_changed = body != current["body"]
        evidence_candidate = fields_changed.get("evidence", [None, current["evidence"]])[1]
        if fields_changed or body_changed or evidence_replacement_requested:
            try:
                bound_evidence = bind_decision_file_evidence(
                    config.project_root,
                    evidence_candidate,
                    allow_extensions=True,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc

            current_file_references = decision_file_evidence_references(current["evidence"])
            if bound_evidence != evidence_candidate and not evidence_replacement_requested:
                unbound_references = []
                for reference in current_file_references:
                    try:
                        normalize_decision_file_evidence_reference(
                            reference,
                            require_digest=True,
                        )
                    except ValueError:
                        unbound_references.append(reference)
                rendered = ", ".join(unbound_references) or "retained file evidence"
                raise ConfigError(
                    "decision contract V7 cannot silently bind legacy file evidence; "
                    "supply the complete replacement with --evidence and name each prior "
                    f"stored value in --reason: {rendered}"
                )

            try:
                validate_decision_file_evidence_revision_reason(
                    current["evidence"],
                    bound_evidence,
                    reason,
                )
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if bound_evidence != current["evidence"]:
                fields_changed["evidence"] = [current["evidence"], bound_evidence]
            else:
                fields_changed.pop("evidence", None)

        if body_changed:
            body_path, body_sha, body_bytes = _write_body(config, body)
            body_format = (
                DECISION_BODY_FORMAT_CUSTOM
                if args.from_file is not None
                else DECISION_BODY_FORMAT_GENERATED_V1
            )
            fields_changed.update(
                {
                    "body_path": [current["body_path"], body_path],
                    "body_sha": [current["body_sha"], body_sha],
                    "body_bytes": [current["body_bytes"], body_bytes],
                    "body_format": [current["body_format"], body_format],
                }
            )

        if fields_changed:
            if status in {"accepted", "in_force"}:
                fields_changed["status"] = [status, "proposed"]
            event = Event(
                event_id=generate_event_id(),
                actor=_authoring_actor(config),
                kind="decision_metadata_updated",
                entity_id=current["dec_ulid"],
                thread_id=current["dec_ulid"],
                payload={
                    "decision_contract_version": DECISION_CONTRACT_VERSION,
                    "decision_id": current["dec_ulid"],
                    "reason": reason,
                    "change_kind": (
                        "content_revision"
                        if body_changed or status in {"accepted", "in_force"}
                        else "content_update"
                    ),
                    "fields_changed": fields_changed,
                },
            )
            result = append_event(config.events_path, event, lock_acquired=True)
            last_event_seq = result.event.event_seq
            did_update = True
            rebuild_all(config)
            render_all(config)
        else:
            last_event_seq = current["event_seq"]
    finally:
        lock_handle.release(last_event_seq=last_event_seq)

    if did_update:
        updated = _decision_metadata_snapshot(config, human_id)
        print(f"amended {human_id}; status={updated['status']}")
    else:
        print(f"unchanged {human_id}")
    return 0


def cmd_decision_accept(args: argparse.Namespace) -> int:
    config = load_config()
    approver = args.by.strip()
    notes = args.notes.strip()
    _ensure_participant(config, approver, role="approving human")
    if approver not in config.decision_approval_identities:
        raise ConfigError(
            f"DECISION_APPROVER_UNAUTHORIZED: {approver!r} is not in the configured "
            "direct-human approval authority"
        )
    if not notes:
        raise ConfigError("decision acceptance requires a non-empty approval note")
    if not sys.stdin.isatty():
        raise ConfigError(
            "decision acceptance requires direct human action in an interactive terminal; "
            "use the Workbench Approve and accept control instead"
        )

    rebuild_all(config)
    preview = _decision_acceptance_snapshot(config, args.identifier)
    if preview["status"] in {"accepted", "in_force"}:
        print(f"already {preview['status']} {preview['human_id']}")
        return 0
    if preview["status"] != "proposed":
        raise ConfigError(
            f"cannot accept {preview['human_id']} while status is {preview['status']}"
        )
    required_reviewers = preview["review_policy"].get("required_reviewers", [])
    if required_reviewers and approver not in required_reviewers:
        raise ConfigError(f"approver {approver!r} is not a required reviewer")
    if approver in preview["review_progress"]["approved_reviewers"]:
        print(f"already approved by {approver} for {preview['human_id']}")
        return 0
    _require_complete_decision(preview)

    confirmation = f"ACCEPT {preview['human_id']}"
    print(f"Decision: {preview['human_id']} - {preview['title']}")
    print(f"Body SHA-256: {preview['body_sha']}")
    print(f"Revision SHA-256: {preview['revision_sha']}")
    print(f"Tier: {preview['tier']}")
    print(f"Owner: {preview['owner']}")
    print(f"Applicability scope: {preview['applicability_scope']}")
    for pattern in preview["affected_code_globs"]:
        print(f"Affected code glob: {pattern}")
    for pattern in preview["exemptions"]:
        print(f"Exemption glob: {pattern}")
    for pattern in preview["generated_artifact_paths"]:
        print(f"Generated-artifact glob: {pattern}")
    for check in preview["required_checks"]:
        print(f"Required check: {check}")
    for verification in preview["verification"]:
        print(f"Verification command: {verification['command']}")
    for assumption in preview["assumptions"]:
        print(f"Assumption {assumption['id']}: {assumption['text']}")
        for reference in assumption.get("references", []):
            print(f"Assumption {assumption['id']} reference: {reference}")
    for invariant in preview["invariants"]:
        print(f"Invariant {invariant['invariant_id']}: {invariant['rule']}")
    for kind, references in preview["evidence"].items():
        for reference in references:
            print(f"Evidence {kind}: {reference}")
    if preview["review_policy"]:
        print("Required reviewers: " + ", ".join(preview["review_policy"]["required_reviewers"]))
        print(f"Approval quorum: {preview['review_policy']['approval_quorum']}")
    print(f"Approver: {approver}")
    print(f"Approval note: {notes}")
    if input(f"Type {confirmation} to approve this exact revision: ").strip() != confirmation:
        print("decision acceptance cancelled", file=sys.stderr)
        return 1

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        current = _decision_acceptance_snapshot(config, args.identifier)
        if current["status"] != "proposed":
            raise ConfigError(
                f"cannot accept {current['human_id']} while status is {current['status']}"
            )
        _require_complete_decision(current)
        if (
            current["dec_ulid"] != preview["dec_ulid"]
            or current["revision_sha"] != preview["revision_sha"]
        ):
            raise ConfigError(
                "decision changed after it was shown for approval; review the current revision "
                "and try again"
            )
        approved_utc = utc_now()
        event = Event(
            event_id=generate_event_id(),
            occurred_utc=approved_utc,
            actor=approver,
            kind="decision_accepted",
            entity_id=current["dec_ulid"],
            thread_id=current["dec_ulid"],
            payload={
                "decision_contract_version": max(
                    DECISION_CONTRACT_VERSION, int(current["contract_version"] or 0)
                ),
                "decision_id": current["dec_ulid"],
                "accepted_by": approver,
                "notes": notes,
                "approval_source": "interactive_cli",
                "approved_utc": approved_utc,
                "approved_body_sha": current["body_sha"],
                "approved_revision_sha": current["revision_sha"],
                "approval_authority_mode": config.decision_approval_authority_mode,
                "approval_authority_revision": (config.decision_approval_authority_revision),
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        render_all(config)
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    print(f"accepted {preview['human_id']}")
    return 0


def cmd_decision_activate_invariants(args: argparse.Namespace) -> int:
    """Record the one-time prospective invariant contract activation."""

    config = load_config()
    actor = args.by.strip()
    _ensure_participant(config, actor, role="activating human")
    if actor not in config.decision_approval_identities:
        raise ConfigError(
            f"DECISION_APPROVER_UNAUTHORIZED: {actor!r} is not in the configured "
            "direct-human approval authority"
        )
    if not sys.stdin.isatty():
        raise ConfigError("invariant activation requires direct human action in a terminal")
    check_sha = invariant_contract_self_check()
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        active = invariant_contract_activation(conn)
    finally:
        conn.close()
    if active is not None:
        print(f"decision invariant V1 already active at event {active.get('event_seq', 'unknown')}")
        return 0
    confirmation = "ACTIVATE DECISION INVARIANTS V1"
    print(f"Installed package: {__version__}")
    print(f"Contract self-check SHA-256: {check_sha}")
    print(
        "After activation, future production_invariant and compliance_security approvals "
        "must include at least one valid structured invariant. Existing approved decisions "
        "remain valid until revised."
    )
    if (
        input(f"Type {confirmation} to activate this prospective contract: ").strip()
        != confirmation
    ):
        print("decision invariant activation cancelled", file=sys.stderr)
        return 1
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            if invariant_contract_activation(conn) is not None:
                print("decision invariant V1 was activated concurrently")
                return 0
        finally:
            conn.close()
        activated_utc = utc_now()
        event = Event(
            event_id=generate_event_id(),
            occurred_utc=activated_utc,
            actor=actor,
            kind=DECISION_INVARIANT_ACTIVATION_EVENT,
            entity_id=DECISION_INVARIANT_SCHEMA,
            thread_id=DECISION_INVARIANT_SCHEMA,
            payload={
                "schema": DECISION_INVARIANT_SCHEMA,
                "package_version": __version__,
                "contract_check_sha256": check_sha,
                "activated_by": actor,
                "activation_source": "interactive_cli",
                "activated_utc": activated_utc,
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        render_all(config)
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    print(f"activated decision invariant V1 at event {last_event_seq}")
    return 0


def cmd_decision_revisit(args: argparse.Namespace) -> int:
    config = load_config()
    dec_ulid = _resolve_decision_or_die(config, args.identifier)
    payload = {
        "decision_id": dec_ulid,
        "reason": args.reason,
        "assumption_id": args.assumption,
        "new_decision_id": args.new_decision_id,
    }
    event = Event(
        event_id=generate_event_id(),
        actor=_authoring_actor(config),
        kind="decision_revisited",
        entity_id=dec_ulid,
        thread_id=dec_ulid,
        payload=payload,
    )
    append_event(config.events_path, event, lock_acquired=False)
    print(f"revisited {args.identifier}")
    return 0


def cmd_decision_supersede(args: argparse.Namespace) -> int:
    config = load_config()
    old_ulid = _resolve_decision_or_die(config, args.old_id)
    new_ulid = _resolve_decision_or_die(config, args.new_id)
    event = Event(
        event_id=generate_event_id(),
        actor=_authoring_actor(config),
        kind="decision_superseded",
        entity_id=old_ulid,
        thread_id=old_ulid,
        payload={
            "decision_id": old_ulid,
            "superseded_by": new_ulid,
            "migration_notes": args.migration_notes,
        },
    )
    append_event(config.events_path, event, lock_acquired=False)
    print(f"superseded {args.old_id} by {args.new_id}")
    return 0


def cmd_decision_retire(args: argparse.Namespace) -> int:
    config = load_config()
    dec_ulid = _resolve_decision_or_die(config, args.identifier)
    event = Event(
        event_id=generate_event_id(),
        actor=_authoring_actor(config),
        kind="decision_retired",
        entity_id=dec_ulid,
        thread_id=dec_ulid,
        payload={"decision_id": dec_ulid, "reason": args.reason},
    )
    append_event(config.events_path, event, lock_acquired=False)
    print(f"retired {args.identifier}")
    return 0


def _emit_ruling_write_receipt(
    args: argparse.Namespace,
    config: AgentMeshConfig,
    *,
    action: str,
    result: Any,
    text_result: str,
) -> int:
    if not _machine_write_output(args):
        print(text_result)
        if not result.derived_state_available:
            print(
                "agent-mesh: WRITE_COMMITTED_DERIVED_STATE_UNAVAILABLE: "
                f"canonical event {result.event_id} committed; repair or rebuild "
                "the derived state before retrying with changed input",
                file=sys.stderr,
            )
        return 0 if result.derived_state_available else WRITE_EXIT_COMMITTED_DERIVATION_UNAVAILABLE
    outcome = (
        "committed" if result.derived_state_available else "committed_derived_state_unavailable"
    )
    print(
        json.dumps(
            {
                "schema": WRITE_RECEIPT_SCHEMA,
                "ok": result.derived_state_available,
                "outcome": outcome,
                "committed": True,
                "derived_state": ("available" if result.derived_state_available else "unavailable"),
                "domain": "agent_ruling",
                "action": action,
                "id": result.ruling_id,
                "revision_sha256": result.revision_sha256,
                "event_id": result.event_id,
                "event_seq": result.event_seq,
                "created": result.created,
                "operation_key": args.operation_key,
                "project": {
                    "key": str(config.project_key),
                    "store_id": str(config.store_id),
                },
                "next": _write_receipt_next(
                    domain="agent_ruling",
                    identifier=result.ruling_id,
                    store_id=str(config.store_id),
                    operation_key=args.operation_key,
                    derived_state_available=result.derived_state_available,
                ),
            },
            sort_keys=True,
        )
    )
    return 0 if result.derived_state_available else WRITE_EXIT_COMMITTED_DERIVATION_UNAVAILABLE


def _ruling_content_payload(args: argparse.Namespace) -> dict[str, Any]:
    content = _read_optional_json_payload(args)
    if not content:
        raise ConfigError("ruling record or revision requires --json or --file")
    reserved = {
        "schema",
        "authority_basis",
        "work_ref",
        "operation_key",
        "revision_sha256",
        "expected_revision_sha256",
        "revision_reason",
    }
    overlap = sorted(reserved.intersection(content))
    if overlap:
        raise ConfigError(
            "ruling content JSON must not set CLI-bound fields: " + ", ".join(overlap)
        )
    authority_revision = args.authority_revision.strip()
    request_id = args.request_id.strip()
    return {
        **content,
        "schema": AGENT_RULING_SCHEMA,
        "authority_basis": [
            {
                "kind": "open_request_ruling_scope_v1",
                "request_id": request_id,
                "authority_revision_sha256": authority_revision,
            }
        ],
        "work_ref": {
            "kind": "canonical_reference",
            "domain": "request",
            "public_id": request_id,
            "revision_sha256": authority_revision,
        },
        "operation_key": args.operation_key.strip(),
    }


def cmd_ruling_record(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="ruling author")
    result = append_agent_ruling_event(
        config,
        kind="agent_ruling_recorded",
        actor=actor,
        payload=_ruling_content_payload(args),
    )
    suffix = "" if result.created else " (existing idempotent result)"
    return _emit_ruling_write_receipt(
        args,
        config,
        action="record",
        result=result,
        text_result=f"{result.ruling_id}\t{result.revision_sha256}{suffix}",
    )


def cmd_ruling_revise(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="ruling author")
    payload = _ruling_content_payload(args)
    payload["expected_revision_sha256"] = args.expected_revision.strip()
    payload["revision_reason"] = args.reason.strip()
    result = append_agent_ruling_event(
        config,
        kind="agent_ruling_revised",
        actor=actor,
        payload=payload,
        ruling_id=args.ruling_id.strip(),
    )
    suffix = "" if result.created else " (existing idempotent result)"
    return _emit_ruling_write_receipt(
        args,
        config,
        action="revise",
        result=result,
        text_result=f"{result.ruling_id}\t{result.revision_sha256}{suffix}",
    )


def cmd_ruling_withdraw(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="ruling author")
    result = append_agent_ruling_event(
        config,
        kind="agent_ruling_withdrawn",
        actor=actor,
        ruling_id=args.ruling_id.strip(),
        payload={
            "schema": AGENT_RULING_SCHEMA,
            "expected_revision_sha256": args.expected_revision.strip(),
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"withdrawn {result.ruling_id}{suffix}")
    return 0


def cmd_ruling_acknowledge(args: argparse.Namespace) -> int:
    return _cmd_ruling_human_response(args, kind="agent_ruling_acknowledged")


def cmd_ruling_challenge(args: argparse.Namespace) -> int:
    return _cmd_ruling_human_response(args, kind="agent_ruling_challenged")


def _cmd_ruling_human_response(args: argparse.Namespace, *, kind: str) -> int:
    config = load_config()
    actor = args.by.strip()
    _ensure_participant(config, actor, role="responding human")
    if actor not in config.decision_approval_identities:
        raise ConfigError(
            f"AGENT_RULING_HUMAN_AUTHORITY_INVALID: {actor!r} is not in the "
            "configured direct-human authority"
        )
    if not sys.stdin.isatty():
        raise ConfigError(
            "ruling acknowledgment and challenge require direct human action in an "
            "interactive terminal; use the Workbench human controls instead"
        )
    action = "ACKNOWLEDGE" if kind == "agent_ruling_acknowledged" else "CHALLENGE"
    confirmation = f"{action} {args.ruling_id.strip()}"
    print(f"Ruling: {args.ruling_id.strip()}")
    print(f"Exact revision: {args.expected_revision.strip()}")
    print(f"Reason: {args.reason.strip()}")
    if input(f"Type {confirmation} to record this human response: ").strip() != confirmation:
        print("ruling response cancelled", file=sys.stderr)
        return 1
    result = append_agent_ruling_event(
        config,
        kind=kind,
        actor=actor,
        ruling_id=args.ruling_id.strip(),
        payload={
            "schema": AGENT_RULING_SCHEMA,
            "expected_revision_sha256": args.expected_revision.strip(),
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
            "human_authority_mode": config.decision_approval_authority_mode,
            "human_authority_revision": config.decision_approval_authority_revision,
            "human_source": "interactive_cli",
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    past_tense = "acknowledged" if action == "ACKNOWLEDGE" else "challenged"
    print(f"{past_tense} {result.ruling_id}{suffix}")
    return 0


def _add_human_action_evidence_arguments(
    parser: argparse.ArgumentParser, *, context: str = "private ask evidence",
) -> None:
    parser.add_argument("--media", action="append", default=[], metavar="PATH",
                        help=f"explicitly select a PNG, JPEG, or MOV for {context}")
    parser.add_argument("--text-diff", metavar="PATH",
                        help="explicitly select a repository-relative text_diff.v1 manifest")
    parser.add_argument("--artifact-revision",
                        help="producer artifact revision bound to --text-diff")
    parser.add_argument("--text-diff-asset", action="append", default=[], metavar="PATH",
                        help="explicitly grant one repository-relative text-diff asset (repeatable)")


def _human_action_content_payload(args: argparse.Namespace) -> dict[str, Any]:
    content = _read_optional_json_payload(args)
    if not content:
        raise ConfigError("human action creation or revision requires --json or --file")
    reserved = {
        "schema",
        "configuration_revision_sha256",
        "operation_key",
        "revision_sha256",
        "expected_revision_sha256",
        "revision_reason",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
        "mcp_operation",
        "mcp_request",
    }
    overlap = sorted(reserved.intersection(content))
    if overlap:
        raise ConfigError(
            "human action content JSON must not set CLI-bound fields: " + ", ".join(overlap)
        )
    media_paths = getattr(args, "media", [])
    manifest_path = getattr(args, "text_diff", None)
    asset_paths = getattr(args, "text_diff_asset", [])
    artifact_revision = getattr(args, "artifact_revision", None)
    schema = getattr(args, "action_schema", HUMAN_ACTION_SCHEMA)
    evidence_keys = {"media_refs", "text_diff_ref", "text_diff_assets"}
    if media_paths or manifest_path or asset_paths or artifact_revision or evidence_keys.intersection(content):
        if schema != HUMAN_ACTION_SCHEMA_V3:
            raise ConfigError("HUMAN_ACTION_EVIDENCE_INVALID: evidence requires action schema v3")
    if schema == HUMAN_ACTION_SCHEMA_V3:
        # Admission precedes even private blob intake. Existing v2 qualification
        # and a hand-written content JSON cannot enable evidence-bearing writes.
        from agent_mesh.core.human_actions import require_human_action_evidence_write_readiness
        require_human_action_evidence_write_readiness()
    if (asset_paths or artifact_revision) and not manifest_path:
        raise ConfigError("HUMAN_ACTION_EVIDENCE_INVALID: --text-diff is required")
    if manifest_path and not artifact_revision:
        raise ConfigError("HUMAN_ACTION_EVIDENCE_INVALID: --artifact-revision is required")
    if (media_paths or manifest_path) and evidence_keys.intersection(content):
        raise ConfigError(
            "HUMAN_ACTION_EVIDENCE_INVALID: explicit intake cannot mix client-supplied evidence references"
        )
    if media_paths or manifest_path:
        from agent_mesh.core.human_action_evidence import import_media, import_text_diff
        config = load_config()
        try:
            if media_paths:
                content["media_refs"] = [
                    import_media(config.project_root, path, label=Path(path).name)
                    for path in media_paths
                ]
            if manifest_path:
                reference, inventory = import_text_diff(
                    config.project_root, manifest_path, artifact_revision=artifact_revision,
                    asset_paths=asset_paths,
                )
                content["text_diff_ref"] = reference
                content["text_diff_assets"] = inventory
        except (OSError, ValueError) as exc:
            raise ConfigError(f"HUMAN_ACTION_EVIDENCE_INVALID: {exc}") from exc
    return {
        **content,
        "schema": schema,
        "configuration_revision_sha256": args.configuration_revision.strip(),
        "operation_key": args.operation_key.strip(),
    }


def _human_action_human_authority(
    config: AgentMeshConfig,
    actor: str,
    *,
    action: str,
    detail: str,
    configuration_revision: str | None = None,
    existing_exact_retry: bool = False,
) -> dict[str, str]:
    _ensure_participant(config, actor, role="responding human")
    if configuration_revision is None:
        if actor not in config.decision_approval_identities:
            raise ConfigError(
                f"HUMAN_ACTION_HUMAN_AUTHORITY_INVALID: {actor!r} is not in the "
                "configured direct-human authority"
            )
        authority_mode = config.decision_approval_authority_mode
        authority_revision = config.decision_approval_authority_revision
    else:
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = conn.execute(
                "SELECT revision_sha256, enabled, recipients_json "
                "FROM human_action_configuration WHERE singleton_id=1"
            ).fetchone()
        finally:
            conn.close()
        recipients = set(json_loads(row["recipients_json"], [])) if row is not None else set()
        actual_revision = str(row["revision_sha256"]) if row is not None else ""
        if (
            row is None
            or not bool(row["enabled"])
            or actor not in recipients
            or configuration_revision.strip() != actual_revision
        ):
            raise ConfigError(
                f"HUMAN_ACTION_HUMAN_AUTHORITY_INVALID: {actor!r} is not a current "
                "configured human-action recipient or the configuration revision is stale"
            )
        authority_mode = "human_action_recipients"
        authority_revision = actual_revision
    if not sys.stdin.isatty():
        raise ConfigError(
            f"human action {action} requires direct human action in an interactive "
            "terminal; use the Workbench human controls instead"
        )
    if not existing_exact_retry:
        print(detail)
        confirmation = f"{action.upper()} HUMAN ACTION"
        if input(f"Type {confirmation} to continue: ").strip() != confirmation:
            raise ConfigError(f"human action {action} cancelled")
    return {
        "human_authority_mode": authority_mode,
        "human_authority_revision": authority_revision,
        "human_source": "interactive_cli",
    }


def _human_action_writer_cli_guard(args: argparse.Namespace) -> None:
    if getattr(args, "instance", None) or selected_agent_instance():
        raise ConfigError("HUMAN_ACTION_WRITER_HUMAN_ONLY: agent instance binding is not permitted")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ConfigError("HUMAN_ACTION_WRITER_HUMAN_ONLY: interactive terminal required")


def _existing_writer_operation_preview(config: AgentMeshConfig, operation_key: str) -> str | None:
    """Find only an already committed preview; core verifies the whole retry."""
    from agent_mesh.store.read_model import open_read_model

    with open_read_model(config) as snapshot:
        row = snapshot.conn.execute(
            "SELECT payload_json FROM human_action_writer_capability_events WHERE operation_key=?",
            (operation_key,),
        ).fetchone()
        if row is None:
            return None
        return str(json.loads(str(row["payload_json"]))["preview_revision_sha256"])


def cmd_human_action_writer_enable(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_writer import append_human_action_writer_change
    from agent_mesh.core.human_action_writer_probe import (
        HumanActionWriterProbeProducer, read_scope_manifest_file,
    )

    _human_action_writer_cli_guard(args)
    config = load_config()
    committed_preview = _existing_writer_operation_preview(config, args.operation_key)
    scope = (read_scope_manifest_file(args.scope_file)
             if committed_preview is None and args.scope_file is not None else None)
    result = append_human_action_writer_change(
        config, actor=args.by.strip(), state="enabled", reason=args.reason,
        preview_revision_sha256=args.preview_revision,
        operation_key=args.operation_key,
        producer=HumanActionWriterProbeProducer(
            governing_repo=args.governing_repo, fixture_file=args.fixture_file,
            experience_session=args.experience_session,
            experience_reviewer=args.by.strip(),
        ),
        scope_manifest=scope,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_human_action_writer_disable(args: argparse.Namespace) -> int:
    from agent_mesh.core.human_action_writer import (
        append_human_action_writer_change,
        prepare_human_action_writer_change,
    )

    _human_action_writer_cli_guard(args)
    config = load_config()
    committed_preview = _existing_writer_operation_preview(config, args.operation_key)
    if committed_preview is not None:
        result = append_human_action_writer_change(
            config, actor=args.by.strip(), state="disabled", reason=args.reason,
            preview_revision_sha256=committed_preview,
            expected_capability_revision_sha256=args.expected_capability_revision,
            operation_key=args.operation_key,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    preview = prepare_human_action_writer_change(
        config, actor=args.by.strip(), state="disabled", reason=args.reason,
    )
    if preview.get("expected_capability_revision_sha256") != args.expected_capability_revision:
        raise ConfigError("HUMAN_ACTION_WRITER_PREVIEW_STALE: capability revision changed")
    result = append_human_action_writer_change(
        config, actor=args.by.strip(), state="disabled", reason=args.reason,
        preview_revision_sha256=preview["preview_revision_sha256"],
        expected_capability_revision_sha256=args.expected_capability_revision,
        operation_key=args.operation_key,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_human_action_writer_experience_serve(args: argparse.Namespace) -> int:
    """Human-only, separately authorized disposable host; never starts Safari."""

    import os
    import secrets
    from http.server import ThreadingHTTPServer
    from urllib.parse import urlparse

    from agent_mesh.core.human_action_writer import _fixture_golden, _fixture_path_without_symlinks
    from agent_mesh.core.human_action_writer_probe import (
        EXPERIENCE_SESSION_SCHEMA, default_writer_probe_producer,
        read_scope_manifest_file,
    )
    from agent_mesh.workbench import (
        WorkbenchContext, disposable_writer_experience_handler,
        workbench_launch_url,
    )

    _human_action_writer_cli_guard(args)
    if (not 1024 <= args.port <= 65535
            or not 1 <= args.safari_window <= 16 or not 1 <= args.safari_tab <= 32):
        raise ConfigError("Disposable experience port/window/tab is invalid or unavailable")
    config = load_config(args.session_root)
    golden = _fixture_golden(args.golden_fixture_root)
    actor = args.by.strip()
    if actor not in config.decision_approval_identities or actor != golden["answer"]["actor"]:
        raise ConfigError("HUMAN_ACTION_FIXTURE_HUMAN_REQUIRED: exact fixture recipient is required")
    scope = read_scope_manifest_file(args.scope_file)
    root = config.project_root.resolve(strict=True)
    selector_path = root / ".agent-mesh" / "writer-experience-selector.json"
    bookmark_path = root / ".agent-mesh" / "writer-experience-bookmark.html"
    if any(path.exists() or path.is_symlink() for path in (selector_path, bookmark_path)):
        raise ConfigError("Disposable experience private artifact already exists")
    installed = default_writer_probe_producer().writer_identity(config)
    if installed is None:
        raise ConfigError("Disposable experience installed renderer identity is unavailable")
    print("Disposable fixture expected choices (select manually; nothing is preselected):")
    for choice in golden["answer"]["payload"]["selected_answers"]:
        print(f"  {choice['question_id']}: {choice['selected_choice_id']} — "
              f"{choice['selected_option']['label']}")
    phrase = f"SERVE DISPOSABLE {config.store_id} {args.port}"
    if input(f"Type {phrase} to serve only this scratch fixture: ").strip() != phrase:
        raise ConfigError("Disposable experience serve was not confirmed")
    url = f"http://127.0.0.1:{args.port}"
    if urlparse(url).hostname != "127.0.0.1":
        raise ConfigError("Disposable experience host must be loopback")
    context = WorkbenchContext(
        server_url=url, start_command="disposable writer experience fixture",
        bookmark_path=bookmark_path, default_repo_id=config.store_id,
        access_token=secrets.token_urlsafe(32), managed_service=False,
        code_fingerprint=installed["writer_implementation_sha256"],
    )
    with disposable_writer_experience_handler(
        root, golden_fixture_root=args.golden_fixture_root, scope_manifest=scope,
        context=context,
    ) as handler:
        nonce = handler.disposable_experience_session_nonce
        selector = {
            "schema": EXPERIENCE_SESSION_SCHEMA, "browser": "Safari",
            "window": args.safari_window, "tab": args.safari_tab,
            "fixture_root": str(root), "harness_session_nonce": nonce,
        }
        bookmark_html = (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            "<meta name=\"referrer\" content=\"no-referrer\">"
            "<title>Disposable Agent Mesh fixture</title></head><body>"
            "<p>Opening the disposable fixture Workbench…</p><script>"
            f"window.location.replace({json.dumps(workbench_launch_url(context))})"
            "</script></body></html>"
        )
        directory = _fixture_path_without_symlinks(config.agent_dir)
        directory_fd = os.open(
            directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        )
        created: dict[str, tuple[int, int]] = {}
        try:
            def create_private(name: str, payload: bytes) -> None:
                descriptor = os.open(
                    name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600, dir_fd=directory_fd,
                )
                stat_result = os.fstat(descriptor)
                created[name] = (stat_result.st_dev, stat_result.st_ino)
                with os.fdopen(descriptor, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())

            create_private(selector_path.name, (json.dumps(selector, sort_keys=True) + "\n").encode())
            create_private(bookmark_path.name, bookmark_html.encode())
            if not os.path.samestat(os.fstat(directory_fd), os.stat(directory, follow_symlinks=False)):
                raise ConfigError("Disposable experience directory changed")
            server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
            try:
                print(json.dumps({"url": url, "selector_file": str(selector_path),
                                  "private_bookmark_file": str(bookmark_path),
                                  "provenance": "disposable_harness",
                                  "session_nonce": nonce}, sort_keys=True))
                server.serve_forever()
            finally:
                server.server_close()
        finally:
            artifact_changed = False
            try:
                for name, identity in reversed(list(created.items())):
                    try:
                        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if (current.st_dev, current.st_ino) != identity:
                        artifact_changed = True
                        continue
                    os.unlink(name, dir_fd=directory_fd)
            finally:
                os.close(directory_fd)
            if artifact_changed:
                raise ConfigError("Disposable experience private artifact changed")
    return 0


def cmd_human_action_configure(args: argparse.Namespace) -> int:
    config = load_config()
    actor = args.by.strip()
    content = _read_optional_json_payload(args)
    if not content:
        raise ConfigError("human action configuration requires --json or --file")
    reserved = {
        "schema",
        "expected_revision_sha256",
        "operation_key",
        "revision_sha256",
        "human_authority_mode",
        "human_authority_revision",
        "human_source",
    }
    overlap = sorted(reserved.intersection(content))
    if overlap:
        raise ConfigError(
            "human action configuration JSON must not set CLI-bound fields: " + ", ".join(overlap)
        )
    authority = _human_action_human_authority(
        config,
        actor,
        action="configure",
        detail=(
            "Human-action configuration will replace the complete effective mapping.\n"
            f"Expected current revision: {args.expected_revision.strip()}"
        ),
    )
    result = append_human_action_event(
        config,
        kind="human_action_configuration_revised",
        actor=actor,
        payload={
            **content,
            "schema": HUMAN_ACTION_CONFIG_SCHEMA,
            "expected_revision_sha256": args.expected_revision.strip(),
            "operation_key": args.operation_key.strip(),
            **authority,
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"human-action configuration\t{result.revision_sha256}{suffix}")
    return 0


def _cmd_human_action_maintenance(args: argparse.Namespace, *, kind: str) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="human-action maintenance actor")
    payload: dict[str, Any] = {
        "schema": HUMAN_ACTION_MAINTENANCE_SCHEMA,
        "mail_schema_version": 9,
        "operation_key": args.operation_key.strip(),
        "expected_store_id": args.expected_store.strip(),
        "expected_revision_sha256": args.expected_revision.strip(),
        "expected_curation_revision_sha256": args.expected_curation_revision.strip(),
        "configuration_revision_sha256": args.configuration_revision.strip(),
        "reason": args.reason,
    }
    if kind == "human_action_maintain_revised":
        changes = _read_optional_json_payload(args)
        if not changes:
            raise ConfigError("maintain-revise requires a non-empty changes JSON object")
        payload["changes"] = changes
    result = append_human_action_event(
        config, kind=kind, actor=actor, action_id=args.action_id.strip(), payload=payload,
    )
    if not result.derived_available:
        print(
            f"{result.action_id}\tCOMMITTED_DERIVED_UNAVAILABLE"
            f"\tevent={result.event_id}\tseq={result.event_seq}"
            "\tUse the same operation key to recover; do not issue a new key."
        )
        return 0
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"{result.action_id}\t{result.revision_sha256}{suffix}")
    return 0


def cmd_human_action_maintain_revise(args: argparse.Namespace) -> int:
    return _cmd_human_action_maintenance(args, kind="human_action_maintain_revised")


def cmd_human_action_maintain_withdraw(args: argparse.Namespace) -> int:
    return _cmd_human_action_maintenance(args, kind="human_action_maintain_withdrawn")


def cmd_human_action_create(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="human-action author")
    payload = _human_action_content_payload(args)
    from agent_mesh.core.human_actions import _EVIDENCE_INTAKE_AUTHORITY
    result = append_human_action_event(
        config,
        kind="human_action_created",
        actor=actor,
        payload=payload,
        _evidence_intake_authority=(
            _EVIDENCE_INTAKE_AUTHORITY if getattr(args, "media", []) or getattr(args, "text_diff", None) else None
        ),
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"{result.action_id}\t{result.revision_sha256}{suffix}")
    return 0


def cmd_human_action_revise(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="human-action author")
    payload = _human_action_content_payload(args)
    payload.update(
        {
            "expected_revision_sha256": args.expected_revision.strip(),
            "revision_reason": args.reason.strip(),
        }
    )
    from agent_mesh.core.human_actions import _EVIDENCE_INTAKE_AUTHORITY
    result = append_human_action_event(
        config,
        kind="human_action_revised",
        actor=actor,
        action_id=args.action_id.strip(),
        payload=payload,
        _evidence_intake_authority=(
            _EVIDENCE_INTAKE_AUTHORITY if getattr(args, "media", []) or getattr(args, "text_diff", None) else None
        ),
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"{result.action_id}\t{result.revision_sha256}{suffix}")
    return 0


def _grouped_answer_ids(raw: str, questions: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Accept one ID-only answer for each current question, in canonical order."""

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    try:
        answers = json.loads(raw, object_pairs_hook=unique_pairs)
    except (TypeError, ValueError):
        raise ConfigError("HUMAN_ACTION_RESPONSE_INVALID: --answers-json must be valid ID-only JSON") from None
    if (type(answers) is not list or len(answers) != len(questions)
            or not 2 <= len(answers) <= 6):
        raise ConfigError("HUMAN_ACTION_RESPONSE_INVALID: answer every current question exactly once")
    selected: list[dict[str, str]] = []
    for answer, question in zip(answers, questions):
        if (type(answer) is not dict
                or set(answer) != {"question_id", "selected_choice_id"}
                or type(answer["question_id"]) is not str
                or type(answer["selected_choice_id"]) is not str
                or answer["question_id"] != question["id"]
                or answer["selected_choice_id"] not in {
                    option["id"] for option in question["options"]
                }):
            raise ConfigError("HUMAN_ACTION_RESPONSE_INVALID: answers must match ordered current question and option IDs")
        selected.append(answer)
    return selected


def _retry_committed_grouped_response(
    config: AgentMeshConfig, args: argparse.Namespace, actor: str,
) -> bool:
    """Reconcile only a prior exact operation, never admit a new response."""
    from agent_mesh.store.read_model import open_read_model

    with open_read_model(config) as snapshot:
        prior = snapshot.conn.execute(
            "SELECT event_kind FROM human_action_events WHERE operation_key=?",
            (args.operation_key.strip(),),
        ).fetchone()
        if prior is None:
            return False
        row = snapshot.conn.execute(
            "SELECT questions_json FROM human_actions WHERE action_id=?",
            (args.action_id.strip(),),
        ).fetchone()
    if getattr(args, "instance", None) or selected_agent_instance():
        raise ConfigError("HUMAN_ACTION_HUMAN_AUTHORITY_INVALID: agent instance binding is not permitted")
    if row is None:
        raise ConfigError("HUMAN_ACTION_OPERATION_CONFLICT: exact action unavailable")
    questions = json_loads(row["questions_json"], [])
    selected_answers = _grouped_answer_ids(args.answers_json, questions)
    authority = _human_action_human_authority(
        config, actor, action="respond", detail="",
        configuration_revision=args.configuration_revision,
        existing_exact_retry=True,
    )
    result = append_human_action_event(
        config, kind="human_action_responded", actor=actor,
        action_id=args.action_id.strip(),
        payload={
            "schema": HUMAN_ACTION_RESPONSE_SCHEMA_V3,
            "expected_revision_sha256": args.expected_revision.strip(),
            "configuration_revision_sha256": args.configuration_revision.strip(),
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
            "response_origin": "direct_recipient",
            "selected_answers": selected_answers,
            **authority,
        },
    )
    if result.created:
        raise ConfigError("HUMAN_ACTION_OPERATION_CONFLICT: retry unexpectedly created an event")
    print(f"responded {result.action_id} (existing idempotent result)")
    return True


def cmd_human_action_respond(args: argparse.Namespace) -> int:
    config = load_config()
    actor = args.by.strip()
    response_text = str(args.response or "").strip()
    selected: dict[str, Any] = {}
    grouped = getattr(args, "answers_json", None) is not None
    if grouped:
        if _retry_committed_grouped_response(config, args, actor):
            return 0
        require_human_action_write_readiness(
            "human_action_responded", {"schema": HUMAN_ACTION_RESPONSE_SCHEMA_V3},
            config=config,
        )
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = conn.execute(
                "SELECT kind, contract_version, revision_sha256, questions_json FROM human_actions WHERE action_id=?",
                (args.action_id.strip(),),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            raise ConfigError(f"HUMAN_ACTION_UNKNOWN: {args.action_id.strip()}")
        if str(row["revision_sha256"]) != args.expected_revision.strip():
            raise ConfigError("HUMAN_ACTION_REVISION_STALE: refresh the action before answering")
        if str(row["kind"]) != "choice" or str(row["contract_version"]) not in {HUMAN_ACTION_SCHEMA_V2, HUMAN_ACTION_SCHEMA_V3}:
            raise ConfigError("HUMAN_ACTION_RESPONSE_INVALID: action is not a grouped v2 choice")
        questions = json_loads(row["questions_json"], [])
        selected = {"selected_answers": _grouped_answer_ids(args.answers_json, questions)}
        response_text = "\n".join(
            f"{question['prompt']}: {next(option['label'] for option in question['options'] if option['id'] == answer['selected_choice_id'])}"
            for question, answer in zip(questions, selected["selected_answers"])
        )
    if args.choice:
        choice_id = args.choice.strip()
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = conn.execute(
                "SELECT kind, revision_sha256, choice_options_json FROM human_actions "
                "WHERE action_id=?",
                (args.action_id.strip(),),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            raise ConfigError(f"HUMAN_ACTION_UNKNOWN: {args.action_id.strip()}")
        if str(row["revision_sha256"]) != args.expected_revision.strip():
            raise ConfigError("HUMAN_ACTION_REVISION_STALE: refresh the action before choosing")
        if str(row["kind"]) != "choice":
            raise ConfigError("HUMAN_ACTION_CHOICE_RESPONSE_INVALID: action is not a choice")
        choice = next(
            (
                dict(option)
                for option in json_loads(row["choice_options_json"], [])
                if isinstance(option, dict) and str(option.get("id") or "") == choice_id
            ),
            None,
        )
        if choice is None:
            raise ConfigError(
                "HUMAN_ACTION_CHOICE_REVISION_STALE: option is not part of the "
                "exact current action revision"
            )
        response_text = f"{choice['id']} — {choice['label']}: {choice['description']}"
        selected = {"selected_choice_id": choice_id, "selected_choice": choice}
    authority = _human_action_human_authority(
        config,
        actor,
        action="respond",
        detail=(
            f"Human action: {args.action_id.strip()}\n"
            f"Exact revision: {args.expected_revision.strip()}\n"
            f"Response: {response_text}"
        ),
        configuration_revision=args.configuration_revision,
    )
    result = append_human_action_event(
        config,
        kind="human_action_responded",
        actor=actor,
        action_id=args.action_id.strip(),
        payload={
            "schema": HUMAN_ACTION_RESPONSE_SCHEMA_V3 if grouped else human_action_response_schema(response_text),
            "expected_revision_sha256": args.expected_revision.strip(),
            "configuration_revision_sha256": args.configuration_revision.strip(),
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
            "response_origin": "direct_recipient",
            **({} if grouped else {"response_text": response_text}),
            **selected,
            **authority,
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"responded {result.action_id}{suffix}")
    return 0


def cmd_human_action_curate(args: argparse.Namespace) -> int:
    config = load_config()
    if bool(args.by) == bool(args.actor):
        raise ConfigError("human action curation requires exactly one of --by or --from")
    actor = args.by.strip() if args.by else _authoring_actor(config, explicit_actor=args.actor)
    authority: dict[str, str] = {}
    if args.by:
        authority = _human_action_human_authority(
            config,
            actor,
            action="curate",
            detail=(
                f"Human action: {args.action_id.strip()}\n"
                f"Attention: {args.attention}\nReason: {args.reason.strip()}"
            ),
            configuration_revision=args.configuration_revision,
        )
    else:
        _ensure_participant(config, actor, role="human-action curator")
    result = append_human_action_event(
        config,
        kind="human_action_curated",
        actor=actor,
        action_id=args.action_id.strip(),
        payload={
            "schema": HUMAN_ACTION_SCHEMA,
            "expected_revision_sha256": args.expected_revision.strip(),
            "expected_curation_revision_sha256": (args.expected_curation_revision.strip()),
            "configuration_revision_sha256": args.configuration_revision.strip(),
            "attention_code": args.attention,
            "relative_order": args.relative_order,
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
            **authority,
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"curated {result.action_id}\t{result.revision_sha256}{suffix}")
    return 0


def _cmd_human_action_simple_transition(
    args: argparse.Namespace, *, kind: str, confirmation_action: str
) -> int:
    config = load_config()
    if args.by and args.actor:
        raise ConfigError("use only one of --by or --from")
    actor = args.by.strip() if args.by else _authoring_actor(config, explicit_actor=args.actor)
    authority: dict[str, str] = {}
    if args.by:
        authority = _human_action_human_authority(
            config,
            actor,
            action=confirmation_action,
            detail=(f"Human action: {args.action_id.strip()}\nReason: {args.reason.strip()}"),
            configuration_revision=args.configuration_revision,
        )
    else:
        _ensure_participant(config, actor, role="human-action author")
    result = append_human_action_event(
        config,
        kind=kind,
        actor=actor,
        action_id=args.action_id.strip(),
        payload={
            "schema": HUMAN_ACTION_SCHEMA,
            "expected_revision_sha256": args.expected_revision.strip(),
            "configuration_revision_sha256": args.configuration_revision.strip(),
            "reason": args.reason.strip(),
            "operation_key": args.operation_key.strip(),
            **authority,
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"{confirmation_action} {result.action_id}{suffix}")
    return 0


def cmd_human_action_withdraw(args: argparse.Namespace) -> int:
    return _cmd_human_action_simple_transition(
        args, kind="human_action_withdrawn", confirmation_action="withdrawn"
    )


def cmd_human_action_reopen(args: argparse.Namespace) -> int:
    return _cmd_human_action_simple_transition(
        args, kind="human_action_reopened", confirmation_action="reopened"
    )


def cmd_human_action_release_pin(args: argparse.Namespace) -> int:
    if not args.by:
        raise ConfigError("release-pin requires --by and direct human confirmation")
    return _cmd_human_action_simple_transition(
        args,
        kind="human_action_human_pin_released",
        confirmation_action="released pin for",
    )


def cmd_handoff_write(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="handoff author")
    content = _read_optional_json_payload(args)
    if not content:
        raise ConfigError("handoff write requires --json or --file")
    reserved = {"schema", "operation_key", "git_snapshot_sha256"}
    overlap = sorted(reserved.intersection(content))
    if overlap:
        raise ConfigError("handoff JSON must not set CLI-bound fields: " + ", ".join(overlap))
    git_snapshot_sha256 = ""
    if args.capture_git:
        try:
            git_snapshot_sha256 = capture_git_snapshot_identity(
                config.project_root,
                deadline_monotonic=time.monotonic() + 5.0,
            )
        except GitChangeUnavailable as exc:
            raise ConfigError(f"handoff Git snapshot unavailable: {exc}") from exc
    result = append_handoff(
        config,
        actor=actor,
        payload={
            **content,
            "schema": HANDOFF_SCHEMA,
            "operation_key": args.operation_key.strip(),
            "git_snapshot_sha256": git_snapshot_sha256,
        },
    )
    suffix = "" if result.created else " (existing idempotent result)"
    print(f"{result.handoff_id}\t{result.revision_sha256}{suffix}")
    return 0


def cmd_handoff_preview(args: argparse.Namespace) -> int:
    from agent_mesh.core.handoff_context import preview_handoff_resume
    from agent_mesh.store.sqlite import resolve_agent_instance

    config = load_config()
    payload = _read_optional_json_payload(args)
    if not payload:
        raise ConfigError("handoff preview requires --json or --file")
    with open_read_model(
        config, max_bytes=64 * 1024 * 1024, max_events=50_000,
        deadline_monotonic=time.monotonic() + 10.0,
    ) as snapshot:
        actor = resolve_authoring_actor(
            snapshot.records, default_actor=config.default_sender, explicit_actor=args.actor,
            configured_participants=config.participants,
        )
        _ensure_participant(config, actor, role="handoff author")
        selected = selected_agent_instance()
        instance = resolve_agent_instance(snapshot.conn, selected) if selected else None
        result = preview_handoff_resume(
            config, snapshot, actor=actor, author_instance=str(instance["label"]) if instance else "",
            payload=payload, operation_key=args.operation_key.strip(), capture_git=args.capture_git,
            expected_head="" if args.expected_head == "none" else args.expected_head,
            max_bytes=args.max_bytes,
        )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_handoff_save(args: argparse.Namespace) -> int:
    from agent_mesh.core.handoff import _one_line, save_handoff

    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="handoff author")
    content = _read_optional_json_payload(args)
    if not content:
        raise ConfigError("handoff save requires --json or --file")
    expected_head = args.expected_head
    if expected_head == "none":
        expected_head = ""
    result = save_handoff(
        config,
        actor=actor,
        payload=content,
        operation_key=args.operation_key.strip(),
        capture_git=args.capture_git,
        expected_head=expected_head,
    )
    print(
        json.dumps(
            {
                "schema": "agent-mesh.handoff-save-receipt.v1",
                "handoff_id": result.handoff_id,
                "revision_sha256": result.revision_sha256,
                "created": result.created,
                "operation_key": args.operation_key.strip(),
                "project": {"key": str(config.project_key), "store_id": str(config.store_id)},
                "lane": _one_line(content["lane"], field="lane", max_bytes=128),
                "resume_argv": ["agent-q", "handoff", "resume", result.handoff_id, "--json"],
                "workbench": {
                    "view": "handoffs",
                    "id": result.handoff_id,
                    "project_key": str(config.project_key),
                    "store_id": str(config.store_id),
                },
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


BACKLOG_PAYLOAD_FIELDS = {
    "id",
    "title",
    "item_type",
    "summary",
    "root_cause_summary",
    "architectural_category",
    "status",
    "priority",
    "launch_scope",
    "release_phase",
    "production_state",
    "disposition",
    "owner_hint",
    "owner_instance_id",
    "lane",
    "notes",
    "human_attention",
    "workflow_origin",
    "refs",
}


def cmd_backlog_upsert(args: argparse.Namespace) -> int:
    from agent_mesh.core.backlog_service import upsert_backlog_item

    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    if actor not in config.participants:
        raise ConfigError(
            f"PARTICIPANT_UNKNOWN: actor {actor!r} is not in participants. "
            "For work discovered in another registered project, create or identify "
            "the source backlog item and run `agent-mesh backlog refer` from that "
            "source project; a direct target backlog write requires explicit "
            "target-project onboarding."
        )
    json_payload = _read_optional_json_payload(args)
    write_mode = getattr(args, "backlog_write_mode", "upsert")
    requested_item_id = (getattr(args, "item_id", None) or str(json_payload.get("id", ""))).strip()
    mint_item_id = write_mode == "create" or (write_mode == "upsert" and not requested_item_id)
    if write_mode == "create" and json_payload.get("id"):
        raise ConfigError("backlog create allocates its ID; remove JSON field id")
    if write_mode == "update" and not requested_item_id:
        raise ConfigError("backlog update requires an item ID")
    if mint_item_id and not (args.title or str(json_payload.get("title", "")).strip()):
        raise ConfigError("backlog creation requires --title or JSON field title")
    operation = _operation_from_args(
        args,
        domain="backlog",
        action=write_mode,
        input_value={
            "actor": actor,
            "write_mode": write_mode,
            "requested_item_id": requested_item_id or None,
            "json_payload": json_payload,
            "fields": {
                field: getattr(args, field, None)
                for field in (
                    "title",
                    "item_type",
                    "summary",
                    "root_cause_summary",
                    "architectural_category",
                    "status",
                    "priority",
                    "launch_scope",
                    "release_phase",
                    "production_state",
                    "disposition",
                    "owner_hint",
                    "owner_instance",
                    "lane",
                    "notes",
                    "requires_human_attention",
                    "clear_human_attention",
                    "attention_reason",
                    "workflow_origin",
                    "ref",
                )
            },
        },
    )

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        prior = find_write_operation(read_event_records(config.events_path), operation)
        if prior is not None:
            record = dict(prior)
            last_event_seq = record.get("event_seq")
            item_id = str(record["entity_id"])
            prior_payload = record.get("payload", {})
            prior_intent = str(prior_payload.get("write_intent") or write_mode)
            action = (
                "upserted"
                if write_mode == "upsert"
                else ("created" if prior_intent == "create" else "updated")
            )
            return _emit_write_receipt(
                args,
                config,
                record=record,
                domain="backlog",
                action=write_mode,
                identifier=item_id,
                created=False,
                derived_state_available=True,
                text_result=f"{action} {item_id}",
            )
        json_owner_instance = json_payload.get("owner_instance_id")
        owner_instance_ref = (getattr(args, "owner_instance", None) or "").strip()
        if not owner_instance_ref and json_owner_instance is not None:
            owner_instance_ref = str(json_owner_instance).strip()
        args.owner_instance_id = None
        if owner_instance_ref:
            owner_instance = _agent_instance_snapshot(
                config, owner_instance_ref, require_active=True
            )
            args.owner_instance_id = str(owner_instance["id"])
            json_payload["owner_instance_id"] = args.owner_instance_id
        occurred_utc = utc_now()
        item_id = (
            _allocate_backlog_id(config, occurred_utc=occurred_utc)
            if mint_item_id
            else requested_item_id
        )
        existing = _backlog_item_payload_from_projection(config, item_id)
        if write_mode == "update" and existing is None:
            raise ConfigError(f"backlog item not found: {item_id}")
        if write_mode == "upsert" and requested_item_id and existing is not None:
            raise ConfigError(
                f"{BACKLOG_ID_COLLISION}: {item_id} already exists; "
                f"use backlog update {item_id} for an intentional change"
            )
        if mint_item_id:
            write_intent = "create"
        elif write_mode == "update":
            write_intent = "update"
        else:
            write_intent = "create"
        def prepare_payload():
            payload = _merge_backlog_payload(existing, json_payload, args, item_id=item_id)
            human_attention = payload.get("human_attention")
            if isinstance(human_attention, dict) and human_attention.get("required"):
                _ensure_participant(config, str(human_attention["recipient"]), role="human Attention recipient")
            return payload

        record, created, derived_state_available = upsert_backlog_item(
            config, lock_handle=lock_handle, actor=actor, item_id=item_id,
            occurred_utc=occurred_utc, write_intent=write_intent, prepare_payload=prepare_payload,
            commit=lambda event: _canonical_event_after_write(
                config, event=event, operation=operation, lock_handle=lock_handle,
            ),
        )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    if write_mode == "upsert":
        action = "upserted"
    else:
        action = "created" if write_intent == "create" else "updated"
    item_id = str(record["entity_id"])
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="backlog",
        action=write_mode,
        identifier=item_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=f"{action} {item_id}",
    )


def cmd_backlog_tracking_control(args: argparse.Namespace) -> int:
    """Run one explicitly confirmed, human-intended backlog tracking control."""

    if not sys.stdin.isatty():
        raise ConfigError(
            "backlog tracking requires a human-intended action in an interactive terminal; "
            "use the authenticated Workbench control instead"
        )
    config = load_config()
    actor = str(args.by or "").strip()
    _ensure_participant(config, actor, role="tracking human")
    item_id = str(args.item_id or "").strip()
    operation = str(args.tracking_operation)
    reason = str(args.reason or "").strip()
    operation_key = str(args.operation_key or "").strip()
    if not item_id or not reason or not operation_key:
        raise ConfigError("backlog tracking item, reason, and operation key are required")

    records = read_event_records(config.events_path)
    prior_payload = None
    for record in records:
        candidate = record.get("payload")
        if (
            record.get("kind") == BACKLOG_TRACKING_EVENT_KIND
            and isinstance(candidate, dict)
            and candidate.get("operation_key") == operation_key
        ):
            prior_payload = normalize_backlog_tracking_payload(candidate)
            break
    if prior_payload is not None:
        expected_retry = {
            "item_id": item_id,
            "operation": operation,
            "recipient": actor,
            "reason": reason,
            "human_source": "interactive_cli",
        }
        if any(prior_payload[key] != value for key, value in expected_retry.items()):
            raise ConfigError(
                "backlog tracking operation key was already used for different content"
            )
        payload = prior_payload
    else:
        rebuild_all(config)
        conn = connect(config.db_path)
        try:
            initialize_schema(conn)
            row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (item_id,)).fetchone()
            if row is None:
                raise ConfigError(f"backlog item not found: {item_id}")
            configuration = conn.execute(
                "SELECT enabled, recipients_json, revision_sha256 "
                "FROM human_action_configuration WHERE singleton_id=1"
            ).fetchone()
            if configuration is None or not bool(configuration["enabled"]):
                raise ConfigError("backlog tracking human-action authority is disabled")
            recipients = json_loads(configuration["recipients_json"], [])
            if actor not in recipients:
                raise ConfigError(f"backlog tracking actor {actor!r} is not a configured recipient")
            backlog_revision = backlog_projection_revision_sha256(row)
            configuration_revision = str(configuration["revision_sha256"] or "")
        finally:
            conn.close()
        context = backlog_tracking_context(
            records,
            item_id,
            backlog_revision_sha256=backlog_revision,
            configuration_revision_sha256=configuration_revision,
        )
        if operation == "track":
            expected_tracking_revision = EMPTY_BACKLOG_TRACKING_REVISION
        elif operation == "withdraw_tracking":
            active = context["active_tracking"]
            if not isinstance(active, dict):
                raise ConfigError("backlog tracking is not active")
            expected_tracking_revision = str(active["revision_sha256"])
        else:
            expected_tracking_revision = str(context["active_legacy_revision_sha256"])
            if not expected_tracking_revision:
                raise ConfigError("active legacy backlog attention is unavailable")
        payload = {
            "schema": BACKLOG_TRACKING_SCHEMA,
            "mail_schema_version": BACKLOG_TRACKING_MAIL_SCHEMA_VERSION,
            "item_id": item_id,
            "operation": operation,
            "recipient": actor,
            "reason": reason,
            "expected_backlog_revision_sha256": backlog_revision,
            "expected_tracking_revision_sha256": expected_tracking_revision,
            "configuration_revision_sha256": configuration_revision,
            "operation_key": operation_key,
            "human_source": "interactive_cli",
            "human_authority_mode": "human_action_recipients",
            "human_authority_revision": configuration_revision,
            "revision_sha256": EMPTY_BACKLOG_TRACKING_REVISION,
        }
        payload["revision_sha256"] = backlog_tracking_revision_sha256(payload)

    confirmation_verb = {
        "track": "TRACK",
        "withdraw_tracking": "UNTRACK",
        "withdraw_legacy": "WITHDRAW LEGACY ATTENTION",
    }[operation]
    confirmation = f"{confirmation_verb} {item_id}"
    machine_output = _machine_write_output(args)
    preview_stream = sys.stderr if machine_output else sys.stdout
    print(f"Backlog item: {item_id}", file=preview_stream)
    print(f"Control: {operation}", file=preview_stream)
    print(f"Human recipient: {actor}", file=preview_stream)
    print(f"Reason: {reason}", file=preview_stream)
    print(
        f"Target revision: {payload['expected_backlog_revision_sha256']}",
        file=preview_stream,
    )
    print(
        f"Tracking revision: {payload['expected_tracking_revision_sha256']}",
        file=preview_stream,
    )
    print(
        "This confirms a local human-intended control; it does not prove physical "
        "presence or a second factor.",
        file=preview_stream,
    )
    if machine_output:
        print(f"Type {confirmation} to continue: ", end="", flush=True, file=sys.stderr)
        answer = input()
    else:
        answer = input(f"Type {confirmation} to continue: ")
    if answer.strip() != confirmation:
        print("backlog tracking cancelled", file=sys.stderr)
        return 1

    result = append_backlog_tracking_control(config, actor=actor, payload=payload)
    if _machine_write_output(args):
        print(
            json.dumps(
                {
                    "schema": "agent-mesh.backlog-human-tracking-write-result.v1",
                    "ok": True,
                    "outcome": "replayed" if result.replayed else "committed",
                    "event_id": result.event_id,
                    "event_seq": result.event_seq,
                    "item_id": result.item_id,
                    "operation": result.operation,
                    "revision_sha256": result.revision_sha256,
                    "operation_key": result.operation_key,
                    "replayed": result.replayed,
                },
                sort_keys=True,
            )
        )
    else:
        replayed = " (identical retry)" if result.replayed else ""
        print(f"{operation} {item_id}{replayed}")
    return 0


def cmd_backlog_refer(args: argparse.Namespace) -> int:
    source_config = load_config()
    actor = _authoring_actor(source_config, explicit_actor=args.actor)
    _ensure_participant(source_config, actor, role="actor")
    source_project = _registered_project_for_config(source_config)
    target_project = resolve_registered_project(args.target_project)
    target_config = load_config(target_project.root)
    if source_project.id == target_project.id:
        raise ConfigError(
            "source and target are the same registered repo; update the local backlog item instead"
        )

    source_item = _backlog_item_payload(source_config, args.source_item_id)
    if source_item is None:
        raise ConfigError(f"source backlog item not found: {args.source_item_id}")
    reason = args.reason.strip()
    if not reason:
        raise ConfigError("cross-repository referral requires a non-empty ownership reason")

    referral_id = _backlog_referral_id(
        source_project.id,
        args.source_item_id,
        target_project.id,
    )
    source_qualified = f"{source_project.key}:{args.source_item_id}"
    proposed_title = (args.title or str(source_item.get("title") or "")).strip()
    if not proposed_title:
        raise ConfigError("target backlog title must not be empty")
    existing_target = _find_referral_target(target_config, referral_id)
    duplicate_candidates = _find_backlog_title_duplicates(
        target_config,
        proposed_title,
        exclude=existing_target,
    )
    _print_backlog_referral_plan(
        referral_id=referral_id,
        source_project=source_project,
        source_item=source_item,
        target_project=target_project,
        title=proposed_title,
        reason=reason,
        blocked=args.blocks_current_work,
        risk=args.risk,
        existing_target=existing_target,
        duplicate_candidates=duplicate_candidates,
        apply=args.apply,
        record_only=args.record_only,
    )
    if args.participant_attribution_v2:
        if args.use_existing:
            print(
                "target action: append-only referral link to "
                f"{target_project.key}:{args.use_existing}"
            )
        else:
            proposed_v2_target_id = target_item_id_for_referral(referral_id)
            print(
                "target action: create exactly "
                f"{target_project.key}:{proposed_v2_target_id}; use --use-existing "
                "TARGET-BKL-ID to choose linking instead"
            )
        print(
            "attribution: source home participant on a closed v2 receipt; "
            "no target-local instance or shadow identity"
        )
        print(
            "permitted target write: one new referral item, or one append-only link "
            "to the explicitly selected target item"
        )

    if not args.apply and not args.record_only:
        if args.participant_attribution_v2:
            print(
                "requested action: choose the displayed exact create target or rerun with "
                "--use-existing TARGET-BKL-ID for link review. D035 apply remains unavailable "
                "until installed-reader proof and separate operation-bound human activation."
            )
        elif duplicate_candidates and not args.use_existing:
            choices = ", ".join(
                f"{target_project.key}:{item_id}" for item_id in duplicate_candidates
            )
            print(
                "requested action: review the possible duplicate(s) "
                f"{choices}, then rerun with --use-existing TARGET-BKL-ID --apply "
                "or change the proposed title"
            )
        else:
            print(
                "requested action: if this agent has explicit write scope for both repos, "
                "rerun with --apply; otherwise rerun with --record-only and ask for target scope"
            )
        return 0

    if args.participant_attribution_v2 and args.apply:
        raise ConfigError(
            "BACKLOG_REFERRAL_V2_DISABLED: apply requires a reviewed D035 supported-reader "
            "manifest digest, source and target schema-2 compatibility-fence config digests, "
            "and a separate human activation event and revision. No v2 event was written."
        )

    intent_event_id = _ensure_source_referral_intent(
        source_config,
        source_item_id=args.source_item_id,
        actor=actor,
        referral_id=referral_id,
        source_qualified=source_qualified,
        target_project=target_project,
        reason=reason,
        blocked=args.blocks_current_work,
        risk=args.risk,
    )

    if args.record_only:
        _record_source_referral_status(
            source_config,
            source_item_id=args.source_item_id,
            actor=actor,
            referral_id=referral_id,
            event_type="backlog_referral_pending",
            details={
                "reason_code": "target_write_scope_absent",
                "target_project": target_project.key,
                "target_store_id": target_project.id,
            },
        )
        print(
            "pending source receipt recorded; requested action: grant an agent write scope "
            f"for {target_project.key} and rerun this referral with --apply"
        )
        return 0

    if existing_target and args.use_existing and args.use_existing != existing_target:
        raise ConfigError(
            f"referral already resolves to {target_project.key}:{existing_target}; "
            "do not select a second target item"
        )
    if duplicate_candidates and not existing_target and not args.use_existing:
        _record_source_referral_status(
            source_config,
            source_item_id=args.source_item_id,
            actor=actor,
            referral_id=referral_id,
            event_type="backlog_referral_pending",
            details={
                "reason_code": "duplicate_review_required",
                "target_project": target_project.key,
                "duplicate_candidates": duplicate_candidates,
            },
        )
        choices = ", ".join(f"{target_project.key}:{item_id}" for item_id in duplicate_candidates)
        raise ConfigError(
            f"possible target duplicate(s): {choices}. Requested action: review them and rerun "
            "with --use-existing TARGET-BKL-ID --apply, or change the proposed title"
        )

    if args.use_existing:
        _require_target_backlog_item(target_config, args.use_existing)
        target_item_id = args.use_existing
    else:
        target_item_id = existing_target

    try:
        target_actor, target_instance_handle = _cross_project_authoring_actor(
            source_config, target_config
        )
        target_instance_token = (
            bind_agent_instance(target_instance_handle) if target_instance_handle else None
        )
        try:
            if target_item_id is None:
                target_item_id = _promote_referral_to_target(
                    target_config,
                    actor=target_actor,
                    source_project=source_project,
                    source_item=source_item,
                    source_qualified=source_qualified,
                    target_project=target_project,
                    referral_id=referral_id,
                    intent_event_id=intent_event_id,
                    title=proposed_title,
                    summary=(args.summary or str(source_item.get("summary") or "")).strip(),
                    priority=(args.priority or str(source_item.get("priority") or "")).strip(),
                    reason=reason,
                    source_events=args.source_event,
                    extra_refs=args.ref,
                )
            else:
                _link_existing_target_referral(
                    target_config,
                    actor=target_actor,
                    target_item_id=target_item_id,
                    source_project=source_project,
                    source_qualified=source_qualified,
                    referral_id=referral_id,
                    intent_event_id=intent_event_id,
                )
        finally:
            if target_instance_token is not None:
                reset_agent_instance(target_instance_token)
    except Exception as exc:
        _record_source_referral_status(
            source_config,
            source_item_id=args.source_item_id,
            actor=actor,
            referral_id=referral_id,
            event_type="backlog_referral_pending",
            details={
                "reason_code": "target_write_failed",
                "target_project": target_project.key,
                "error": str(exc),
            },
        )
        raise ConfigError(
            f"target promotion did not complete: {exc}. The source intent is durable. "
            f"Requested action: grant or repair write scope for {target_project.key}, then rerun "
            "the same command with --apply"
        ) from exc

    _complete_source_referral(
        source_config,
        source_item_id=args.source_item_id,
        actor=actor,
        referral_id=referral_id,
        target_project=target_project,
        target_item_id=target_item_id,
    )
    print(f"promoted {source_qualified} -> {target_project.key}:{target_item_id} ({referral_id})")
    return 0


def cmd_backlog_link(args: argparse.Namespace) -> int:
    from agent_mesh.core.backlog_service import link_backlog_reference

    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="actor")
    payload = {
        "item_id": args.item_id,
        "ref_type": args.ref_type,
        "ref_value": args.ref_value,
    }
    operation = _operation_from_args(
        args,
        domain="backlog",
        action="link",
        input_value={"actor": actor, **payload},
    )
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        def require_item():
            if not args.allow_missing_item and _backlog_item_payload(config, args.item_id) is None:
                raise ConfigError(f"backlog item not found: {args.item_id}")

        record, created, derived_state_available = link_backlog_reference(
            config, lock_handle=lock_handle, actor=actor, item_id=args.item_id,
            ref_type=args.ref_type, ref_value=args.ref_value, require_item=require_item,
            commit=lambda event: _canonical_event_after_write(
                config, event=event, operation=operation, lock_handle=lock_handle,
            ),
        )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="backlog",
        action="link",
        identifier=args.item_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=f"linked {args.item_id} {args.ref_type}:{args.ref_value}",
    )


def cmd_backlog_record(args: argparse.Namespace) -> int:
    config = load_config()
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="actor")
    details = _details_payload_from_args(args)
    payload = {
        "item_id": args.item_id,
        "event_type": args.event_type,
        "actor": actor,
        "details": details,
    }
    operation = _operation_from_args(
        args,
        domain="backlog",
        action="record",
        input_value=payload,
    )
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        if _backlog_item_payload(config, args.item_id) is None:
            raise ConfigError(f"backlog item not found: {args.item_id}")
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="backlog_event_recorded",
            entity_id=args.item_id,
            thread_id=args.item_id,
            payload=payload,
        )
        record, created, derived_state_available = _canonical_event_after_write(
            config,
            event=event,
            operation=operation,
            lock_handle=lock_handle,
        )
        last_event_seq = record.get("event_seq")
    finally:
        lock_handle.release(last_event_seq=last_event_seq)
    return _emit_write_receipt(
        args,
        config,
        record=record,
        domain="backlog",
        action="record",
        identifier=args.item_id,
        created=created,
        derived_state_available=derived_state_available,
        text_result=f"recorded {args.event_type} for {args.item_id}",
    )


def cmd_check_refs(args: argparse.Namespace) -> int:
    config = load_config()
    if args.record_scan and args.read_stdin:
        raise ConfigError("--record-scan cannot be combined with --stdin")
    occurrences, paths, input_warnings, input_source_count = _check_reference_inputs(
        config,
        args,
    )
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
                boundary="check_refs",
            )
    except ReadModelUnavailable as exc:
        unavailable = build_unavailable_reference_context(
            boundary="check_refs",
            occurrence_count=len(occurrences),
            source_count=input_source_count,
            diagnostic=str(exc),
        )
        unavailable["scan"] = {
            "paths_scanned": [path.relative_to(config.project_root).as_posix() for path in paths],
            "input_warnings": input_warnings,
        }
        if args.json:
            rendered, _ = render_bounded_reference_context_json(unavailable)
            print(rendered)
        else:
            print(f"agent-mesh check refs: canonical state unavailable: {exc}", file=sys.stderr)
        return 3

    result["scan"] = {
        "paths_scanned": [path.relative_to(config.project_root).as_posix() for path in paths],
        "input_warnings": input_warnings,
    }
    if result.get("complete") is not True:
        result["diagnostics"] = [
            (
                f"{diagnostic}; narrow with --paths <glob>, --file <path>, or --ci-mode pr"
                if "budget" in str(diagnostic) and "--file" not in str(diagnostic)
                else str(diagnostic)
            )
            for diagnostic in result.get("diagnostics", [])
        ]
        rendered, _ = render_bounded_reference_context_json(result)
        if args.json:
            print(rendered)
        else:
            for diagnostic in result.get("diagnostics", []):
                print(f"agent-mesh check refs: {diagnostic}", file=sys.stderr)
        return 3

    dangling, warnings, partial_count = _reference_check_findings(
        result,
        input_warnings=input_warnings,
    )

    if args.record_scan:
        scanner_run_id = "scan_" + secrets.token_hex(8)
        event = Event(
            event_id=generate_event_id(),
            actor=_authoring_actor(config),
            kind="decision_scanner_run_completed",
            entity_id=scanner_run_id,
            thread_id=scanner_run_id,
            payload={
                "scanner_run_id": scanner_run_id,
                "paths_scanned": [
                    path.relative_to(config.project_root).as_posix() for path in paths
                ],
                "dangling_refs": dangling,
                "legacy_warnings": warnings,
                "duration_ms": 0,
            },
        )
        append_event(config.events_path, event, lock_acquired=False)

    if args.json:
        rendered, complete = render_bounded_reference_context_json(result)
        print(rendered)
        if not complete:
            return 3
    else:
        resolution_warning_count = sum(
            1
            for resolution in result.get("resolutions", [])
            for warning in resolution.get("warnings", [])
            if resolution.get("resolution_status") in {"resolved", "partial"}
            and not (
                resolution.get("resolution_status") == "partial"
                and str(warning).startswith("decision fragment is unvalidated")
            )
        )
        summary = (
            f"refs: scanned={len(paths) + int(args.read_stdin)} "
            f"resolved={result['resolution_counts']['resolved']} "
            f"partial={partial_count} "
            f"dangling={len(dangling)} "
            f"warnings={len(warnings) + resolution_warning_count}"
        )
        stdout_text, stderr_text, text_complete = _render_reference_check(
            result,
            dangling=dangling,
            warnings=warnings,
            summary=summary,
        )
        if not text_complete:
            print(
                "agent-mesh check refs: reference context exceeds the "
                f"{MAX_REFERENCE_CONTEXT_TEXT_BYTES}-byte text output bound; "
                "narrow the input set or use --json",
                file=sys.stderr,
            )
            return 3
        sys.stdout.write(stdout_text)
        sys.stderr.write(stderr_text)
    return 1 if dangling or partial_count else 0


def _check_reference_inputs(
    config: AgentMeshConfig,
    args: argparse.Namespace,
) -> tuple[list[ReferenceOccurrence], list[Path], list[dict[str, Any]], int]:
    paths = _explicit_reference_paths(config, args.file) if args.file else []
    if not args.file and not args.read_stdin:
        paths = _tracked_paths(config, args)
    occurrences: list[ReferenceOccurrence] = []
    warnings: list[dict[str, Any]] = []
    total_bytes = 0
    for path in paths:
        relative = path.relative_to(config.project_root).as_posix()
        if not args.file and config.checks.is_exempt(relative):
            continue
        text, warning = _read_reference_check_file(config, path, relative=relative)
        if warning is not None:
            if args.file:
                raise ConfigError(
                    f"cannot scan explicit reference file {relative}: {warning['reason']}"
                )
            warnings.append(warning)
            continue
        if text is None:
            raise ConfigError(f"reference input produced no text or warning: {relative}")
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_REFERENCE_CHECK_INPUT_BYTES:
            raise ConfigError(
                f"reference scan exceeds {MAX_REFERENCE_CHECK_INPUT_BYTES} UTF-8 bytes; "
                "narrow --paths or --file inputs"
            )
        occurrences.extend(
            extract_reference_occurrences(
                text,
                source=relative,
                source_kind="file",
                max_occurrences=max(
                    0,
                    MAX_REFERENCE_CONTEXT_OCCURRENCES + 1 - len(occurrences),
                ),
            )
        )
    if args.read_stdin:
        text = _read_reference_check_stdin()
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > MAX_REFERENCE_CHECK_INPUT_BYTES:
            raise ConfigError(
                f"reference scan exceeds {MAX_REFERENCE_CHECK_INPUT_BYTES} UTF-8 bytes"
            )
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
    return occurrences, paths, warnings, len(paths) + int(args.read_stdin)


def _explicit_reference_paths(config: AgentMeshConfig, requested: list[Path]) -> list[Path]:
    if len(requested) > MAX_REFERENCE_CHECK_PATHS:
        raise ConfigError(f"check refs accepts at most {MAX_REFERENCE_CHECK_PATHS} explicit files")
    root = config.project_root.resolve()
    paths: list[Path] = []
    for path in requested:
        if len(str(path).encode("utf-8")) > MAX_REFERENCE_CHECK_PATH_BYTES:
            raise ConfigError(
                f"reference input path exceeds {MAX_REFERENCE_CHECK_PATH_BYTES} UTF-8 bytes"
            )
        candidate = path if path.is_absolute() else root / path
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ConfigError(f"cannot read reference file {path}: {exc}") from exc
        try:
            relative = resolved.relative_to(root)
        except ValueError as exc:
            raise ConfigError(
                f"reference file must remain inside the project root: {path}"
            ) from exc
        if not resolved.is_file():
            raise ConfigError(f"reference input is not a file: {path}")
        paths.append(config.project_root / relative)
    return sorted(set(paths))


def _read_reference_check_file(
    config: AgentMeshConfig,
    path: Path,
    *,
    relative: str,
) -> tuple[str | None, dict[str, Any] | None]:
    root = config.project_root.resolve()
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None, {"file": relative, "line": None, "ref": "", "reason": "path escape"}
    try:
        with resolved.open("rb") as stream:
            raw_bytes = stream.read(MAX_REFERENCE_CHECK_FILE_BYTES + 1)
    except OSError as exc:
        return None, {
            "file": relative,
            "line": None,
            "ref": "",
            "reason": f"cannot read file: {exc}",
        }
    if len(raw_bytes) > MAX_REFERENCE_CHECK_FILE_BYTES:
        return None, {
            "file": relative,
            "line": None,
            "ref": "",
            "reason": f"file exceeds {MAX_REFERENCE_CHECK_FILE_BYTES} bytes",
        }
    try:
        return raw_bytes.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, {
            "file": relative,
            "line": None,
            "ref": "",
            "reason": "file is not valid UTF-8 text",
        }


def _read_reference_check_stdin() -> str:
    if sys.stdin.isatty():
        raise ConfigError("--stdin requires piped UTF-8 text")
    binary_stream = getattr(sys.stdin, "buffer", None)
    if binary_stream is not None:
        raw_bytes = binary_stream.read(MAX_REFERENCE_CHECK_INPUT_BYTES + 1)
    else:
        raw_text = sys.stdin.read(MAX_REFERENCE_CHECK_INPUT_BYTES + 1)
        raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_REFERENCE_CHECK_INPUT_BYTES:
        raise ConfigError(f"stdin exceeds {MAX_REFERENCE_CHECK_INPUT_BYTES} UTF-8 bytes")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError("stdin must be valid UTF-8 text") from exc


def _reference_check_findings(
    result: dict[str, Any],
    *,
    input_warnings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    dangling: list[dict[str, Any]] = []
    warnings = list(input_warnings)
    partial_count = 0
    occurrences_by_resolution: dict[int, list[dict[str, Any]]] = {}
    for occurrence in result.get("occurrences", []):
        occurrences_by_resolution.setdefault(int(occurrence["resolution_index"]), []).append(
            occurrence
        )
    for index, resolution in enumerate(result.get("resolutions", [])):
        state = str(resolution["resolution_status"])
        if state == "partial":
            for occurrence in occurrences_by_resolution.get(index, []):
                partial_count += 1
                warnings.append(
                    {
                        "ref": str(resolution["requested_id"]),
                        "file": str(occurrence["source"]),
                        "line": occurrence["line"],
                        "column": occurrence["column"],
                        "reason": "decision fragment is unvalidated; only the base resolved",
                    }
                )
            continue
        if state not in {"not_found", "unsupported"}:
            continue
        for occurrence in occurrences_by_resolution.get(index, []):
            finding = {
                "ref": str(resolution["requested_id"]),
                "file": str(occurrence["source"]),
                "line": occurrence["line"],
                "column": occurrence["column"],
            }
            if state == "not_found":
                dangling.append(finding)
            else:
                finding["reason"] = "reference kind has no canonical resolver"
                warnings.append(finding)
    return dangling, warnings, partial_count


def _render_reference_check(
    result: dict[str, Any],
    *,
    dangling: list[dict[str, Any]],
    warnings: list[dict[str, Any]],
    summary: str,
) -> tuple[str, str, bool]:
    output = BoundedReferenceText()
    occurrences_by_resolution: dict[int, list[dict[str, Any]]] = {}
    for occurrence in result.get("occurrences", []):
        occurrences_by_resolution.setdefault(int(occurrence["resolution_index"]), []).append(
            occurrence
        )
    for index, resolution in enumerate(result.get("resolutions", [])):
        if resolution["resolution_status"] not in {"resolved", "partial"}:
            continue
        canonical_id = _reference_check_single_line(resolution["canonical_id"])
        status = _reference_check_single_line(resolution["status"] or resolution["kind"])
        title = _reference_check_single_line(resolution["title"])
        revision = str(resolution.get("revision_sha256") or "")
        suffix = f" revision={revision[:12]}" if revision else ""
        fragment = _reference_check_single_line(resolution.get("fragment"))
        if fragment:
            suffix += f" fragment={fragment}:unvalidated"
        for occurrence in occurrences_by_resolution.get(index, []):
            location = _reference_check_location(occurrence)
            output.add_stdout(
                f"resolved: {location} {canonical_id} [{status}] {title}{suffix}".rstrip()
            )
        for warning in resolution.get("warnings", []):
            if resolution["resolution_status"] == "partial" and str(warning).startswith(
                "decision fragment is unvalidated"
            ):
                continue
            output.add_stderr(f"warning: {canonical_id}: {_reference_check_single_line(warning)}")
    for warning in warnings:
        location = _reference_check_location(warning)
        output.add_stderr(
            f"warning: {location} {_reference_check_single_line(warning.get('ref'))} "
            f"{_reference_check_single_line(warning.get('reason'))}".rstrip()
        )
    for item in dangling:
        output.add_stderr(
            f"dangling: {_reference_check_location(item)} "
            f"{_reference_check_single_line(item['ref'])}"
        )
    output.add_stdout(summary)
    return output.render()


def _reference_check_location(value: dict[str, Any]) -> str:
    location = _reference_check_single_line(value.get("source") or value.get("file"))
    if value.get("line") is not None:
        location += f":{value['line']}"
    if value.get("column") is not None:
        location += f":{value['column']}"
    return location


def _reference_check_single_line(value: object) -> str:
    return " ".join(
        "".join(
            character if character.isprintable() else " " for character in str(value or "")
        ).split()
    )


def cmd_check_decisions(args: argparse.Namespace) -> int:
    """Evaluate the actual local Git change set without mutating Agent Mesh state."""

    config = load_config()
    change_set = collect_git_changes(
        config.project_root,
        mode=args.mode,
        base=args.base,
    )
    explicit_paths = normalize_candidate_paths(args.path)
    candidate_paths = normalize_candidate_paths([*change_set.paths, *explicit_paths])
    with open_read_model(config) as snapshot:
        result = build_decision_context(
            config,
            snapshot,
            candidate_paths,
            boundary="change_review",
            change_set=change_set,
        )
        if explicit_paths:
            result["request"]["explicit_paths"] = list(explicit_paths)
        if args.json:
            rendered, complete = render_bounded_decision_context_json(result)
            print(rendered)
            return 0 if complete else 3

        if result.get("complete") is not True:
            diagnostic = next(iter(result.get("diagnostics") or []), "context is incomplete")
            print(
                f"agent-mesh check decisions: context incomplete: {diagnostic}; use --json",
                file=sys.stderr,
            )
            return 3

        decisions = result["decisions"]
        writer = _BoundedDecisionCheckText(MAX_DECISION_CHECK_TEXT_BYTES)
        try:
            writer.append(
                f"decision-check: mode={change_set.mode} paths={len(change_set.paths)} "
                f"decisions={len(decisions)} policy=advisory"
            )
            for decision in decisions:
                writer.append(
                    f"\n{_decision_check_cell(decision['id'])}\t{decision['status']}\t"
                    f"{decision['configured_enforcement']}->{decision['effective_enforcement']}\t"
                )
                for index, match in enumerate(decision["matches"]):
                    if index:
                        writer.append(", ")
                    if match["path"] is None:
                        writer.append("<repository>")
                    else:
                        writer.append(
                            f"{_decision_check_cell(match.get('comparison') or 'selected')}:"
                            f"{_decision_check_cell(match.get('change_kind') or 'selected')}:"
                            f"{_decision_check_cell(match['path'])}"
                        )
                writer.append(f"\t{_decision_check_cell(decision['title'])}")
            if not decisions:
                writer.append("\nNo applicable decisions for this Git change set.")
        except _DecisionCheckTextOverflow:
            print(
                "agent-mesh check decisions: context incomplete: output exceeds the text "
                "bound; use --json",
                file=sys.stderr,
            )
            return 3
        print(writer.render())
        for warning in snapshot.warnings:
            print(f"warning: {warning}", file=sys.stderr)
    return 0


def _decision_check_cell(value: Any) -> str:
    sanitized = "".join(character if character.isprintable() else " " for character in str(value))
    return " ".join(sanitized.split())[:1000]


class _DecisionCheckTextOverflow(RuntimeError):
    pass


class _BoundedDecisionCheckText:
    def __init__(self, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._size = 0
        self._chunks: list[str] = []

    def append(self, value: str) -> None:
        size = len(value.encode("utf-8"))
        if self._size + size > self._max_bytes:
            raise _DecisionCheckTextOverflow
        self._chunks.append(value)
        self._size += size

    def render(self) -> str:
        return "".join(self._chunks)


def _status_event(config: AgentMeshConfig, args: argparse.Namespace, *, to_status: str) -> None:
    actor = _authoring_actor(config, explicit_actor=args.actor)
    _ensure_participant(config, actor, role="actor")
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = resolve_message(conn, args.request_id)
        from_status = row["status"] if row is not None else "unknown"
    finally:
        conn.close()
    event = Event(
        event_id=generate_event_id(),
        actor=actor,
        kind="req_status_changed",
        entity_id=args.request_id,
        thread_id=args.request_id,
        payload={
            "from_status": from_status,
            "to_status": to_status,
            "reason": args.reason,
            "actor": actor,
        },
    )
    append_event(config.events_path, event, lock_acquired=False)


def _ensure_request_exists(config: AgentMeshConfig, request_id: str):
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = resolve_message(conn, request_id)
        if row is None or row["kind"] != "request":
            raise ConfigError(f"request not found: {request_id}")
        return row
    finally:
        conn.close()


def _read_optional_json_payload(args: argparse.Namespace) -> dict[str, Any]:
    raw = None
    if getattr(args, "json_payload", None):
        raw = args.json_payload
    elif getattr(args, "json_file", None):
        raw = _read_utf8_file(args.json_file, label="JSON payload")
    if raw is None:
        return {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON payload: {exc.msg}") from exc
    if not isinstance(payload, dict):
        raise ConfigError("JSON payload must be an object")
    return payload


def _backlog_item_payload(config: AgentMeshConfig, item_id: str) -> dict[str, Any] | None:
    rebuild_all(config)
    return _backlog_item_payload_from_projection(config, item_id)


def _backlog_item_payload_from_projection(
    config: AgentMeshConfig,
    item_id: str,
) -> dict[str, Any] | None:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            return None
        from agent_mesh.core.backlog_service import backlog_payload_from_row
        return backlog_payload_from_row(row)
    finally:
        conn.close()


def _registered_project_for_config(config: AgentMeshConfig) -> RegisteredProject:
    root = config.project_root.resolve()
    for project in list_registered_projects():
        if project.root == root and (not config.store_id or project.id == config.store_id):
            return project
    raise ConfigError(
        f"source repo {root} is not registered. Requested action: run "
        f"'agent-mesh projects register --repo {root}' and retry"
    )


def _backlog_referral_id(source_store: str, source_item: str, target_store: str) -> str:
    identity = f"{source_store}\0{source_item}\0{target_store}".encode("utf-8")
    return "RFL-" + hashlib.sha256(identity).hexdigest()[:20].upper()


def _ref_value(ref: Any) -> tuple[str, str] | None:
    if not isinstance(ref, dict):
        return None
    ref_type = str(ref.get("type") or "").strip()
    value = str(ref.get("value") or "").strip()
    if not ref_type or not value:
        return None
    return ref_type, value


def _merge_structured_refs(
    existing: list[Any] | None,
    additions: list[dict[str, str]],
) -> list[Any]:
    merged = list(existing or [])
    seen = {value for ref in merged if (value := _ref_value(ref)) is not None}
    for ref in additions:
        value = _ref_value(ref)
        if value is None or value in seen:
            continue
        merged.append(ref)
        seen.add(value)
    return merged


def _find_referral_target(config: AgentMeshConfig, referral_id: str) -> str | None:
    items, links = _backlog_state_from_events(config)
    for item_id, ref_type, ref_value in links:
        if (ref_type, ref_value) == ("referral", referral_id):
            return item_id
    for item_id in sorted(items):
        refs = items[item_id].get("refs", [])
        if isinstance(refs, list) and any(
            _ref_value(ref) == ("referral", referral_id) for ref in refs
        ):
            return item_id
    return None


def _find_backlog_title_duplicates(
    config: AgentMeshConfig,
    title: str,
    *,
    exclude: str | None,
) -> list[str]:
    items, _ = _backlog_state_from_events(config)
    normalized_title = title.strip().casefold()
    return sorted(
        item_id
        for item_id, item in items.items()
        if item_id != exclude
        and str(item.get("title") or "").strip().casefold() == normalized_title
    )


def _backlog_state_from_events(
    config: AgentMeshConfig,
) -> tuple[dict[str, dict[str, Any]], list[tuple[str, str, str]]]:
    """Read target backlog identity data without mutating its projection store."""

    items: dict[str, dict[str, Any]] = {}
    links: list[tuple[str, str, str]] = []
    for record in read_event_records(config.events_path):
        payload = record.get("payload")
        if not isinstance(payload, dict):
            continue
        if record.get("kind") == "backlog_item_upserted":
            item_id = str(payload.get("id") or record.get("entity_id") or "").strip()
            if item_id:
                items[item_id] = {**payload, "id": item_id}
        elif record.get("kind") == "backlog_link_added":
            item_id = str(payload.get("item_id") or record.get("entity_id") or "").strip()
            ref_type = str(payload.get("ref_type") or "").strip()
            ref_value = str(payload.get("ref_value") or "").strip()
            if item_id and ref_type and ref_value:
                links.append((item_id, ref_type, ref_value))
    return items, links


def _source_referral_event(
    config: AgentMeshConfig,
    *,
    source_item_id: str,
    referral_id: str,
    event_type: str,
    detail_match: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        for row in conn.execute(
            "SELECT * FROM backlog_events WHERE item_id=? AND event_type=? ORDER BY event_seq",
            (source_item_id, event_type),
        ):
            details = json_loads(row["details_json"], {})
            if (
                isinstance(details, dict)
                and details.get("referral_id") == referral_id
                and all(details.get(key) == value for key, value in (detail_match or {}).items())
            ):
                return {**dict(row), "details": details}
    finally:
        conn.close()
    return None


def _ensure_source_referral_intent(
    config: AgentMeshConfig,
    *,
    source_item_id: str,
    actor: str,
    referral_id: str,
    source_qualified: str,
    target_project: RegisteredProject,
    reason: str,
    blocked: str,
    risk: str,
) -> str:
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        existing = _source_referral_event(
            config,
            source_item_id=source_item_id,
            referral_id=referral_id,
            event_type="backlog_referral_intent",
        )
        if existing is not None:
            last_event_seq = int(existing["event_seq"])
            return str(existing["event_id"])
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="backlog_event_recorded",
            entity_id=source_item_id,
            thread_id=source_item_id,
            payload={
                "item_id": source_item_id,
                "event_type": "backlog_referral_intent",
                "actor": actor,
                "details": {
                    "referral_id": referral_id,
                    "source_backlog": source_qualified,
                    "target_project": target_project.key,
                    "target_store_id": target_project.id,
                    "ownership_reason": reason,
                    "blocks_current_work": blocked,
                    "risk": risk,
                },
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        return result.event.event_id
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _record_source_referral_status(
    config: AgentMeshConfig,
    *,
    source_item_id: str,
    actor: str,
    referral_id: str,
    event_type: str,
    details: dict[str, Any],
) -> None:
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        existing = _source_referral_event(
            config,
            source_item_id=source_item_id,
            referral_id=referral_id,
            event_type=event_type,
            detail_match=details,
        )
        if existing is not None:
            last_event_seq = int(existing["event_seq"])
            return
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="backlog_event_recorded",
            entity_id=source_item_id,
            thread_id=source_item_id,
            payload={
                "item_id": source_item_id,
                "event_type": event_type,
                "actor": actor,
                "details": {"referral_id": referral_id, **details},
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _require_target_backlog_item(config: AgentMeshConfig, item_id: str) -> None:
    if _backlog_item_payload(config, item_id) is None:
        raise ConfigError(f"target backlog item not found: {item_id}")


def _target_referral_refs(
    *,
    source_project: RegisteredProject,
    source_qualified: str,
    referral_id: str,
    intent_event_id: str,
) -> list[dict[str, str]]:
    return [
        {"type": "referral", "value": referral_id},
        {"type": "source_project", "value": source_project.key},
        {"type": "source_store", "value": source_project.id},
        {"type": "source_backlog", "value": source_qualified},
        {"type": "source_event", "value": intent_event_id},
    ]


def _promote_referral_to_target(
    config: AgentMeshConfig,
    *,
    actor: str,
    source_project: RegisteredProject,
    source_item: dict[str, Any],
    source_qualified: str,
    target_project: RegisteredProject,
    referral_id: str,
    intent_event_id: str,
    title: str,
    summary: str,
    priority: str,
    reason: str,
    source_events: list[str],
    extra_refs: list[str],
) -> str:
    _ensure_participant(config, actor, role="target actor")
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        existing = _find_referral_target(config, referral_id)
        if existing is not None:
            return existing
        occurred_utc = utc_now()
        item_id = _allocate_backlog_id(config, occurred_utc=occurred_utc)
        refs = _target_referral_refs(
            source_project=source_project,
            source_qualified=source_qualified,
            referral_id=referral_id,
            intent_event_id=intent_event_id,
        )
        refs.extend({"type": "source_event", "value": value} for value in source_events)
        refs.extend(_parse_backlog_refs(extra_refs))
        refs = refs_with_workflow_origin(refs, "external-input", replace=True)
        event = Event(
            event_id=generate_event_id(),
            occurred_utc=occurred_utc,
            actor=actor,
            kind="backlog_item_upserted",
            entity_id=item_id,
            thread_id=item_id,
            payload={
                "id": item_id,
                "title": title,
                "item_type": source_item.get("item_type") or "cross-repository-referral",
                "summary": summary or f"Referred from {source_qualified} for target-local triage.",
                "status": "triaged",
                "priority": priority or None,
                "disposition": "needs-investigation",
                "lane": "triage",
                "notes": (
                    f"Cross-repository referral {referral_id}. Found in {source_project.key}; "
                    f"owned by {target_project.key} because: {reason} Source remains evidence; "
                    "this target-local item is authoritative for target work."
                ),
                "workflow_origin": "external-input",
                "refs": refs,
                "write_intent": "create",
                "referral_id": referral_id,
            },
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        render_all(config)
        return item_id
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _link_existing_target_referral(
    config: AgentMeshConfig,
    *,
    actor: str,
    target_item_id: str,
    source_project: RegisteredProject,
    source_qualified: str,
    referral_id: str,
    intent_event_id: str,
) -> None:
    _ensure_participant(config, actor, role="target actor")
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        existing_target = _find_referral_target(config, referral_id)
        if existing_target is not None:
            if existing_target != target_item_id:
                raise ConfigError(
                    f"referral already resolves to another target item: {existing_target}"
                )
            return
        payload = _backlog_item_payload_from_projection(config, target_item_id)
        if payload is None:
            raise ConfigError(f"target backlog item not found: {target_item_id}")
        payload["refs"] = _merge_structured_refs(
            payload.get("refs"),
            _target_referral_refs(
                source_project=source_project,
                source_qualified=source_qualified,
                referral_id=referral_id,
                intent_event_id=intent_event_id,
            ),
        )
        payload["write_intent"] = "update"
        event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="backlog_item_upserted",
            entity_id=target_item_id,
            thread_id=target_item_id,
            payload=payload,
        )
        result = append_event(config.events_path, event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        render_all(config)
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _complete_source_referral(
    config: AgentMeshConfig,
    *,
    source_item_id: str,
    actor: str,
    referral_id: str,
    target_project: RegisteredProject,
    target_item_id: str,
) -> None:
    lock_handle = acquire(config.agent_dir / ".mail-lock")
    last_event_seq = None
    try:
        recover(config.events_path, config.agent_dir)
        rebuild_all(config)
        completed = _source_referral_event(
            config,
            source_item_id=source_item_id,
            referral_id=referral_id,
            event_type="backlog_referral_completed",
        )
        if completed is not None:
            last_event_seq = int(completed["event_seq"])
            return
        payload = _backlog_item_payload_from_projection(config, source_item_id)
        if payload is None:
            raise ConfigError(f"source backlog item not found: {source_item_id}")
        target_qualified = f"{target_project.key}:{target_item_id}"
        current_refs = list(payload.get("refs") or [])
        merged_refs = _merge_structured_refs(
            current_refs,
            [
                {"type": "referral", "value": referral_id},
                {"type": "target_project", "value": target_project.key},
                {"type": "target_store", "value": target_project.id},
                {"type": "target_backlog", "value": target_qualified},
            ],
        )
        if merged_refs != current_refs:
            payload["refs"] = merged_refs
            payload["write_intent"] = "update"
            update = Event(
                event_id=generate_event_id(),
                actor=actor,
                kind="backlog_item_upserted",
                entity_id=source_item_id,
                thread_id=source_item_id,
                payload=payload,
            )
            result = append_event(config.events_path, update, lock_acquired=True)
            last_event_seq = result.event.event_seq
        completed_event = Event(
            event_id=generate_event_id(),
            actor=actor,
            kind="backlog_event_recorded",
            entity_id=source_item_id,
            thread_id=source_item_id,
            payload={
                "item_id": source_item_id,
                "event_type": "backlog_referral_completed",
                "actor": actor,
                "details": {
                    "referral_id": referral_id,
                    "target_project": target_project.key,
                    "target_store_id": target_project.id,
                    "target_backlog": target_qualified,
                },
            },
        )
        result = append_event(config.events_path, completed_event, lock_acquired=True)
        last_event_seq = result.event.event_seq
        rebuild_all(config)
        render_all(config)
    finally:
        lock_handle.release(last_event_seq=last_event_seq)


def _print_backlog_referral_plan(
    *,
    referral_id: str,
    source_project: RegisteredProject,
    source_item: dict[str, Any],
    target_project: RegisteredProject,
    title: str,
    reason: str,
    blocked: str,
    risk: str,
    existing_target: str | None,
    duplicate_candidates: list[str],
    apply: bool,
    record_only: bool,
) -> None:
    source_qualified = f"{source_project.key}:{source_item['id']}"
    mode = "apply" if apply else "record-only" if record_only else "preview"
    duplicates = (
        ", ".join(f"{target_project.key}:{item_id}" for item_id in duplicate_candidates) or "none"
    )
    target_record = (
        f"reuse {target_project.key}:{existing_target}"
        if existing_target
        else f"create a target-local backlog ID in {target_project.key}"
    )
    print(f"referral: {referral_id}")
    print(f"mode: {mode}")
    print(f"found: {source_qualified} - {source_item.get('title') or ''}")
    print(f"proposed target: {target_project.key} ({target_project.id}) at {target_project.root}")
    print(f"why ownership differs: {reason}")
    print(f"target record: {target_record}; title={title}")
    print("source records: durable intent, qualified target receipt, and completion event")
    print(f"current work blocked: {blocked}")
    print(f"risk: {risk}")
    print(f"possible duplicates: {duplicates}")


def _merge_backlog_payload(
    existing: dict[str, Any] | None,
    json_payload: dict[str, Any],
    args: argparse.Namespace,
    *,
    item_id: str,
) -> dict[str, Any]:
    from agent_mesh.core.backlog_service import compose_backlog_payload

    overrides = {}
    cli_field_map = {
        "title": "title",
        "item_type": "item_type",
        "summary": "summary",
        "root_cause_summary": "root_cause_summary",
        "architectural_category": "architectural_category",
        "status": "status",
        "priority": "priority",
        "launch_scope": "launch_scope",
        "release_phase": "release_phase",
        "production_state": "production_state",
        "disposition": "disposition",
        "owner_hint": "owner_hint",
        "owner_instance_id": "owner_instance_id",
        "lane": "lane",
        "notes": "notes",
        "workflow_origin": "workflow_origin",
    }
    for attr, key in cli_field_map.items():
        value = getattr(args, attr, None)
        if value is not None:
            overrides[key] = value

    attention_recipient = getattr(args, "requires_human_attention", None)
    clear_attention = bool(getattr(args, "clear_human_attention", False))
    attention_reason = getattr(args, "attention_reason", None)
    if attention_reason is not None and not (attention_recipient or clear_attention):
        raise ConfigError(
            "--attention-reason requires --requires-human-attention or --clear-human-attention"
        )
    if attention_recipient or clear_attention:
        if attention_reason is None:
            raise ConfigError(
                "--attention-reason is required when changing human Attention. "
                "New escalations also require a pending typed Human Action with recipient, "
                "ask, reason, consequence, and exact backlog source_ref. "
                "Keep unfinished preparation with its agent owner; use "
                "agent-mesh human-action create --help for the complete payload."
            )
        overrides["human_attention"] = {
            "schema": BACKLOG_HUMAN_ATTENTION_SCHEMA,
            "required": bool(attention_recipient),
            "recipient": str(attention_recipient or ""),
            "reason": attention_reason,
        }
    return compose_backlog_payload(
        existing, json_payload, item_id=item_id, overrides=overrides,
        appended_refs=_parse_backlog_refs(args.ref),
    )


def _parse_backlog_refs(raw_refs: list[str]) -> list[dict[str, str]]:
    parsed = []
    for raw in raw_refs:
        ref_type, sep, ref_value = raw.partition(":")
        if not sep or not ref_type.strip() or not ref_value.strip():
            raise ConfigError(f"backlog --ref must be type:value, got {raw!r}")
        parsed.append({"type": ref_type.strip(), "value": ref_value.strip()})
    return parsed


def _details_payload_from_args(args: argparse.Namespace) -> dict[str, Any]:
    details: dict[str, Any] = {}
    if args.details_json:
        try:
            parsed = json.loads(args.details_json)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid --details-json: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ConfigError("--details-json must be an object")
        details.update(parsed)
    if args.details_file:
        try:
            parsed = json.loads(_read_utf8_file(args.details_file, label="backlog details"))
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid --details-file JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ConfigError("--details-file must contain a JSON object")
        details.update(parsed)
    for raw in args.detail:
        key, sep, value = raw.partition("=")
        if not sep or not key.strip():
            raise ConfigError(f"--detail must be key=value, got {raw!r}")
        details[key.strip()] = value
    return details


def _ensure_request_event_exists(config: AgentMeshConfig, request_id: str) -> dict[str, Any]:
    for record in read_event_records(config.events_path):
        if record.get("kind") == "req_created" and record.get("entity_id") == request_id:
            payload = record.get("payload", {})
            if isinstance(payload, dict):
                return payload
            break
    raise ConfigError(f"request not found: {request_id}")


def _resolve_reply_parent(config: AgentMeshConfig, parent_id: str) -> dict[str, str] | None:
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = resolve_message(conn, parent_id)
        if row is None:
            return None
        if row["kind"] == "request":
            return {
                "parent_id": parent_id,
                "parent_kind": "request",
                "thread_id": parent_id,
                "request_id": parent_id,
            }
        if row["kind"] == "response":
            request_id = str(row["request_id"] or row["thread_id"])
            return {
                "parent_id": parent_id,
                "parent_kind": "response",
                "thread_id": str(row["thread_id"]),
                "request_id": request_id,
            }
        return None
    finally:
        conn.close()


def _ensure_response_allowed(
    config: AgentMeshConfig,
    *,
    request_id: str,
    request_payload: dict[str, Any],
) -> None:
    response_mode = str(request_payload.get("response_mode") or "single")
    if response_mode == "multi":
        return
    if response_mode != "single":
        raise ConfigError(f"RESPONSE_MODE_INVALID: {response_mode}")

    existing = _first_direct_response_for_request(config, request_id)
    if existing:
        raise ConfigError(
            f"RES_DUPLICATE_FOR_SINGLE_MODE_REQ: {request_id} already has response {existing}"
        )


def _first_direct_response_for_request(config: AgentMeshConfig, request_id: str) -> str | None:
    for record in read_event_records(config.events_path):
        payload = record.get("payload", {})
        if record.get("kind") != "res_posted" or not isinstance(payload, dict):
            continue
        if str(payload.get("request_id") or record.get("thread_id")) != request_id:
            continue
        parent_id = str(payload.get("parent_id") or request_id)
        parent_kind = str(payload.get("parent_kind") or "request")
        if parent_id == request_id and parent_kind == "request":
            return str(record.get("entity_id"))
    return None


def _ensure_participant(config: AgentMeshConfig, name: str, *, role: str) -> None:
    if name not in config.participants:
        raise ConfigError(f"PARTICIPANT_UNKNOWN: {role} {name!r} is not in participants")


def _ensure_participants(config: AgentMeshConfig, names: list[str], *, role: str) -> None:
    for name in names:
        _ensure_participant(config, name, role=role)


def _decision_refs_for_authoring(
    config: AgentMeshConfig,
    identifiers: list[str],
) -> list[dict[str, str]]:
    """Resolve explicit message decision refs without reinterpreting legacy strings."""

    requested = list(dict.fromkeys(str(value).strip() for value in identifiers))
    if not requested:
        return []
    for identifier in requested:
        if not DECISION_ID_RE.fullmatch(identifier):
            raise ConfigError(
                "decision reference must be an exact public ID such as D034 or D038-S1: "
                f"{identifier!r}"
            )

    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        for identifier in requested:
            rows = conn.execute(
                "SELECT dec_ulid FROM decisions WHERE human_id=? ORDER BY dec_ulid",
                (identifier,),
            ).fetchall()
            if not rows:
                raise ConfigError(
                    f"decision reference not found in the current project: {identifier}"
                )
            if len(rows) != 1:
                raise ConfigError(
                    f"decision reference is ambiguous in the current project: {identifier}"
                )
    finally:
        conn.close()
    return [{"type": "decision", "value": identifier} for identifier in requested]


def _resolve_decision_or_die(config: AgentMeshConfig, identifier: str) -> str:
    rebuild_all(config)
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        resolved = resolve_decision(conn, identifier)
    finally:
        conn.close()
    if resolved is None:
        raise ConfigError(f"decision not found: {identifier}")
    return resolved


def _decision_acceptance_snapshot(
    config: AgentMeshConfig,
    identifier: str,
) -> dict[str, Any]:
    snapshot = _decision_metadata_snapshot(config, identifier)
    try:
        data = read_verified_decision_body(
            config.agent_dir,
            body_path=str(snapshot["body_path"]),
            body_sha=str(snapshot["body_sha"]),
            body_bytes=int(snapshot["body_bytes"]),
        )
        snapshot["body"] = data.decode("utf-8")
    except (DecisionBodyIntegrityError, UnicodeDecodeError) as exc:
        raise ConfigError(f"decision body integrity check failed: {exc}") from exc
    return snapshot


def _decision_metadata_snapshot(
    config: AgentMeshConfig,
    identifier: str,
) -> dict[str, Any]:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        dec_ulid = resolve_decision(conn, identifier)
        if dec_ulid is None:
            raise ConfigError(f"decision not found: {identifier}")
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone()
        globs = [
            str(item["pattern"])
            for item in conn.execute(
                "SELECT pattern FROM decision_globs "
                "WHERE dec_ulid=? AND kind='affected' ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        checks = [
            str(item["check_name"])
            for item in conn.execute(
                "SELECT check_name FROM decision_checks WHERE dec_ulid=? ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        verification = [
            decision_verification_from_projection(item)
            for item in conn.execute(
                "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
                "runtime_cost, drift_risk "
                "FROM decision_verifications "
                "WHERE dec_ulid=? ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        tags = [
            str(item["tag"])
            for item in conn.execute(
                "SELECT tag FROM decision_tags WHERE dec_ulid=? ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        assumptions = [
            {
                "id": str(item["assumption_id"]),
                "text": str(item["text"]),
                "references": json_loads(item["references_json"], []),
            }
            for item in conn.execute(
                "SELECT assumption_id, text, references_json FROM decision_assumptions "
                "WHERE dec_ulid=? ORDER BY rowid",
                (dec_ulid,),
            )
        ]
        evidence: dict[str, list[str]] = {}
        for item in conn.execute(
            "SELECT evidence_kind, ref_value FROM decision_evidence "
            "WHERE dec_ulid=? ORDER BY evidence_kind, ref_value",
            (dec_ulid,),
        ):
            evidence.setdefault(str(item["evidence_kind"]), []).append(str(item["ref_value"]))
        invariants = [
            json_loads(item["invariant_json"], {})
            for item in conn.execute(
                "SELECT invariant_json FROM decision_invariants "
                "WHERE dec_ulid=? ORDER BY ordinal, invariant_id",
                (dec_ulid,),
            )
        ]
        invariant_issues = invariant_resolution_issues(
            conn,
            config.project_root,
            invariants=invariants,
            required_checks=checks,
            verification=verification,
        )
        invariant_activation_issues = (
            invariant_activation_acceptance_issues(
                conn,
                dec_ulid=dec_ulid,
                tier=str(row["tier"]),
            )
            if str(row["status"]) == "proposed"
            else ()
        )
        from agent_mesh.core.decision_projection import decision_contract_documents_from_projection

        contract_documents = decision_contract_documents_from_projection(conn, dec_ulid)
    finally:
        conn.close()
    if row is None:
        raise ConfigError(f"decision not found: {identifier}")
    meta = json_loads(row["meta_json"], {})
    if not isinstance(meta, dict):
        meta = {}
    body_path = str(row["body_path"] or "")
    body = ""
    if body_path:
        candidate = config.agent_dir / body_path
        if candidate.exists():
            body = candidate.read_text(encoding="utf-8")
    snapshot: dict[str, Any] = {
        "dec_ulid": str(row["dec_ulid"]),
        "human_id": str(row["human_id"]),
        "title": str(row["title"]),
        "tier": str(row["tier"]),
        "status": str(row["status"]),
        "contract_version": int(row["contract_version"] or 0),
        "applicability_scope": str(row["applicability_scope"]),
        "owner": str(row["owner"] or ""),
        "context": str(meta.get("context") or ""),
        "decision": str(meta.get("decision") or ""),
        "body_sha": str(row["body_sha"]),
        "body_path": body_path,
        "body_bytes": int(row["body_bytes"] or 0),
        "body": body,
        "body_format": str(meta.get("body_format") or DECISION_BODY_FORMAT_UNKNOWN),
        "affected_code_globs": globs,
        "exemptions": normalize_decision_strings(meta.get("exemptions", [])),
        "generated_artifact_paths": normalize_decision_strings(
            meta.get("generated_artifact_paths", [])
        ),
        "required_checks": checks,
        "verification": verification,
        "assumptions": assumptions,
        "invariants": invariants,
        "invariant_resolution_issues": list(invariant_issues),
        "invariant_activation_issues": list(invariant_activation_issues),
        "evidence": evidence,
        "review_policy": normalize_decision_review_policy(
            meta.get("review_policy", {}), allow_extensions=True
        ),
        "tags": tags,
        "event_seq": int(row["event_seq"]),
    }
    digest_kwargs: dict[str, Any] = {}
    if snapshot["contract_version"] >= 5:
        digest_kwargs = {
            "assumptions": snapshot["assumptions"],
            "evidence": snapshot["evidence"],
            "review_policy": meta.get("review_policy", {}),
        }
    if snapshot["contract_version"] >= 6:
        digest_kwargs["invariants"] = snapshot["invariants"]
    if snapshot["contract_version"] == 8:
        snapshot["contract_documents"] = contract_documents
        digest_kwargs["decision_contract_version"] = 8
        digest_kwargs["contract_documents"] = snapshot["contract_documents"]
    snapshot["revision_sha"] = decision_revision_digest(
        decision_id=snapshot["dec_ulid"],
        human_id=snapshot["human_id"],
        title=snapshot["title"],
        tier=snapshot["tier"],
        applicability_scope=snapshot["applicability_scope"],
        owner=snapshot["owner"],
        context=snapshot["context"],
        decision=snapshot["decision"],
        body_sha=snapshot["body_sha"],
        affected_code_globs=snapshot["affected_code_globs"],
        exemptions=snapshot["exemptions"],
        generated_artifact_paths=snapshot["generated_artifact_paths"],
        required_checks=snapshot["required_checks"],
        verification=snapshot["verification"],
        tags=snapshot["tags"],
        **digest_kwargs,
    )
    snapshot["review_progress"] = decision_review_progress(meta, snapshot["revision_sha"])
    return snapshot


def _require_complete_decision(snapshot: dict[str, Any]) -> None:
    issues = decision_completeness_issues(
        tier=str(snapshot["tier"]),
        owner=str(snapshot["owner"]),
        affected_code_globs=snapshot["affected_code_globs"],
        verification=snapshot["verification"],
        applicability_scope=snapshot["applicability_scope"],
        exemptions=snapshot["exemptions"],
        generated_artifact_paths=snapshot["generated_artifact_paths"],
    )
    issues = (
        *issues,
        *snapshot.get("invariant_activation_issues", []),
        *snapshot.get("invariant_resolution_issues", []),
    )
    if issues:
        detail = "; ".join(issues)
        raise ConfigError(
            f"cannot accept {snapshot['human_id']}: {detail}. "
            f"Repair it with 'agent-mesh decision amend {snapshot['human_id']} --reason ...' "
            "and then review the new Proposed revision"
        )


def _reject_conflicting_clear_flag(
    args: argparse.Namespace,
    clear_name: str,
    *,
    value_name: str | None = None,
) -> None:
    clear = bool(getattr(args, f"clear_{clear_name}"))
    value = getattr(args, value_name or clear_name)
    if clear and value is not None:
        option = (value_name or clear_name).replace("_", "-")
        clear_option = clear_name.replace("_", "-")
        raise ConfigError(f"--{option} cannot be combined with --clear-{clear_option}")


def _decision_body_from_args(args: argparse.Namespace) -> str:
    if args.from_file:
        return _read_utf8_file(args.from_file, label="decision body")
    return generated_decision_body(
        args.human_id,
        title=args.title,
        context=args.context,
        decision=args.decision,
    )


def _read_utf8_file(path: Path, *, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CliWriteError(
            "INPUT_FILE_UNAVAILABLE",
            f"could not read {label} file {path}: {exc}",
        ) from exc


def _decision_invariants_from_file(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"could not read structured invariants JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ConfigError("structured invariants JSON must contain one array")
    try:
        return normalize_decision_invariants(value)
    except DecisionInvariantError as exc:
        raise ConfigError(str(exc)) from exc


def _decision_verification_from_file(path: Path) -> list[dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"could not read safe verification JSON: {exc}") from exc
    if not isinstance(value, list):
        raise ConfigError("safe verification JSON must contain one array")
    try:
        return normalize_decision_verification(value, reject_unsafe=True)
    except DecisionVerificationError as exc:
        raise ConfigError(str(exc)) from exc


def _write_body(config: AgentMeshConfig, body: str) -> tuple[str, str, int]:
    data = body.encode("utf-8")
    body_sha = hashlib.sha256(data).hexdigest()
    relative = Path("bodies") / f"{body_sha}.md"
    target = config.agent_dir / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists() or target.read_bytes() != data:
        tmp = target.with_suffix(".md.tmp")
        tmp.write_bytes(data)
        with tmp.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    return relative.as_posix(), body_sha, len(data)


def _new_decision_id() -> str:
    return "dec_" + generate_event_id()[3:]


def _allocate_backlog_id(config: AgentMeshConfig, *, occurred_utc: str) -> str:
    from agent_mesh.core.backlog_service import allocate_backlog_id

    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        item_ids = [row["id"] for row in conn.execute("SELECT id FROM backlog_items")]
    finally:
        conn.close()
    return allocate_backlog_id(item_ids, occurred_utc=occurred_utc,
                               project_timezone=config.project_timezone)


def _allocate_decision_human_id(config: AgentMeshConfig) -> str:
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        rows = conn.execute("SELECT human_id FROM decisions").fetchall()
    finally:
        conn.close()
    sequences = []
    for row in rows:
        match = re.match(r"^D(\d+)(?:-|$)", str(row["human_id"]))
        if match is not None:
            sequences.append(int(match.group(1)))
    width = max(3, max((len(str(value)) for value in sequences), default=3))
    return f"D{max(sequences, default=0) + 1:0{width}d}"


def _allocate_agent_instance_id(config: AgentMeshConfig, *, occurred_utc: str) -> str:
    instant = datetime.fromisoformat(occurred_utc.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    date_stamp = instant.astimezone(ZoneInfo(config.project_timezone)).strftime("%Y%m%d")
    pattern = re.compile(rf"^AI-{date_stamp}-(\d+)$")
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        rows = conn.execute(
            "SELECT id FROM agent_instances WHERE id LIKE ?", (f"AI-{date_stamp}-%",)
        ).fetchall()
    finally:
        conn.close()
    sequences = [
        int(match.group(1))
        for row in rows
        if (match := pattern.fullmatch(str(row["id"]))) is not None
    ]
    return f"AI-{date_stamp}-{max(sequences, default=0) + 1:02d}"


def _agent_instance_snapshot(
    config: AgentMeshConfig, identifier: str, *, require_active: bool = False
) -> dict[str, Any]:
    if INSTANCE_ID_RE.fullmatch(identifier.strip()):
        raise ConfigError("raw AI instance IDs are diagnostic-only; use the instance handle")
    conn = connect(config.db_path)
    try:
        initialize_schema(conn)
        row = resolve_agent_instance(conn, identifier)
        if row is None:
            raise ConfigError(f"AGENT_INSTANCE_UNKNOWN: {identifier}")
        snapshot = {key: row[key] for key in row.keys()}
    finally:
        conn.close()
    if require_active and snapshot["status"] != "active":
        raise ConfigError(f"AGENT_INSTANCE_RETIRED: {snapshot['label']}")
    return snapshot


def _validate_instance_runtime_profile(
    config: AgentMeshConfig, runtime_profile: str, participant: str
) -> None:
    profile_name = runtime_profile.strip()
    if not profile_name:
        return
    profile = config.runtime_profiles.get(profile_name)
    if profile is None:
        raise ConfigError(f"RUNTIME_PROFILE_UNKNOWN: {profile_name}")
    if profile.target != participant:
        raise ConfigError(
            f"RUNTIME_PROFILE_TARGET_MISMATCH: {profile_name} targets "
            f"{profile.target!r}, not {participant!r}"
        )


def _tracked_paths(config: AgentMeshConfig, args: argparse.Namespace) -> list[Path]:
    if args.ci_mode == "pr":
        names = _pr_diff_names(config, args.base)
        candidates = [config.project_root / name for name in names]
    else:
        try:
            raw_paths = read_bounded_git_tracked_paths(config.project_root)
        except GitChangeUnavailable as exc:
            if (config.project_root / ".git").exists():
                raise ConfigError(f"cannot enumerate tracked reference inputs: {exc}") from exc
            candidates = _bounded_reference_filesystem_paths(config.project_root)
        else:
            candidates = [
                config.project_root / name
                for name in _decode_reference_git_paths(raw_paths, operation="git ls-files")
            ]

    patterns = [item.strip() for item in args.paths.split(",") if item.strip()] or ["**/*"]
    return sorted(
        {
            path
            for path in candidates
            if path.is_file()
            and any(
                pattern == "**/*"
                or fnmatch.fnmatch(path.relative_to(config.project_root).as_posix(), pattern)
                for pattern in patterns
            )
        }
    )


def _pr_diff_names(config: AgentMeshConfig, base: str) -> list[str]:
    failures: list[str] = []
    for ref in (f"origin/{base}", base):
        try:
            raw_paths = read_bounded_git_diff_paths(
                config.project_root,
                base_ref=ref,
            )
        except GitChangeUnavailable as exc:
            failures.append(str(exc))
            continue
        return _decode_reference_git_paths(raw_paths, operation="git diff")
    detail = next((item for item in failures if item), "git diff failed")
    raise ConfigError(f"cannot enumerate PR reference inputs: {detail[:500]}")


def _decode_reference_git_paths(raw_paths: bytes, *, operation: str) -> list[str]:
    if raw_paths and not raw_paths.endswith(b"\0"):
        raise ConfigError(f"{operation} returned an incomplete NUL-delimited path list")
    paths: list[str] = []
    for raw_path in raw_paths.split(b"\0"):
        if not raw_path:
            continue
        if len(paths) >= MAX_REFERENCE_CHECK_PATHS:
            raise ConfigError(
                f"{operation} exceeds {MAX_REFERENCE_CHECK_PATHS} reference input paths"
            )
        if len(raw_path) > MAX_REFERENCE_CHECK_PATH_BYTES:
            raise ConfigError(
                f"{operation} returned a path longer than "
                f"{MAX_REFERENCE_CHECK_PATH_BYTES} UTF-8 bytes"
            )
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ConfigError(f"{operation} returned a non-UTF-8 path") from exc
        candidate = Path(path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ConfigError(f"{operation} returned a path outside the project root")
        paths.append(path)
    return paths


def _bounded_reference_filesystem_paths(
    project_root: Path,
    *,
    max_entries: int = MAX_REFERENCE_CHECK_FILESYSTEM_ENTRIES,
    deadline_monotonic: float | None = None,
) -> list[Path]:
    """Enumerate regular files without following symlinks or walking without bounds."""

    root = project_root.resolve()
    deadline = (
        deadline_monotonic
        if deadline_monotonic is not None
        else time.monotonic() + MAX_REFERENCE_CHECK_FILESYSTEM_SECONDS
    )
    paths: list[Path] = []
    pending = [root]
    visited_entries = 0
    while pending:
        if time.monotonic() >= deadline:
            raise ConfigError(
                "filesystem reference scan exceeded its time budget; use explicit --file inputs"
            )
        directory = pending.pop()
        try:
            with os.scandir(directory) as stream:
                entries: list[os.DirEntry[str]] = []
                for entry in stream:
                    if time.monotonic() >= deadline:
                        raise ConfigError(
                            "filesystem reference scan exceeded its time budget; "
                            "use explicit --file inputs"
                        )
                    if visited_entries >= max_entries:
                        raise ConfigError(
                            f"filesystem reference scan exceeds {max_entries} visited entries; "
                            "use explicit --file inputs"
                        )
                    visited_entries += 1
                    entries.append(entry)
                entries.sort(key=lambda entry: entry.name, reverse=True)
        except OSError as exc:
            raise ConfigError(f"cannot enumerate reference inputs in {directory}: {exc}") from exc
        for entry in entries:
            if time.monotonic() >= deadline:
                raise ConfigError(
                    "filesystem reference scan exceeded its time budget; use explicit --file inputs"
                )
            path = Path(entry.path)
            relative = path.relative_to(root)
            try:
                relative_bytes = relative.as_posix().encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ConfigError("filesystem reference scan found a non-UTF-8 path") from exc
            if len(relative_bytes) > MAX_REFERENCE_CHECK_PATH_BYTES:
                raise ConfigError(
                    "reference scan found a path longer than "
                    f"{MAX_REFERENCE_CHECK_PATH_BYTES} UTF-8 bytes"
                )
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError as exc:
                raise ConfigError(f"cannot inspect reference input {path}: {exc}") from exc
            if len(paths) >= MAX_REFERENCE_CHECK_PATHS:
                raise ConfigError(
                    f"reference scan exceeds {MAX_REFERENCE_CHECK_PATHS} filesystem paths"
                )
            paths.append(project_root / relative)
    return paths


# ---------------------------------------------------------------------------
# skill subcommand (Phase 5)
# ---------------------------------------------------------------------------


def cmd_skill_targets(args: argparse.Namespace) -> int:
    for name in sorted(SUPPORTED_TARGETS):
        target = SUPPORTED_TARGETS[name]
        print(f"{name}\t{target.description}")
    return 0


def cmd_skill_render(args: argparse.Namespace) -> int:
    try:
        rendered = render_skill(args.target)
    except UnknownTargetError as exc:
        print(f"agent-mesh: {exc}", file=sys.stderr)
        return 2
    if args.output is not None:
        dest = _safe_resolve_dest(args.output)
        _atomic_write_text(dest, rendered)
        print(f"wrote {dest}")
        return 0
    # Default: stdout (--stdout flag is accepted but is the default).
    sys.stdout.write(rendered)
    return 0


def cmd_skill_install(args: argparse.Namespace) -> int:
    try:
        rendered = render_skill(args.target)
    except UnknownTargetError as exc:
        print(f"agent-mesh: {exc}", file=sys.stderr)
        return 2
    dest = _safe_resolve_dest(args.dest)
    _atomic_write_text(dest, rendered)
    print(f"installed agent-mesh skill (target={args.target}) -> {dest}")
    return 0


def _safe_resolve_dest(path: Path) -> Path:
    """Resolve a destination path and reject directory-traversal sentinels.

    The CLI takes an explicit path from the user; we still refuse paths
    that are ambiguous (empty), look like a directory rather than a file,
    or attempt to traverse via embedded `..` after resolution drift. The
    actual filesystem write is bounded by the path the user typed.
    """
    if str(path) == "" or str(path) == "-":
        raise ConfigError("--dest/--output requires an explicit file path")
    resolved = path.expanduser()
    # Reject paths whose final component is empty (trailing slash) — that
    # implies a directory, but we write a single file.
    if resolved.name == "":
        raise ConfigError(f"destination must be a file path, not a directory: {path}")
    # Reject literal `..` segments. We allow absolute and relative paths;
    # we just don't want surprise traversal in scripted usage.
    if any(part == ".." for part in resolved.parts):
        raise ConfigError(f"destination must not contain '..' segments: {path}")
    if resolved.exists() and resolved.is_dir():
        raise ConfigError(f"destination must be a file path, not a directory: {path}")
    return resolved


def _atomic_write_text(dest: Path, content: str) -> None:
    """Atomically write UTF-8 text to an explicit destination path."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        dir=dest.parent,
        prefix=f".{dest.name}.",
        suffix=".tmp",
        delete=False,
    ) as fh:
        tmp = Path(fh.name)
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        tmp.replace(dest)
    except Exception:
        try:
            tmp.unlink()
        finally:
            raise


if __name__ == "__main__":
    raise SystemExit(main())
