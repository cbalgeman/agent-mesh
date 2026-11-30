"""Closed, privacy-safe recovery diagnostics for native-attribution authoring."""

from __future__ import annotations

import re
from typing import Any


_HELP_REF = ("agent-mesh", "native-attribution", "--help")
_BINDING_ID = re.compile(r"^NAB-[0-9A-HJKMNP-TV-Z]{26}$")
_PHASES = frozenset({"preparation", "pre_admission", "pre_append", "append_uncertain"})

_DISABLED = (
    "preparation",
    "blocked",
    "Native-attribution authoring is disabled. Preparation validates shape and references only; "
    "it does not check lifecycle conflicts, authenticate authority, or commit a binding.",
)
_AUTH = (
    "pre_admission",
    "retry_after_action",
    "Authenticate to the current Workbench session, then retry the same operation.",
)
_RESTART = (
    "pre_admission",
    "retry_after_action",
    "Restart Workbench from the current source, then retry the same operation.",
)
_AUTHORITY = (
    "pre_append",
    "retry_after_action",
    "Refresh Workbench authority and review the current human approvers, then retry the same operation.",
)
_ADMISSION = (
    "pre_admission",
    "retry_after_action",
    "Start a fresh authenticated Workbench request; this admission cannot be reused.",
)
_INVALID = (
    "preparation",
    "retry_after_correction",
    "Correct the request using the closed native-attribution schema, then retry.",
)
_TOO_LARGE = (
    "preparation",
    "retry_after_correction",
    "Reduce the request below the documented size limit, then retry.",
)
_CONFLICT = (
    "pre_append",
    "do_not_retry_unchanged",
    "Inspect canonical attribution state and submit a corrected, retired, or non-overlapping operation; do not retry unchanged.",
)
_STORE = (
    "pre_append",
    "retry_after_action",
    "Repair the canonical project store or Workbench ownership state, then retry the same operation.",
)
_UNKNOWN = (
    "append_uncertain",
    "inspect_before_retry",
    "The binding may already be recorded. Inspect canonical history, then retry only the same exact operation; do not switch operation keys blindly.",
)

_PROFILES = {
    "EXTERNAL_NATIVE_ATTRIBUTION_WRITER_DISABLED": _DISABLED,
    "EXTERNAL_NATIVE_ATTRIBUTION_AUTHENTICATION_REQUIRED": _AUTH,
    "WORKBENCH_RESTART_REQUIRED": _RESTART,
    "WORKBENCH_MANUAL_SUPERSEDED": _AUTHORITY,
    "WORKBENCH_OWNERSHIP_CHANGED": _UNKNOWN,
    "WORKBENCH_OWNERSHIP_UNAVAILABLE": _STORE,
    "WORKBENCH_OWNERSHIP_BUSY": _STORE,
    "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_CHANGED": _AUTHORITY,
    "EXTERNAL_NATIVE_ATTRIBUTION_CONFIGURATION_CHANGED": _AUTHORITY,
    "EXTERNAL_NATIVE_ATTRIBUTION_CURRENT_AUTHORITY_REQUIRED": _AUTHORITY,
    "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID": _AUTHORITY,
    "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_UNAVAILABLE": _AUTHORITY,
    "EXTERNAL_NATIVE_ATTRIBUTION_ADMISSION_REQUIRED": _ADMISSION,
    "EXTERNAL_NATIVE_ATTRIBUTION_INVALID_ARGUMENTS": _INVALID,
    "INVALID_ARGUMENTS": _INVALID,
    "INVALID_DIGEST_ONLY_CANDIDATE": _INVALID,
    "CLI_ARGUMENT_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_INVALID_DIGEST_ONLY_CANDIDATE": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_REQUEST_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_WRITE_REQUEST_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_EVENT_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_PAYLOAD_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_ID_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_REVISION_MISMATCH": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_REQUEST_TOO_LARGE": _TOO_LARGE,
    "EXTERNAL_NATIVE_ATTRIBUTION_CONFLICT": _CONFLICT,
    "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT": _CONFLICT,
    "EXTERNAL_NATIVE_ATTRIBUTION_BINDING_EXISTS": _CONFLICT,
    "EXTERNAL_NATIVE_ATTRIBUTION_NOT_ACTIVE": _CONFLICT,
    "EXTERNAL_NATIVE_ATTRIBUTION_STALE_REVISION": _CONFLICT,
    "EXTERNAL_NATIVE_ATTRIBUTION_STORE_INVALID": _STORE,
    "EXTERNAL_NATIVE_ATTRIBUTION_STORE_MISMATCH": _STORE,
    "EXTERNAL_NATIVE_ATTRIBUTION_SEGMENT_UNBOUND": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_REFERENCE_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_WORK_REVISION_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_CONTRIBUTION_REVISION_INVALID": _INVALID,
    "EXTERNAL_NATIVE_ATTRIBUTION_REQUEST_REJECTED": _UNKNOWN,
    "EXTERNAL_NATIVE_ATTRIBUTION_APPEND_RESULT_INVALID": _UNKNOWN,
    "EXTERNAL_NATIVE_ATTRIBUTION_RECEIPT_INVALID": _UNKNOWN,
}


def external_attribution_diagnostic(
    code: str,
    *,
    phase: str | None = None,
    binding_id: str | None = None,
) -> dict[str, Any]:
    """Return the closed recovery contract without reflecting caller input."""

    safe_code = code if code in _PROFILES else "EXTERNAL_NATIVE_ATTRIBUTION_REQUEST_REJECTED"
    default_phase, retry_class, next_action = _PROFILES[safe_code]
    selected_phase = phase if phase in _PHASES else default_phase
    if selected_phase == "append_uncertain":
        retry_class = _UNKNOWN[1]
        next_action = _UNKNOWN[2]
    elif safe_code == "EXTERNAL_NATIVE_ATTRIBUTION_REQUEST_REJECTED":
        if selected_phase == "preparation":
            retry_class, next_action = _INVALID[1], _INVALID[2]
        elif selected_phase == "pre_admission":
            retry_class, next_action = _ADMISSION[1], _ADMISSION[2]
        else:
            retry_class = "inspect_before_retry"
            next_action = (
                "Inspect canonical attribution state, then retry only if no event exists for this operation."
            )
    inspection_ref = (
        ["agent-q", "events", "--thread", binding_id, "--json"]
        if isinstance(binding_id, str) and _BINDING_ID.fullmatch(binding_id)
        else list(_HELP_REF)
    )
    return {
        "code": safe_code,
        "phase": selected_phase,
        "retry_class": retry_class,
        "next_action": next_action,
        "inspection_ref": inspection_ref,
    }
