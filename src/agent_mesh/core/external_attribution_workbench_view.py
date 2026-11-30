"""Closed presentation model for Workbench external native attribution reads."""

from __future__ import annotations

from collections.abc import Mapping
import re
from typing import Any


WORKBENCH_ATTRIBUTION_VIEW_SCHEMA = (
    "agent-mesh.external-native-attribution-workbench-view.v1"
)
_SOURCE_DISABLED_EXPLANATION = (
    "You can inspect contribution evidence here. "
    "Adding, correcting, or retiring a binding is not enabled yet."
)
_ALLOWED_MEMBERSHIP_STATES = {"active", "corrected", "unknown"}
_ALLOWED_HISTORY_STATES = {"active", "corrected", "retired"}
_ALLOWED_CONTRIBUTION_KINDS = {
    "coordination_request", "material_response", "canonical_message", "dispatch_attempt"
}
_ALLOWED_SOURCE_KINDS = {"external_integration", "harness_native", "manual_workbench"}
_ALLOWED_PROVIDER_NAMESPACES = {"openai.codex-app-server.v1"}
_ALLOWED_UNKNOWN_REASONS = {
    "no_active_binding",
    "active_binding_may_be_omitted",
    "contribution_not_in_bounded_work_outcome",
    "work_revision_mismatch",
    "contribution_revision_mismatch",
    "multiple",
}
_ALLOWED_REASON_CODES = {
    "incorrect_native_membership", "incorrect_contribution", "authority_revoked", "duplicate_record"
}
_OMITTED_FIELDS = (
    "links", "contributions", "reviews", "corrections", "decisions",
    "native_attribution_bindings",
)
_BINDING_ID_RE = re.compile(r"^NAB-[0-9A-HJKMNP-TV-Z]{26}$")
_CONTRIBUTION_ID_RE = re.compile(
    r"^(?:message:(?:REQ|RES)-[A-Za-z0-9][A-Za-z0-9_-]{0,127}|"
    r"dispatch:run_[0-9A-HJKMNP-TV-Z]{26})$"
)
_MESSAGE_ID_RE = re.compile(r"^(?:REQ|RES)-[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


class ExternalAttributionWorkbenchViewError(ValueError):
    """The bounded work outcome cannot be projected into the closed UI model."""


def build_external_attribution_workbench_view(
    outcome: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a privacy-safe, non-authoring view from one work-outcome snapshot."""

    if outcome.get("schema") != "agent-mesh.work-outcome.v1":
        raise ExternalAttributionWorkbenchViewError("unsupported work outcome schema")
    if outcome.get("found") is not True:
        raise ExternalAttributionWorkbenchViewError("work outcome was not found")
    bindings = _mapping(outcome.get("native_attribution_bindings"), "bindings")
    omitted = _mapping(outcome.get("omitted"), "omitted")
    repository = _mapping(outcome.get("repository"), "repository")

    contributions = [
        _contribution_view(_mapping(item, "contribution"))
        for item in _sequence(outcome.get("contributions"), "contributions")
    ]
    history = [
        _history_view(_mapping(item, "history item"))
        for item in _sequence(bindings.get("history"), "history")
    ]
    unknown = [
        _unknown_view(_mapping(item, "unknown item"))
        for item in _sequence(bindings.get("unknown"), "unknown")
    ]
    omitted_counts = {
        key: _nonnegative_int(omitted.get(key), f"omitted {key}")
        for key in _OMITTED_FIELDS
    }
    omitted_count = sum(omitted_counts.values())
    context_status = str(outcome.get("context_status") or "")
    if context_status not in {"complete", "incomplete"}:
        raise ExternalAttributionWorkbenchViewError("context status is invalid")
    complete = outcome.get("complete") is True and context_status == "complete" and omitted_count == 0
    if (outcome.get("complete") is True) != (context_status == "complete"):
        raise ExternalAttributionWorkbenchViewError("outcome completeness is inconsistent")
    return {
        "schema": WORKBENCH_ATTRIBUTION_VIEW_SCHEMA,
        "snapshot": {
            "event_seq": _nonnegative_int(repository.get("event_seq"), "event_seq"),
            "source_log_sha256": _digest(
                repository.get("source_log_sha256"), "source log digest"
            ),
            "projection_version": str(repository.get("projection_version") or ""),
            "read_model": str(repository.get("read_model") or ""),
        },
        "writer": {
            "state": "source_disabled",
            "can_submit": False,
            "explanation": _SOURCE_DISABLED_EXPLANATION,
        },
        "coverage": {
            "state": "complete" if complete else "incomplete",
            "context_status": context_status,
            "omitted_records": omitted_count,
            "omitted": omitted_counts,
            "conflict_history": _conflict_coverage(bindings.get("conflict_coverage")),
            "conflicts_are_durable": False,
        },
        "contributions": contributions,
        "history": history,
        "unknown": unknown,
    }


def unavailable_external_attribution_workbench_view() -> dict[str, Any]:
    """Return a closed unavailable state; absence must never look like empty history."""

    return {
        "schema": WORKBENCH_ATTRIBUTION_VIEW_SCHEMA,
        "snapshot": None,
        "writer": {
            "state": "source_disabled",
            "can_submit": False,
            "explanation": _SOURCE_DISABLED_EXPLANATION,
        },
        "coverage": {
            "state": "unavailable",
            "context_status": "unavailable",
            "omitted_records": None,
            "omitted": None,
            "conflict_history": "unavailable",
            "conflicts_are_durable": False,
        },
        "contributions": None,
        "history": None,
        "unknown": None,
    }


def _contribution_view(item: Mapping[str, Any]) -> dict[str, Any]:
    contribution_id = _closed_id(
        item.get("contribution_id"), _CONTRIBUTION_ID_RE, "contribution id"
    )
    kind = str(item.get("kind") or "")
    if kind not in _ALLOWED_CONTRIBUTION_KINDS:
        raise ExternalAttributionWorkbenchViewError("unsupported contribution kind")
    canonical_message_id = item.get("canonical_message_id")
    if canonical_message_id is not None:
        canonical_message_id = _closed_id(
            canonical_message_id, _MESSAGE_ID_RE, "canonical message id"
        )
    membership = _mapping(item.get("external_native_membership"), "membership")
    state = str(membership.get("state") or "")
    if state not in _ALLOWED_MEMBERSHIP_STATES:
        raise ExternalAttributionWorkbenchViewError("unsupported membership state")
    bindings = [
        _active_binding_view(_mapping(value, "active binding"))
        for value in _sequence(membership.get("bindings"), "membership bindings")
    ]
    unknown_reason = _optional_closed_value(
        membership.get("unknown_reason"), _ALLOWED_UNKNOWN_REASONS, "unknown reason"
    )
    if state == "unknown":
        if bindings or unknown_reason is None:
            raise ExternalAttributionWorkbenchViewError(
                "unknown membership is inconsistent"
            )
    elif not bindings or unknown_reason is not None:
        raise ExternalAttributionWorkbenchViewError("exact membership is inconsistent")
    return {
        "contribution_id": contribution_id,
        "contribution_revision_sha256": _digest(
            item.get("contribution_revision_sha256"), "contribution revision"
        ),
        "kind": kind,
        "canonical_message_id": canonical_message_id,
        "membership": {
            "state": state,
            "unknown_reason": unknown_reason,
            "active_bindings": bindings,
        },
    }


def _active_binding_view(item: Mapping[str, Any]) -> dict[str, Any]:
    state = str(item.get("state") or "")
    if state not in {"active", "corrected"}:
        raise ExternalAttributionWorkbenchViewError("unsupported active binding state")
    native = _mapping(item.get("native_attribution"), "native attribution")
    source_kind = str(item.get("source_kind") or "")
    provider_namespace = str(item.get("provider_namespace") or "")
    if source_kind not in _ALLOWED_SOURCE_KINDS:
        raise ExternalAttributionWorkbenchViewError("unsupported source kind")
    if provider_namespace not in _ALLOWED_PROVIDER_NAMESPACES:
        raise ExternalAttributionWorkbenchViewError("unsupported provider namespace")
    return {
        "binding_id": _closed_id(item.get("binding_id"), _BINDING_ID_RE, "binding id"),
        "binding_revision_sha256": _digest(
            item.get("binding_revision_sha256"), "binding revision"
        ),
        "state": state,
        "source_kind": source_kind,
        "provider_namespace": provider_namespace,
        "digest_evidence": _digest_evidence(native),
    }


def _history_view(item: Mapping[str, Any]) -> dict[str, Any]:
    state = str(item.get("state") or "")
    if state not in _ALLOWED_HISTORY_STATES:
        raise ExternalAttributionWorkbenchViewError("unsupported history state")
    native = item.get("native_attribution")
    active = item.get("active") is True
    supersedes = _optional_digest(
        item.get("supersedes_revision_sha256"), "superseded revision"
    )
    reason_code = _optional_closed_value(
        item.get("reason_code"), _ALLOWED_REASON_CODES, "history reason code"
    )
    if state == "active" and (supersedes is not None or reason_code is not None):
        raise ExternalAttributionWorkbenchViewError("active history is inconsistent")
    if state in {"corrected", "retired"} and (
        supersedes is None or reason_code is None
    ):
        raise ExternalAttributionWorkbenchViewError(
            "transition history is inconsistent"
        )
    if state == "retired" and active:
        raise ExternalAttributionWorkbenchViewError("retired history cannot be active")
    return {
        "binding_id": _closed_id(item.get("binding_id"), _BINDING_ID_RE, "history binding id"),
        "binding_revision_sha256": _digest(
            item.get("binding_revision_sha256"), "history binding revision"
        ),
        "state": state,
        "active": active,
        "source_kind": _optional_closed_value(
            item.get("source_kind"), _ALLOWED_SOURCE_KINDS, "history source kind"
        ),
        "provider_namespace": _optional_closed_value(
            item.get("provider_namespace"),
            _ALLOWED_PROVIDER_NAMESPACES,
            "history provider namespace",
        ),
        "contribution_id": _closed_id(
            item.get("contribution_id"), _CONTRIBUTION_ID_RE, "history contribution id"
        ),
        "supersedes_revision_sha256": supersedes,
        "reason_code": reason_code,
        "digest_evidence": (
            _digest_evidence(_mapping(native, "history native attribution"))
            if native is not None
            else None
        ),
        "event_seq": _nonnegative_int(item.get("event_seq"), "history event sequence"),
    }


def _unknown_view(item: Mapping[str, Any]) -> dict[str, Any]:
    if item.get("state") != "unknown":
        raise ExternalAttributionWorkbenchViewError("unsupported unknown state")
    return {
        "contribution_id": _closed_id(
            item.get("contribution_id"), _CONTRIBUTION_ID_RE, "unknown contribution id"
        ),
        "state": "unknown",
        "reason_codes": [
            _closed_value(value, _ALLOWED_UNKNOWN_REASONS, "unknown reason")
            for value in _sequence(item.get("reason_codes"), "reason codes")
        ],
        "stale_binding_ids": [
            _closed_id(value, _BINDING_ID_RE, "stale binding id")
            for value in _sequence(item.get("stale_binding_ids"), "stale binding ids")
        ],
    }


def _digest_evidence(native: Mapping[str, Any]) -> dict[str, Any]:
    responses = [
        _digest(value, "response reference digest")
        for value in _sequence(native.get("response_ref_digests"), "response digests")
    ]
    return {
        "contract_version": _closed_value(
            native.get("contract_version"), {"native-attribution.v1"}, "contract version"
        ),
        "evidence_class": _closed_value(
            native.get("evidence_class"), {"provider_protocol"}, "evidence class"
        ),
        "identity_basis": _closed_value(
            native.get("identity_basis"), {"thread_turn"}, "identity basis"
        ),
        "thread_ref_digest": _digest(native.get("thread_ref_digest"), "thread digest"),
        "turn_ref_digest": _digest(native.get("turn_ref_digest"), "turn digest"),
        "response_ref_digests": responses,
    }


def _closed_id(value: Any, pattern: re.Pattern[str], label: str) -> str:
    normalized = str(value or "")
    if not pattern.fullmatch(normalized):
        raise ExternalAttributionWorkbenchViewError(f"{label} is invalid")
    return normalized


def _closed_value(value: Any, allowed: set[str], label: str) -> str:
    normalized = str(value or "")
    if normalized not in allowed:
        raise ExternalAttributionWorkbenchViewError(f"{label} is invalid")
    return normalized


def _optional_closed_value(value: Any, allowed: set[str], label: str) -> str | None:
    return None if value is None else _closed_value(value, allowed, label)


def _conflict_coverage(value: Any) -> str:
    if value != "rejected_write_receipts_are_not_canonicalized":
        raise ExternalAttributionWorkbenchViewError("conflict coverage is invalid")
    return str(value)


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ExternalAttributionWorkbenchViewError(f"{label} is unavailable")
    return value


def _sequence(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ExternalAttributionWorkbenchViewError(f"{label} is unavailable")
    return value


def _digest(value: Any, label: str) -> str:
    normalized = str(value or "")
    if len(normalized) != 64 or any(char not in "0123456789abcdef" for char in normalized):
        raise ExternalAttributionWorkbenchViewError(f"{label} is invalid")
    return normalized


def _optional_digest(value: Any, label: str) -> str | None:
    return None if value is None else _digest(value, label)


def _optional_text(value: Any) -> str | None:
    return None if value is None else str(value)


def _nonnegative_int(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ExternalAttributionWorkbenchViewError(f"{label} is invalid")
    return value
