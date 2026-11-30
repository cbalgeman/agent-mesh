"""Shared classification for instance-free direct-human control events."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any


DIRECT_HUMAN_CONTROL_EVENT_KINDS = frozenset(
    {
        "decision_accepted",
        "decision_rejected",
        "agent_ruling_acknowledged",
        "agent_ruling_challenged",
        "human_action_configuration_revised",
        "human_action_writer_capability_changed",
        "human_action_created",
        "human_action_revised",
        "human_action_responded",
        "human_action_resolved",
        "human_action_withdrawn",
        "human_action_reopened",
        "human_action_curated",
        "human_action_human_pin_released",
        "backlog_human_tracking_changed",
        "review_assurance_retired",
        "req_status_changed",
        "req_hygiene_changed",
    }
)


def is_direct_human_control_event(kind: str, payload: Mapping[str, Any]) -> bool:
    """Return whether an event uses the instance-free human-control contract."""

    if kind in {
        "external_native_attribution_bound",
        "external_native_attribution_corrected",
        "external_native_attribution_retired",
    }:
        evidence = payload.get("authority_evidence")
        return (
            payload.get("schema") == "agent-mesh.external-native-attribution.v1"
            and isinstance(evidence, Mapping)
            and evidence.get("kind") == "authenticated_workbench"
        )

    if kind in {"decision_accepted", "decision_rejected"}:
        return _decision_contract_version(payload) >= 5
    if kind == "review_assurance_retired":
        return str(payload.get("contract_version") or "") == "review-assurance-lifecycle.v1"
    if kind in {"req_status_changed", "req_hygiene_changed"}:
        expected_schema = (
            "agent-mesh.request-status.v1"
            if kind == "req_status_changed"
            else "agent-mesh.request-hygiene.v1"
        )
        return (
            str(payload.get("schema") or "") == expected_schema
            and str(payload.get("human_source") or "")
            in {"workbench", "interactive_cli"}
        )
    if kind in {"agent_ruling_acknowledged", "agent_ruling_challenged"}:
        return str(payload.get("schema") or "") == "agent-mesh.agent-ruling.v1"
    if kind == "backlog_human_tracking_changed":
        return (
            str(payload.get("schema") or "")
            == "agent-mesh.backlog-human-tracking.v2"
            and str(payload.get("human_source") or "")
            in {"workbench", "interactive_cli"}
        )
    if kind == "req_created":
        delegation = payload.get("human_action_delegation")
        return (
            isinstance(delegation, Mapping)
            and str(delegation.get("schema") or "")
            == "agent-mesh.human-action-delegation.v1"
            and str(delegation.get("human_source") or "")
            in {"workbench", "interactive_cli"}
        )
    if kind == "human_action_writer_capability_changed":
        return (
            payload.get("schema") == "agent-mesh.human-action-writer-capability.v1"
            and payload.get("human_source") == "interactive_cli"
            and payload.get("human_authority_mode") in {"explicit_human_approvers", "legacy_participants"}
        )
    if kind in DIRECT_HUMAN_CONTROL_EVENT_KINDS and kind.startswith("human_action_"):
        expected_schema = (
            "agent-mesh.human-action-config.v1"
            if kind == "human_action_configuration_revised"
            else "agent-mesh.human-action.v1"
        )
        return (
            (
                str(payload.get("schema") or "") == expected_schema
                or (
                    kind in {"human_action_created", "human_action_revised"}
                    and str(payload.get("schema") or "")
                    in {"agent-mesh.human-action.v2", "agent-mesh.human-action.v3"}
                )
                or (
                    kind == "human_action_responded"
                    and str(payload.get("schema") or "")
                    in {"agent-mesh.human-action-response.v2", "agent-mesh.human-action-response.v3"}
                )
            )
            and str(payload.get("human_source") or "")
            in {"workbench", "interactive_cli"}
        )
    return False


def has_persisted_direct_human_authority(
    *,
    kind: str,
    actor: str,
    payload: Mapping[str, Any],
) -> bool:
    """Recognize an immutable event binding without consulting mutable config."""

    normalized_actor = actor.strip()
    if not normalized_actor or not is_direct_human_control_event(kind, payload):
        return False
    if kind.startswith("external_native_attribution_"):
        evidence = payload["authority_evidence"]
        # Recorded append-time evidence, never offline session authentication.
        # The shared writer separately requires a private ingress/append receipt.
        return (
            set(evidence) == {
                "kind", "actor", "workbench_authority_revision",
                "authenticated_session_revision",
            }
            and evidence.get("actor") == normalized_actor
            and all(
                isinstance(evidence.get(key), str)
                and re.fullmatch(r"[0-9a-f]{64}", evidence[key]) is not None
                for key in ("workbench_authority_revision", "authenticated_session_revision")
            )
        )
    authority_payload = payload
    if kind == "req_created":
        raw_delegation = payload.get("human_action_delegation")
        if not isinstance(raw_delegation, Mapping):
            return False
        authority_payload = raw_delegation
    if kind in {"req_status_changed", "req_hygiene_changed"}:
        authority_mode = str(payload.get("approval_authority_mode") or "")
        authority_revision = str(payload.get("approval_authority_revision") or "")
    elif (
        kind == "req_created"
        or kind == "backlog_human_tracking_changed"
        or kind in {"agent_ruling_acknowledged", "agent_ruling_challenged"}
        or kind.startswith("human_action_")
    ):
        authority_mode = str(authority_payload.get("human_authority_mode") or "")
        authority_revision = str(authority_payload.get("human_authority_revision") or "")
    else:
        authority_mode = str(
            payload.get(
                "approval_authority_mode"
                if kind != "decision_rejected"
                else "rejection_authority_mode"
            )
            or ""
        )
        authority_revision = str(
            payload.get(
                "approval_authority_revision"
                if kind != "decision_rejected"
                else "rejection_authority_revision"
            )
            or ""
        )
    if authority_mode not in {
        "legacy_participants",
        "explicit_human_approvers",
        "human_action_recipients",
    }:
        return False
    if re.fullmatch(r"[0-9a-f]{64}", authority_revision) is None:
        return False
    if kind == "decision_accepted":
        return str(payload.get("accepted_by") or "").strip() == normalized_actor and str(
            payload.get("approval_source") or ""
        ) in {"workbench", "interactive_cli"}
    if kind == "decision_rejected":
        return (
            str(payload.get("rejected_by") or "").strip() == normalized_actor
            and str(payload.get("rejection_source") or "") == "workbench"
        )
    if kind in {"req_status_changed", "req_hygiene_changed"}:
        return (
            str(payload.get("actor") or "").strip() == normalized_actor
            and str(payload.get("human_source") or "")
            in {"workbench", "interactive_cli"}
        )
    if (
        kind == "req_created"
        or kind == "backlog_human_tracking_changed"
        or kind in {"agent_ruling_acknowledged", "agent_ruling_challenged"}
        or kind.startswith("human_action_")
    ):
        return str(authority_payload.get("human_source") or "") in {
            "workbench",
            "interactive_cli",
        }
    return kind == "review_assurance_retired"


def has_current_direct_human_authority(
    *,
    kind: str,
    actor: str,
    payload: Mapping[str, Any],
    approval_identities: Iterable[str],
    approval_authority_mode: str,
    approval_authority_revision: str,
    human_action_recipients: Iterable[str] = (),
    human_action_authority_revision: str = "",
) -> bool:
    """Recognize a structurally bound direct-human event under current config.

    This check only decides whether instance attribution is inapplicable. Domain
    validation still verifies the complete event against canonical state.
    """

    normalized_actor = actor.strip()
    if not has_persisted_direct_human_authority(
        kind=kind,
        actor=normalized_actor,
        payload=payload,
    ):
        return False

    if kind.startswith("external_native_attribution_"):
        return (
            normalized_actor in set(approval_identities)
            and payload["authority_evidence"]["workbench_authority_revision"]
            == approval_authority_revision
        )

    if kind == "human_action_writer_capability_changed":
        return (
            normalized_actor in set(approval_identities)
            and payload.get("human_authority_mode") == approval_authority_mode
            and payload.get("human_authority_revision") == approval_authority_revision
        )

    if kind in {
        "decision_accepted",
        "decision_rejected",
        "review_assurance_retired",
        "req_status_changed",
        "req_hygiene_changed",
    } and normalized_actor not in set(approval_identities):
        return False

    if kind == "decision_accepted":
        return (
            str(payload.get("approval_authority_mode") or "") == approval_authority_mode
            and str(payload.get("approval_authority_revision") or "") == approval_authority_revision
        )
    if kind == "decision_rejected":
        return (
            str(payload.get("rejection_authority_mode") or "") == approval_authority_mode
            and str(payload.get("rejection_authority_revision") or "")
            == approval_authority_revision
        )
    if kind == "review_assurance_retired":
        return (
            str(payload.get("approval_authority_mode") or "") == approval_authority_mode
            and str(payload.get("approval_authority_revision") or "") == approval_authority_revision
        )
    if kind in {"req_status_changed", "req_hygiene_changed"}:
        return (
            str(payload.get("approval_authority_mode") or "")
            == approval_authority_mode
            and str(payload.get("approval_authority_revision") or "")
            == approval_authority_revision
        )
    authority_payload = payload
    if kind == "req_created":
        raw_delegation = payload.get("human_action_delegation")
        if not isinstance(raw_delegation, Mapping):
            return False
        authority_payload = raw_delegation
    if str(authority_payload.get("human_authority_mode") or "") == (
        "human_action_recipients"
    ):
        return (
            (
                kind in {"req_created", "backlog_human_tracking_changed"}
                or kind.startswith("human_action_")
            )
            and kind != "human_action_configuration_revised"
            and normalized_actor in set(human_action_recipients)
            and str(authority_payload.get("human_authority_revision") or "")
            == human_action_authority_revision
        )
    if normalized_actor not in set(approval_identities):
        return False
    if (
        kind == "req_created"
        or kind == "backlog_human_tracking_changed"
        or kind in {"agent_ruling_acknowledged", "agent_ruling_challenged"}
        or kind.startswith("human_action_")
    ):
        return (
            str(authority_payload.get("human_authority_mode") or "")
            == approval_authority_mode
            and str(authority_payload.get("human_authority_revision") or "")
            == approval_authority_revision
        )
    return False


def _decision_contract_version(payload: Mapping[str, Any]) -> int:
    raw = payload.get("decision_contract_version")
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    return 0
