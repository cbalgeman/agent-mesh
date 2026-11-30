"""Privacy-safe exact native runtime attribution for canonical dispatch evidence."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from agent_mesh.core.agent_instances import scoped_reference_digest

NATIVE_ATTRIBUTION_VERSION = "native-attribution.v1"
NATIVE_ATTRIBUTION_EVIDENCE_CLASSES = frozenset({"provider_protocol"})
MAX_NATIVE_RESPONSE_REFS = 256
# Reader-first release gate. Installed 0.5.0 readers reject the optional field
# on existing dispatch event kinds, so no canonical writer may emit it yet.
NATIVE_ATTRIBUTION_WRITER_ENABLED = False

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_FIELDS = frozenset(
    {
        "contract_version",
        "evidence_class",
        "identity_basis",
        "thread_ref_digest",
        "turn_ref_digest",
        "response_ref_digests",
    }
)


class NativeAttributionError(ValueError):
    """Native attribution is incomplete, malformed, or unsafe to persist."""


def build_native_attribution(
    *,
    store_id: str,
    thread_id: str,
    turn_id: str,
    response_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Digest provider-observed identifiers under one Mesh store scope.

    Raw identifiers are accepted only at this in-memory adapter boundary and are
    never returned. Consumers with authorized native records can recompute the
    same digests using the store ID carried by the surrounding snapshot.
    """

    scope = str(store_id or "").strip()
    thread = str(thread_id or "").strip()
    turn = str(turn_id or "").strip()
    if not scope or not thread or not turn:
        raise NativeAttributionError("store_id, thread_id, and turn_id are required")
    if len(response_ids) > MAX_NATIVE_RESPONSE_REFS:
        raise NativeAttributionError("native response membership exceeds its bound")
    normalized_responses: list[str] = []
    for response_id in response_ids:
        value = str(response_id or "").strip()
        if not value:
            raise NativeAttributionError("native response IDs must not be empty")
        if value not in normalized_responses:
            normalized_responses.append(value)
    envelope = {
        "contract_version": NATIVE_ATTRIBUTION_VERSION,
        "evidence_class": "provider_protocol",
        "identity_basis": "thread_turn",
        "thread_ref_digest": scoped_reference_digest(
            thread, project_scope=scope, purpose="provider-session"
        ),
        "turn_ref_digest": scoped_reference_digest(
            turn, project_scope=scope, purpose="provider-turn"
        ),
        "response_ref_digests": [
            scoped_reference_digest(
                value, project_scope=scope, purpose="provider-response"
            )
            for value in normalized_responses
        ],
    }
    return validate_native_attribution(envelope)


def validate_native_attribution(value: object) -> dict[str, Any]:
    """Return a closed normalized envelope or raise without exposing raw input."""

    if not isinstance(value, Mapping) or set(value) != _FIELDS:
        raise NativeAttributionError("native attribution requires its closed v1 field set")
    if value.get("contract_version") != NATIVE_ATTRIBUTION_VERSION:
        raise NativeAttributionError("native attribution contract version is unsupported")
    if value.get("evidence_class") not in NATIVE_ATTRIBUTION_EVIDENCE_CLASSES:
        raise NativeAttributionError("native attribution evidence class is unsupported")
    if value.get("identity_basis") != "thread_turn":
        raise NativeAttributionError("native attribution identity basis is unsupported")
    thread_digest = _digest(value.get("thread_ref_digest"), "thread")
    turn_digest = _digest(value.get("turn_ref_digest"), "turn")
    raw_responses = value.get("response_ref_digests")
    if not isinstance(raw_responses, list) or len(raw_responses) > MAX_NATIVE_RESPONSE_REFS:
        raise NativeAttributionError("native response digests exceed their bound")
    response_digests = [_digest(item, "response") for item in raw_responses]
    if len(set(response_digests)) != len(response_digests):
        raise NativeAttributionError("native response digests must be unique")
    return {
        "contract_version": NATIVE_ATTRIBUTION_VERSION,
        "evidence_class": str(value["evidence_class"]),
        "identity_basis": "thread_turn",
        "thread_ref_digest": thread_digest,
        "turn_ref_digest": turn_digest,
        "response_ref_digests": response_digests,
    }


def _digest(value: object, name: str) -> str:
    text = str(value or "")
    if not _SHA256_RE.fullmatch(text):
        raise NativeAttributionError(f"native {name} reference digest must be SHA-256")
    return text
