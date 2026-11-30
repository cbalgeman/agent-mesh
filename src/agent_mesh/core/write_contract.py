"""Shared retry identity for canonical CLI writes.

The operation record lives inside the event payload so an interrupted caller can
prove whether its exact input committed without trusting a derived projection.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Iterable, Mapping


WRITE_OPERATION_SCHEMA = "agent-mesh.write-operation.v1"
MAX_OPERATION_KEY_BYTES = 200
_OPERATION_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_CREDENTIAL_LIKE_KEY_RE = re.compile(
    r"(?i)(?:api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|bearer|password|secret|"
    r"(?:^|[-_:/])(?:sk|ghp|github_pat)[-_][A-Za-z0-9]{8,})"
)
_OPERATION_EVENT_KINDS = {
    ("request", "create"): "req_created",
    ("reply", "create"): "res_posted",
    ("backlog", "create"): "backlog_item_upserted",
    ("backlog", "update"): "backlog_item_upserted",
    ("backlog", "upsert"): "backlog_item_upserted",
    ("backlog", "link"): "backlog_link_added",
    ("backlog", "record"): "backlog_event_recorded",
    ("decision", "propose"): "decision_proposed",
}


class WriteOperationError(ValueError):
    """Raised when an operation key is invalid or conflicts with prior input."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class WriteOperation:
    domain: str
    action: str
    key: str
    input_sha256: str

    def to_payload(self) -> dict[str, str]:
        return {
            "schema": WRITE_OPERATION_SCHEMA,
            "domain": self.domain,
            "action": self.action,
            "key": self.key,
            "input_sha256": self.input_sha256,
        }


def prepare_write_operation(
    *,
    domain: str,
    action: str,
    key: str | None,
    input_value: Any,
) -> WriteOperation | None:
    """Validate and bind an optional key to the exact normalized user input."""

    if key is None:
        return None
    normalized = key.strip()
    if not normalized:
        raise WriteOperationError(
            "WRITE_OPERATION_KEY_INVALID", "operation key must not be empty"
        )
    if len(normalized.encode("utf-8")) > MAX_OPERATION_KEY_BYTES:
        raise WriteOperationError(
            "WRITE_OPERATION_KEY_INVALID",
            f"operation key exceeds {MAX_OPERATION_KEY_BYTES} UTF-8 bytes",
        )
    if _OPERATION_KEY_RE.fullmatch(normalized) is None:
        raise WriteOperationError(
            "WRITE_OPERATION_KEY_INVALID",
            "operation key may contain only letters, digits, dot, underscore, colon, slash, or dash",
        )
    if _CREDENTIAL_LIKE_KEY_RE.search(normalized):
        raise WriteOperationError(
            "WRITE_OPERATION_KEY_INVALID",
            "operation key must not contain credential names or credential-like values",
        )
    for label, value in (("domain", domain), ("action", action)):
        if not value or _OPERATION_KEY_RE.fullmatch(value) is None:
            raise WriteOperationError("WRITE_OPERATION_INVALID", f"invalid {label}")
    if (domain, action) not in _OPERATION_EVENT_KINDS:
        raise WriteOperationError(
            "WRITE_OPERATION_INVALID", f"unsupported operation {domain}.{action}"
        )
    try:
        encoded = json.dumps(
            input_value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise WriteOperationError(
            "WRITE_OPERATION_INPUT_INVALID",
            "operation input must be finite canonical JSON",
        ) from exc
    return WriteOperation(
        domain=domain,
        action=action,
        key=normalized,
        input_sha256=hashlib.sha256(encoded).hexdigest(),
    )


def find_write_operation(
    records: Iterable[Mapping[str, Any]],
    operation: WriteOperation | None,
) -> Mapping[str, Any] | None:
    """Return an exact prior canonical event or fail on changed same-key input."""

    if operation is None:
        return None
    for record in records:
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            continue
        raw = payload.get("write_operation")
        if not isinstance(raw, Mapping):
            continue
        if (
            raw.get("schema") != WRITE_OPERATION_SCHEMA
            or raw.get("domain") != operation.domain
            or raw.get("action") != operation.action
            or raw.get("key") != operation.key
        ):
            continue
        if record.get("kind") != _OPERATION_EVENT_KINDS[(operation.domain, operation.action)]:
            raise WriteOperationError(
                "WRITE_OPERATION_CONFLICT",
                f"{operation.domain}.{operation.action}:{operation.key}",
            )
        if raw.get("input_sha256") != operation.input_sha256:
            raise WriteOperationError(
                "WRITE_OPERATION_CONFLICT",
                f"{operation.domain}.{operation.action}:{operation.key}",
            )
        return record
    return None
