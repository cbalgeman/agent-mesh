"""Sealed append-receipt mechanics for external native attribution.

This module deliberately has no ingress mint.  A Workbench ownership lease is
not evidence that the HTTP request passed Workbench authentication, and a
configured integration handshake is not evidence that its caller is the
configured integration.  This milestone exposes no supported production mint;
connecting a reviewed handler-local issuer requires an explicit source change.
Python module privacy is not authentication against same-UID code.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.lock import is_active_lock_handle


EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_UNAVAILABLE = (
    "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_UNAVAILABLE"
)
EXTERNAL_NATIVE_ATTRIBUTION_RECEIPT_INVALID = (
    "EXTERNAL_NATIVE_ATTRIBUTION_RECEIPT_INVALID"
)
_RECEIPT_LIMIT = 64


class ExternalNativeAttributionAuthorityError(ValueError):
    """Closed failure raised by the disabled attribution authority seam."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class ExternalNativeAttributionAppendReceipt:
    """Opaque, process-local, one-use authority for one exact event append."""

    token: str = field(repr=False)


@dataclass(frozen=True)
class _AppendReceiptState:
    pid: int
    thread_id: int
    lock_handle: Any
    lock_dir: str
    events_path: str
    db_path: str
    store_id: str
    config_sha256: str
    projection_version: str
    schema_sha256: str
    source_log_sha256: str
    last_event_seq: int
    tail_event_hash: str
    table_hashes: tuple[tuple[str, str], ...]
    operation_key: str
    event_sha256: str


class _AppendReceiptRegistry:
    """Bounded receipt registry gated by an issuer-owned object identity."""

    def __init__(self, authority_seal: object, *, limit: int = _RECEIPT_LIMIT) -> None:
        if limit < 1:
            raise ValueError("receipt registry limit must be positive")
        self._authority_seal = authority_seal
        self._limit = limit
        self._states: dict[str, _AppendReceiptState] = {}
        self._lock = threading.Lock()

    def prepare(
        self,
        authority_seal: object,
        *,
        lock_handle: Any,
        lock_dir: str | Path,
        events_path: str | Path,
        db_path: str | Path,
        store_id: str,
        config_sha256: str,
        projection_version: str,
        schema_sha256: str,
        source_log_sha256: str,
        last_event_seq: int,
        tail_event_hash: str,
        table_hashes: Mapping[str, str],
        operation_key: str,
        event: Any,
    ) -> ExternalNativeAttributionAppendReceipt:
        if authority_seal is not self._authority_seal:
            raise ExternalNativeAttributionAuthorityError(
                EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_UNAVAILABLE,
                "external native-attribution ingress authority is unavailable",
            )
        resolved_events_path = Path(events_path).resolve()
        expected_lock_dir = resolved_events_path.parent / ".mail-lock"
        if (
            Path(lock_dir).resolve() != expected_lock_dir
            or lock_handle is None
            or not is_active_lock_handle(lock_handle, expected_lock_dir)
            or _event_operation_key(event) != operation_key
        ):
            raise ExternalNativeAttributionAuthorityError(
                EXTERNAL_NATIVE_ATTRIBUTION_RECEIPT_INVALID,
                "external native-attribution append receipt preparation is invalid",
            )
        state = _AppendReceiptState(
            pid=os.getpid(),
            thread_id=threading.get_ident(),
            lock_handle=lock_handle,
            lock_dir=str(expected_lock_dir),
            events_path=str(resolved_events_path),
            db_path=str(Path(db_path).resolve()),
            store_id=_closed_text(store_id),
            config_sha256=_sha256(config_sha256),
            projection_version=_closed_text(projection_version),
            schema_sha256=_sha256(schema_sha256),
            source_log_sha256=_sha256(source_log_sha256),
            last_event_seq=_nonnegative_int(last_event_seq),
            tail_event_hash=_sha256(tail_event_hash),
            table_hashes=_canonical_table_hashes(table_hashes),
            operation_key=_closed_text(operation_key),
            event_sha256=external_native_attribution_event_sha256(event),
        )
        token = secrets.token_urlsafe(32)
        with self._lock:
            if len(self._states) >= self._limit:
                raise ExternalNativeAttributionAuthorityError(
                    EXTERNAL_NATIVE_ATTRIBUTION_RECEIPT_INVALID,
                    "external native-attribution append receipt capacity is exhausted",
                )
            while token in self._states:  # pragma: no cover - cryptographic collision guard
                token = secrets.token_urlsafe(32)
            self._states[token] = state
        return ExternalNativeAttributionAppendReceipt(token=token)

    def discard(self, receipt: ExternalNativeAttributionAppendReceipt | None) -> None:
        if not isinstance(receipt, ExternalNativeAttributionAppendReceipt):
            return
        with self._lock:
            self._states.pop(receipt.token, None)

    def consume(
        self,
        receipt: ExternalNativeAttributionAppendReceipt | None,
        *,
        lock_handle: Any,
        lock_dir: str | Path,
        events_path: str | Path,
        db_path: str | Path,
        store_id: str,
        config_sha256: str,
        projection_version: str,
        schema_sha256: str,
        source_log_sha256: str,
        last_event_seq: int,
        tail_event_hash: str,
        table_hashes: Mapping[str, str],
        operation_key: str,
        event: Any,
    ) -> bool:
        if not isinstance(receipt, ExternalNativeAttributionAppendReceipt):
            return False
        with self._lock:
            state = self._states.pop(receipt.token, None)
        if state is None:
            return False
        try:
            expected_lock_dir = Path(lock_dir).resolve()
            return (
                state.pid == os.getpid()
                and state.thread_id == threading.get_ident()
                and state.lock_handle is lock_handle
                and lock_handle is not None
                and is_active_lock_handle(lock_handle, expected_lock_dir)
                and state.lock_dir == str(expected_lock_dir)
                and state.events_path == str(Path(events_path).resolve())
                and state.db_path == str(Path(db_path).resolve())
                and state.store_id == store_id
                and state.config_sha256 == config_sha256
                and state.projection_version == projection_version
                and state.schema_sha256 == schema_sha256
                and state.source_log_sha256 == source_log_sha256
                and state.last_event_seq == last_event_seq
                and state.tail_event_hash == tail_event_hash
                and state.table_hashes == _canonical_table_hashes(table_hashes)
                and state.operation_key == operation_key
                and _event_operation_key(event) == operation_key
                and secrets.compare_digest(
                    state.event_sha256,
                    external_native_attribution_event_sha256(event),
                )
            )
        except (OSError, TypeError, ValueError):
            return False

    def size(self) -> int:
        with self._lock:
            return len(self._states)


# No supported production mint exists in this reader-first milestone.  The
# registry necessarily retains its private seal; Python privacy is not a
# cryptographic or same-UID security boundary.
_APPEND_RECEIPTS = _AppendReceiptRegistry(object())


def _prepare_external_native_attribution_append_receipt(
    **prepared: Any,
) -> ExternalNativeAttributionAppendReceipt:
    """Prepare a receipt for the private, source-disabled backend.

    This is an internal trusted-code port, not an ingress authority.  The
    backend may call it only after consuming a handler-owned one-use ingress
    capability.  The public writer cannot reach this function while disabled.
    """

    return _APPEND_RECEIPTS.prepare(_APPEND_RECEIPTS._authority_seal, **prepared)


def consume_external_native_attribution_append_receipt(
    receipt: ExternalNativeAttributionAppendReceipt | None,
    **current: Any,
) -> bool:
    """Consume one exact append receipt; absence and every mismatch fail closed."""

    return _APPEND_RECEIPTS.consume(receipt, **current)


def discard_external_native_attribution_append_receipt(
    receipt: ExternalNativeAttributionAppendReceipt | None,
) -> None:
    """Discard an unused append receipt without exposing its opaque token."""

    _APPEND_RECEIPTS.discard(receipt)


def external_native_attribution_ingress_unavailable() -> None:
    """Refuse until authenticated Workbench or trusted-integration ingress is wired."""

    raise ExternalNativeAttributionAuthorityError(
        EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_UNAVAILABLE,
        "external native-attribution ingress authority is unavailable",
    )


def external_native_attribution_event_sha256(event: Any) -> str:
    """Bind every event field fixed before canonical sequence/hash assignment."""

    material = {
        "schema": "agent-mesh.external-native-attribution-append-event.v1",
        "schema_version": getattr(event, "schema_version", None),
        "event_id": getattr(event, "event_id", None),
        "occurred_utc": getattr(event, "occurred_utc", None),
        "actor": getattr(event, "actor", None),
        "actor_instance_id": getattr(event, "actor_instance_id", None),
        "kind": getattr(event, "kind", None),
        "entity_id": getattr(event, "entity_id", None),
        "thread_id": getattr(event, "thread_id", None),
        "payload": getattr(event, "payload", None),
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def _event_operation_key(event: Any) -> str:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return ""
    value = payload.get("operation_key")
    return value if isinstance(value, str) else ""


def _canonical_table_hashes(value: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, Mapping):
        raise ValueError("table hashes must be a mapping")
    return tuple(sorted((_closed_text(name), _sha256(digest)) for name, digest in value.items()))


def _closed_text(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 512:
        raise ValueError("bounded text required")
    return value


def _sha256(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ValueError("sha256 required")
    return value


def _nonnegative_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("nonnegative integer required")
    return value
