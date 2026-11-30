"""Source-disabled durable writer backend for external native attribution."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from agent_mesh.core.events import Event, generate_event_id, read_tail_line, utc_now
from agent_mesh.core.external_native_attribution import (
    AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION,
    EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA,
    ExternalNativeAttributionError,
    ExternalNativeAttributionProjection,
    ExternalNativeAttributionRevision,
    apply_external_native_attribution_event,
    external_native_attribution_writer_stop,
    validate_external_native_attribution_event,
    validate_external_native_attribution_references,
)
from agent_mesh.core.external_native_attribution_authority import (
    ExternalNativeAttributionAppendReceipt,
    _prepare_external_native_attribution_append_receipt,
    discard_external_native_attribution_append_receipt,
)
from agent_mesh.core.hashing import canonical_json
from agent_mesh.core.lock import acquire
from agent_mesh.core.recovery import recover
from agent_mesh.config import load_config
from agent_mesh.store.rebuild import PROJECTION_VERSION, file_sha256, rebuild_all
from agent_mesh.store.sqlite import connect

_CHALLENGE_SCHEMA = "agent-mesh.external-native-attribution-ingress-challenge.v1"
_REQUEST_SCHEMA = "agent-mesh.external-native-attribution-write-request.v1"
_PLACEHOLDER_DIGEST = "0" * 64


@dataclass(frozen=True)
class ExternalNativeAttributionWriteRequest:
    """Deep-detached closed request without caller-supplied authority fields."""

    kind: str
    binding_id: str
    operation_key: str
    actor: str
    payload: Mapping[str, Any]


@dataclass(frozen=True)
class ExternalNativeAttributionIngressChallenge:
    schema: str
    pid: int
    thread_id: int
    store_id: str
    kind: str
    binding_id: str
    operation_key: str
    actor: str
    actor_instance_id: None
    source_kind: str
    request_sha256: str


@dataclass(frozen=True)
class _ExternalNativeAttributionIngressAuthorization:
    kind: str
    actor: str
    actor_instance_id: None
    source_kind: str
    authority_evidence: Mapping[str, Any]


@dataclass(frozen=True)
class ExternalNativeAttributionWriteResult:
    event_id: str
    event_seq: int
    binding_id: str
    binding_revision_sha256: str
    operation_key: str
    replayed: bool


@dataclass(frozen=True)
class _TransactionSnapshot:
    conn: sqlite3.Connection
    source_log_sha256: str
    last_event_seq: int
    tail_event_hash: str
    table_hashes: Mapping[str, str]
    schema_sha256: str
    config_sha256: str


IngressConsumer = Callable[
    [ExternalNativeAttributionIngressChallenge],
    _ExternalNativeAttributionIngressAuthorization,
]
AppendPort = Callable[[Event, ExternalNativeAttributionAppendReceipt, Any], Any]
SnapshotPort = Callable[[Any], _TransactionSnapshot]
ConfigPort = Callable[[Any], Any]


def normalize_write_request(
    request: ExternalNativeAttributionWriteRequest,
) -> ExternalNativeAttributionWriteRequest:
    """Return the same closed, deep-detached request used by Handler and backend."""

    fields = {
        "external_native_attribution_bound": {"binding"},
        "external_native_attribution_corrected": {
            "binding",
            "supersedes_revision_sha256",
            "reason_code",
        },
        "external_native_attribution_retired": {
            "expected_revision_sha256",
            "reason_code",
        },
    }
    kind = request.kind
    binding_id = request.binding_id
    operation_key = request.operation_key
    actor = request.actor
    payload = request.payload
    expected = fields.get(kind)
    if expected is None or not isinstance(payload, Mapping) or set(payload) != expected:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_WRITE_REQUEST_INVALID",
            "write request does not use the closed semantic field set",
        )
    candidate = {
        "schema": EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA,
        "mail_schema_version": AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION,
        "operation_key": operation_key,
        "authority_evidence": {
            "kind": "authenticated_workbench",
            "actor": actor,
            "workbench_authority_revision": _PLACEHOLDER_DIGEST,
            "authenticated_session_revision": _PLACEHOLDER_DIGEST,
        },
        **dict(payload),
    }
    revision_field = (
        "retirement_revision_sha256"
        if kind == "external_native_attribution_retired"
        else "binding_revision_sha256"
    )
    candidate[revision_field] = ""
    normalized = validate_external_native_attribution_event(
        kind, candidate, binding_id=binding_id
    )
    if normalized is None:  # pragma: no cover
        raise AssertionError("closed external attribution kind disappeared")
    detached = {key: normalized[key] for key in expected}
    return ExternalNativeAttributionWriteRequest(
        kind=kind,
        binding_id=binding_id,
        operation_key=str(normalized["operation_key"]),
        actor=str(normalized["authority_evidence"]["actor"]),
        payload=json.loads(canonical_json(detached)),
    )


def request_sha256(
    request: ExternalNativeAttributionWriteRequest,
) -> str:
    material = {
        "schema": _REQUEST_SCHEMA,
        "kind": request.kind,
        "binding_id": request.binding_id,
        "operation_key": request.operation_key,
        "actor": request.actor,
        "payload": request.payload,
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def append_external_native_attribution(
    config: Any,
    *,
    ingress: object,
    kind: str,
    binding_id: str,
    payload: Mapping[str, Any],
) -> ExternalNativeAttributionWriteResult:
    """Remain stopped before inspecting caller data or touching filesystem state."""

    _ = (config, ingress, kind, binding_id, payload)
    external_native_attribution_writer_stop()
    raise AssertionError("unreachable")  # pragma: no cover


def _run_external_native_attribution_transaction(
    config: Any,
    request: ExternalNativeAttributionWriteRequest,
    *,
    consume_ingress: IngressConsumer,
    append_port: AppendPort,
    snapshot_port: SnapshotPort | None = None,
    config_port: ConfigPort | None = None,
) -> ExternalNativeAttributionWriteResult:
    """Run one private transaction after a handler has admitted the request."""

    lock_handle = acquire(config.agent_dir / ".mail-lock")
    snapshot: _TransactionSnapshot | None = None
    receipt: ExternalNativeAttributionAppendReceipt | None = None
    release_seq: int | None = None
    try:
        config = (config_port or _reload_exact_config)(config)
        if config.events_path.resolve().parent != config.agent_dir.resolve():
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_STORE_INVALID",
                "canonical event path must be directly owned by the agent directory",
            )
        snapshot = (snapshot_port or _load_transaction_snapshot)(config)
        request = normalize_write_request(request)
        semantic_request = request.payload
        # This backend currently admits only authenticated Workbench operations.
        # The operation-authoring source is independent of the target binding's
        # historical source, so a human may correct or retire an integration binding.
        source_kind = "manual_workbench"
        challenge = ExternalNativeAttributionIngressChallenge(
            schema=_CHALLENGE_SCHEMA,
            pid=os.getpid(),
            thread_id=threading.get_ident(),
            store_id=str(config.store_id),
            kind=request.kind,
            binding_id=request.binding_id,
            operation_key=request.operation_key,
            actor=request.actor,
            actor_instance_id=None,
            source_kind=source_kind,
            request_sha256=request_sha256(request),
        )
        authorization = consume_ingress(challenge)
        _validate_ingress_authorization(authorization, challenge)
        normalized_payload = _normalized_event_payload(
            request, semantic_request, authorization.authority_evidence
        )
        semantic_sha256 = _semantic_request_sha256(
            request=request,
            normalized_payload=normalized_payload,
            store_id=str(config.store_id),
            source_kind=source_kind,
        )
        retry = _existing_operation_result(
            snapshot.conn,
            request=request,
            candidate_semantic_sha256=semantic_sha256,
            candidate_source_kind=source_kind,
            store_id=str(config.store_id),
        )
        if retry is not None:
            release_seq = snapshot.last_event_seq
            return retry
        binding = normalized_payload.get("binding")
        if binding is not None:
            validate_external_native_attribution_references(
                snapshot.conn, binding, receiving_store_id=str(config.store_id)
            )
        projection = _load_candidate_projection(
            snapshot.conn,
            binding_id=request.binding_id,
            candidate_binding=binding,
        )
        event = Event(
            event_id=generate_event_id(),
            occurred_utc=utc_now(),
            actor=request.actor,
            actor_instance_id="",
            kind=request.kind,
            entity_id=request.binding_id,
            thread_id=request.binding_id,
            payload=normalized_payload,
        )
        revision = apply_external_native_attribution_event(
            projection,
            kind=event.kind,
            binding_id=event.entity_id,
            payload=event.payload,
            event_id=event.event_id,
        )
        receipt = _prepare_external_native_attribution_append_receipt(
            lock_handle=lock_handle,
            lock_dir=config.agent_dir / ".mail-lock",
            events_path=config.events_path,
            db_path=config.db_path,
            store_id=str(config.store_id),
            config_sha256=snapshot.config_sha256,
            projection_version=PROJECTION_VERSION,
            schema_sha256=snapshot.schema_sha256,
            source_log_sha256=snapshot.source_log_sha256,
            last_event_seq=snapshot.last_event_seq,
            tail_event_hash=snapshot.tail_event_hash,
            table_hashes=snapshot.table_hashes,
            operation_key=request.operation_key,
            event=event,
        )
        appended = append_port(event, receipt, lock_handle)
        event_seq = getattr(getattr(appended, "event", None), "event_seq", None)
        if isinstance(event_seq, bool) or not isinstance(event_seq, int) or event_seq < 1:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_APPEND_RESULT_INVALID",
                "append port did not return a durable event sequence",
            )
        receipt = None
        release_seq = event_seq
        return ExternalNativeAttributionWriteResult(
            event_id=event.event_id,
            event_seq=event_seq,
            binding_id=request.binding_id,
            binding_revision_sha256=revision.revision_sha256,
            operation_key=request.operation_key,
            replayed=False,
        )
    finally:
        discard_external_native_attribution_append_receipt(receipt)
        if snapshot is not None:
            snapshot.conn.close()
        lock_handle.release(last_event_seq=release_seq)


def _load_transaction_snapshot(config: Any) -> _TransactionSnapshot:
    recover(config.events_path, config.agent_dir)
    rebuilt = rebuild_all(config)
    conn = connect(config.db_path)
    _tail_line, tail_hash = read_tail_line(config.events_path)
    return _TransactionSnapshot(
        conn=conn,
        source_log_sha256=file_sha256(config.events_path),
        last_event_seq=rebuilt.last_event_seq,
        tail_event_hash=tail_hash,
        table_hashes=rebuilt.table_hashes,
        schema_sha256=rebuilt.schema_sha256,
        config_sha256=hashlib.sha256(repr(config).encode("utf-8")).hexdigest(),
    )


def _reload_exact_config(config: Any) -> Any:
    fresh = load_config(config.project_root)
    names = ("project_root", "store_id", "agent_dir", "events_path", "db_path")
    if any(getattr(fresh, name) != getattr(config, name) for name in names) or (
        fresh.decision_approval_authority_revision
        != config.decision_approval_authority_revision
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_CONFIGURATION_CHANGED",
            "project or human authority configuration changed before admission",
        )
    return fresh


def _validate_ingress_authorization(
    authorization: _ExternalNativeAttributionIngressAuthorization,
    challenge: ExternalNativeAttributionIngressChallenge,
) -> None:
    if (
        not isinstance(authorization, _ExternalNativeAttributionIngressAuthorization)
        or authorization.kind != "authenticated_workbench"
        or authorization.actor != challenge.actor
        or authorization.actor_instance_id is not None
        or authorization.source_kind != challenge.source_kind
        or not isinstance(authorization.authority_evidence, Mapping)
        or authorization.authority_evidence.get("kind") != authorization.kind
        or authorization.authority_evidence.get("actor") != authorization.actor
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_AUTHORITY_INVALID",
            "ingress authorization does not match the exact write challenge",
        )


def _normalized_event_payload(
    request: ExternalNativeAttributionWriteRequest,
    semantic_request: Mapping[str, Any],
    authority_evidence: Mapping[str, Any],
) -> dict[str, Any]:
    candidate = {
        "schema": EXTERNAL_NATIVE_ATTRIBUTION_SCHEMA,
        "mail_schema_version": AUTHENTICATED_WORKBENCH_MAIL_SCHEMA_VERSION,
        "operation_key": request.operation_key,
        "authority_evidence": dict(authority_evidence),
        **dict(semantic_request),
    }
    revision_field = (
        "retirement_revision_sha256"
        if request.kind == "external_native_attribution_retired"
        else "binding_revision_sha256"
    )
    candidate[revision_field] = ""
    normalized = validate_external_native_attribution_event(
        request.kind, candidate, binding_id=request.binding_id
    )
    if normalized is None:  # pragma: no cover
        raise AssertionError("closed external attribution kind disappeared")
    return normalized


def _existing_operation_result(
    conn: sqlite3.Connection,
    *,
    request: ExternalNativeAttributionWriteRequest,
    candidate_semantic_sha256: str,
    candidate_source_kind: str,
    store_id: str,
) -> ExternalNativeAttributionWriteResult | None:
    row = conn.execute(
        "SELECT * FROM external_native_attribution_events WHERE operation_key=?",
        (request.operation_key,),
    ).fetchone()
    if row is None:
        return None
    try:
        existing_payload = json.loads(str(row["payload_json"]))
        normalized = validate_external_native_attribution_event(
            str(row["kind"]), existing_payload, binding_id=str(row["binding_id"])
        )
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT",
            "operation_key has invalid canonical history",
        ) from exc
    if normalized is None:  # pragma: no cover
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT",
            "operation_key belongs to another event domain",
        )
    binding = normalized.get("binding")
    if isinstance(binding, Mapping):
        existing_store_id = str(binding["store_id"])
    else:
        state = _load_binding_projection(
            conn, str(row["binding_id"]), before_seq=int(row["event_seq"])
        )
        history = state.revisions.get(str(row["binding_id"]), ())
        if not history:
            raise ExternalNativeAttributionError(
                "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT",
                "operation_key has incomplete canonical history",
            )
        existing_store_id = str(history[-1].binding["store_id"])
    authority_kind = str(normalized["authority_evidence"]["kind"])
    existing_source_kind = (
        "manual_workbench"
        if authority_kind == "authenticated_workbench"
        else str(binding["source_kind"] if isinstance(binding, Mapping) else history[-1].binding["source_kind"])
    )
    existing_sha256 = _semantic_request_sha256(
        request=ExternalNativeAttributionWriteRequest(
            kind=str(row["kind"]),
            binding_id=str(row["binding_id"]),
            operation_key=str(row["operation_key"]),
            actor=str(row["actor"]),
            payload={},
        ),
        normalized_payload=normalized,
        actor_instance_id=str(row["actor_instance_id"] or "") or None,
        store_id=existing_store_id,
        source_kind=existing_source_kind,
    )
    if (
        existing_store_id != store_id
        or existing_source_kind != candidate_source_kind
        or existing_sha256 != candidate_semantic_sha256
    ):
        raise ExternalNativeAttributionError(
            "EXTERNAL_NATIVE_ATTRIBUTION_OPERATION_CONFLICT",
            "operation_key is already bound to a different semantic request",
        )
    return ExternalNativeAttributionWriteResult(
        event_id=str(row["event_id"]),
        event_seq=int(row["event_seq"]),
        binding_id=str(row["binding_id"]),
        binding_revision_sha256=str(row["binding_revision_sha256"]),
        operation_key=str(row["operation_key"]),
        replayed=True,
    )


def _load_binding_projection(
    conn: sqlite3.Connection,
    binding_id: str,
    *,
    before_seq: int | None = None,
) -> ExternalNativeAttributionProjection:
    state = ExternalNativeAttributionProjection()
    query = "SELECT * FROM external_native_attribution_events WHERE binding_id=?"
    args: list[Any] = [binding_id]
    if before_seq is not None:
        query += " AND event_seq<?"
        args.append(before_seq)
    query += " ORDER BY event_seq"
    for row in conn.execute(query, args):
        apply_external_native_attribution_event(
            state,
            kind=str(row["kind"]),
            binding_id=binding_id,
            payload=json.loads(str(row["payload_json"])),
            event_id=str(row["event_id"]),
            event_seq=int(row["event_seq"]),
        )
    return state


def _load_candidate_projection(
    conn: sqlite3.Connection,
    *,
    binding_id: str,
    candidate_binding: Mapping[str, Any] | None,
) -> ExternalNativeAttributionProjection:
    state = _load_binding_projection(conn, binding_id)
    if candidate_binding is None:
        return state
    native = candidate_binding["native_attribution"]
    clauses = ["(a.thread_ref_digest=? AND a.turn_ref_digest=?)"]
    args: list[Any] = [
        candidate_binding["store_id"],
        candidate_binding["provider_namespace"],
        native["thread_ref_digest"],
        native["turn_ref_digest"],
    ]
    responses = list(native["response_ref_digests"])
    if responses:
        placeholders = ",".join("?" for _ in responses)
        clauses.append(
            "EXISTS (SELECT 1 FROM external_native_attribution_active_responses r "
            "WHERE r.binding_id=a.binding_id AND r.response_ref_digest IN ("
            + placeholders
            + "))"
        )
        args.extend(responses)
    for row in conn.execute(
        "SELECT a.record_json FROM external_native_attribution_active a "
        "WHERE a.store_id=? AND a.provider_namespace=? AND ("
        + " OR ".join(clauses)
        + ")",
        args,
    ):
        revision = ExternalNativeAttributionRevision(**json.loads(str(row["record_json"])))
        state.active[revision.binding_id] = revision
    return state


def _semantic_request_sha256(
    *,
    request: ExternalNativeAttributionWriteRequest,
    normalized_payload: Mapping[str, Any],
    store_id: str,
    source_kind: str,
    actor_instance_id: str | None = None,
) -> str:
    semantic_payload = {
        key: value
        for key, value in normalized_payload.items()
        if key
        not in {
            "authority_evidence",
            "binding_revision_sha256",
            "retirement_revision_sha256",
        }
    }
    material = {
        "schema": "agent-mesh.external-native-attribution-semantic-request.v1",
        "kind": request.kind,
        "binding_id": request.binding_id,
        "payload": semantic_payload,
        "actor": request.actor,
        "actor_instance_id": actor_instance_id,
        "store_id": store_id,
        "source_kind": source_kind,
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


# Backward-compatible private name used by the receipt-mechanics tests.
def _external_native_attribution_semantic_request_sha256_from_normalized(
    *,
    kind: str,
    binding_id: str,
    normalized_payload: Mapping[str, Any],
    actor: str,
    actor_instance_id: str | None,
    store_id: str,
    source_kind: str,
) -> str:
    return _semantic_request_sha256(
        request=ExternalNativeAttributionWriteRequest(
            kind=kind,
            binding_id=binding_id,
            operation_key=str(normalized_payload.get("operation_key") or ""),
            actor=actor,
            payload={},
        ),
        normalized_payload=normalized_payload,
        actor_instance_id=actor_instance_id,
        store_id=store_id,
        source_kind=source_kind,
    )
