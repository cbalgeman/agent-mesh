"""Reconstruct D034 contract input from a fresh verified canonical snapshot.

This read-only seam deliberately does not produce capability evidence or enable
an executor: runtime configuration/probe binding is a separate gate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import time
from typing import Any

from agent_mesh.config import AgentMeshConfig, load_config
from agent_mesh.core.governing_bundle import compose_governing_bundle
from agent_mesh.core.governing_selection import governing_selection, selection_sha256
from agent_mesh.dispatch.governing_execution import (
    DigestObservation,
    FrozenAttempt,
    PreparationRefusal,
    RevalidationEvidence,
)
from agent_mesh.dispatch.governing_authority import (
    mint_capability_revalidation_proof,
    resolve_governing_authority,
)
from agent_mesh.dispatch.governed_entry import GovernedEntryDenied
from agent_mesh.dispatch.governing_context import verified_child_instance_handle
from agent_mesh.dispatch.governing_prompt import GoverningPromptError, render_governing_prompt
from agent_mesh.dispatch.profiles import preflight_runtime_profile
from agent_mesh.dispatch.runtime_registry import RuntimeDriverContext, runtime_registry_for_profile
from agent_mesh.store.read_model import open_read_model
from agent_mesh.message_packet import public_message_sender


@dataclass(frozen=True)
class VerifiedContractInput:
    """Contract evidence only; never capability, claim or provider receipt."""

    event_seq: int
    source_log_sha256: str
    selection_sha256: str
    host_prompt_sha256: str
    host_prompt_bytes: int
    files: tuple[DigestObservation, ...]
    request_inputs: tuple[DigestObservation, ...]
    prompt: str = field(repr=False)


def _utc_now() -> datetime:
    """Return the claim host's current time; tests replace the function, not authority data."""

    return datetime.now(timezone.utc)


def _canonical_location(config: AgentMeshConfig) -> tuple[str, ...]:
    """Return every filesystem identity used by canonical replay/reconstruction."""

    return (
        config.store_id,
        config.project_key,
        str(config.project_root.resolve()),
        str(config.agent_dir.resolve()),
        str(config.config_path.resolve()),
        str(config.events_path.resolve()),
        str(config.db_path.resolve()),
        str(config.bodies_dir.resolve()),
        str(config.views_dir.resolve()),
        str(config.archive_dir.resolve()),
    )


class CanonicalGoverningRevalidator:
    """Compose fresh authority, host preflight, and canonical input evidence.

    The constructor accepts only canonical objects produced by the concrete
    reader.  Callers cannot supply a timeout, receipt, authority projection, or
    identity assertion.  The one-use capability proof is minted from the real
    host-preflight result once per preparation round.
    """

    def __init__(self, store, context, attempt: FrozenAttempt) -> None:
        from agent_mesh.dispatch.governing_context import CanonicalExecutionContext
        from agent_mesh.dispatch.governing_store import CanonicalGoverningStore

        if type(store) is not CanonicalGoverningStore:
            raise TypeError("a canonical governing store is required")
        if type(context) is not CanonicalExecutionContext:
            raise TypeError("a canonical execution context is required")
        if not isinstance(attempt, FrozenAttempt):
            raise TypeError("a frozen attempt is required")
        if (
            context.store_id != store.config.store_id
            or context.run_id != attempt.run_id
            or context.store_id != attempt.store_id
        ):
            raise PreparationRefusal("reconstruction_mismatch")
        self._store = store
        self._context = context
        self._attempt = attempt
        self._round = 0
        self._round_runtime = None

    def _fresh_profile_and_authority(self):
        """Reload current config and prove equality with frozen authority."""

        try:
            config = load_config(self._store.config.project_root)
            if (
                config.store_id != self._attempt.store_id
                or _canonical_location(config) != _canonical_location(self._store.config)
            ):
                raise PreparationRefusal("reconstruction_mismatch")
            profile = config.runtime_profiles.get(self._context.profile_name)
            if profile is None:
                raise PreparationRefusal("capability_denied")
            resolve_governing_authority(
                config.project_root,
                self._context.profile_name,
                frozen_authority=self._context.adapter_authority,
            )
            return config, profile
        except (PreparationRefusal, GovernedEntryDenied):
            raise
        except Exception as exc:
            raise PreparationRefusal("capability_denied") from exc

    def reconstruct_for_preparation(
        self, attempt: FrozenAttempt
    ) -> VerifiedContractInput:
        """Rebuild preparation bytes only after fresh canonical-location binding."""

        if attempt != self._attempt:
            raise PreparationRefusal("reconstruction_mismatch")
        config, _profile = self._fresh_profile_and_authority()
        return self._reconstruct(config, attempt)

    def _reconstruct(
        self, config: AgentMeshConfig, attempt: FrozenAttempt
    ) -> VerifiedContractInput:
        """Preserve the concrete store's bounded canonical-read contract."""

        return reconstruct_governing_input(
            config,
            attempt,
            max_log_bytes=self._store.max_bytes,
            max_events=self._store.max_events,
            read_timeout_seconds=min(self._store.read_timeout_seconds, 15),
        )

    def _evidence(
        self,
        contract: VerifiedContractInput,
        *,
        capability_proof=None,
        capability_expires_utc=None,
    ) -> RevalidationEvidence:
        return RevalidationEvidence(
            snapshot_event_seq=contract.event_seq,
            selection_sha256=contract.selection_sha256,
            capability_expires_utc=(
                self._attempt.capability_expires_utc
                if capability_expires_utc is None
                else capability_expires_utc
            ),
            driver_authority_sha256=self._attempt.driver_authority_sha256,
            implementation_identity_sha256=self._attempt.implementation_identity_sha256,
            runtime_profile_digest=self._attempt.runtime_profile_digest,
            files=contract.files,
            request_inputs=contract.request_inputs,
            capability_proof=capability_proof,
        )

    def revalidate(self, attempt: FrozenAttempt) -> RevalidationEvidence:
        if attempt != self._attempt:
            raise PreparationRefusal("reconstruction_mismatch")
        self._round += 1
        if self._round > 3:
            raise PreparationRefusal("contention")
        config, profile = self._fresh_profile_and_authority()
        contract = self._reconstruct(config, attempt)
        try:
            preflight = preflight_runtime_profile(profile, project_root=config.project_root)
            if not isinstance(preflight.valid_until_utc, str) or not preflight.valid_until_utc.endswith(
                "Z"
            ):
                raise PreparationRefusal("capability_denied")
            fresh_expiry = datetime.fromisoformat(
                preflight.valid_until_utc[:-1] + "+00:00"
            ).astimezone(timezone.utc)
            proof = mint_capability_revalidation_proof(
                attempt,
                preflight,
                round_number=self._round,
                checked_utc=_utc_now(),
            )
            fresh_expiry = min(attempt.capability_expires_utc, fresh_expiry)
            self._round_runtime = (self._round, config, profile, preflight)
        except PreparationRefusal:
            raise
        except Exception as exc:
            raise PreparationRefusal("capability_denied") from exc
        return self._evidence(
            contract,
            capability_proof=proof,
            capability_expires_utc=fresh_expiry,
        )

    def consume_runtime_adapter(self, attempt: FrozenAttempt):
        """Build the exact preflighted adapter once, after a fresh authority check."""

        if attempt != self._attempt or self._round_runtime is None:
            raise PreparationRefusal("capability_denied")
        round_number, config, profile, preflight = self._round_runtime
        self._round_runtime = None
        if round_number != self._round or preflight.binary_path is None:
            raise PreparationRefusal("capability_denied")
        fresh_config, fresh_profile = self._fresh_profile_and_authority()
        if fresh_profile != profile or _canonical_location(fresh_config) != _canonical_location(config):
            raise PreparationRefusal("capability_denied")
        try:
            driver = runtime_registry_for_profile(
                profile, project_root=config.project_root
            ).resolve(profile)
            adapter = driver.factory(
                profile,
                binary_path=preflight.binary_path,
                context=RuntimeDriverContext(
                    events_path=config.events_path,
                    project_scope=config.store_id,
                    observed_version=preflight.observed_version,
                ),
            )
        except Exception as exc:
            raise PreparationRefusal("capability_denied") from exc
        return adapter, config.project_root

    def recheck_under_lock(self, attempt: FrozenAttempt) -> RevalidationEvidence:
        if attempt != self._attempt:
            raise PreparationRefusal("reconstruction_mismatch")
        self._store.assert_lock_held()
        config, _profile = self._fresh_profile_and_authority()
        contract = self._reconstruct(config, attempt)
        self._store.assert_lock_held()
        return self._evidence(contract)


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _one(records, *, kind: str, key: str, value: str) -> dict[str, Any]:
    rows = [r for r in records if r["kind"] == kind and r.get(key) == value]
    if len(rows) != 1:
        raise PreparationRefusal("reconstruction_mismatch")
    return rows[0]


def _message(conn, identifier: str, *, thread_id: str) -> dict[str, str]:
    row = conn.execute("SELECT * FROM messages WHERE id=?", (identifier,)).fetchone()
    if row is None or row["thread_id"] != thread_id:
        raise PreparationRefusal("request_changed")
    meta = json.loads(row["meta_json"] or "{}")
    body = meta.get("body")
    if not isinstance(body, str) or row["body_fidelity"] in {"missing", "metadata_only"}:
        raise PreparationRefusal("request_changed")
    if _hash(body) != row["body_sha"] or len(body.encode("utf-8")) != row["body_bytes"]:
        raise PreparationRefusal("request_changed")
    return {
        "id": identifier,
        "kind": row["kind"],
        "sender": public_message_sender(conn, row["sender"], row["sender_instance_id"] or ""),
        "label": row["title"] or row["summary"] or "",
        "body": body,
    }


def reconstruct_governing_input(
    config: AgentMeshConfig,
    attempt: FrozenAttempt,
    *,
    max_log_bytes: int = 64 * 1024 * 1024,
    max_events: int = 100_000,
    read_timeout_seconds: float = 15,
) -> VerifiedContractInput:
    """Recompose selection and render exact frozen input without trusting SQLite.

    Caller must hold the canonical lock when using this for the final locked
    recheck. The result is a snapshot, not an authorization to submit. No raw
    prompt/document/request content is persisted or included in exception text.
    """
    if config.store_id != attempt.store_id:
        raise PreparationRefusal("reconstruction_mismatch")
    if (
        type(max_log_bytes) is not int
        or not 0 < max_log_bytes <= 64 * 1024 * 1024
        or type(max_events) is not int
        or not 0 < max_events <= 100_000
        or isinstance(read_timeout_seconds, bool)
        or not isinstance(read_timeout_seconds, (int, float))
        or not 0 < read_timeout_seconds <= 15
    ):
        raise ValueError("invalid bounded canonical read limits")
    try:
        with open_read_model(
            config,
            max_bytes=max_log_bytes,
            max_events=max_events,
            deadline_monotonic=time.monotonic() + read_timeout_seconds,
        ) as snapshot:
            policy_record = _one(
                snapshot.records,
                kind="dispatch_policy_frozen",
                key="event_id",
                value=attempt.policy_event_id,
            )
            planned_record = _one(
                snapshot.records,
                kind="dispatch_run_planned",
                key="event_id",
                value=attempt.planned_event_id,
            )
            run_records = [
                r for r in snapshot.records if r.get("payload", {}).get("run_id") == attempt.run_id
            ]
            binding = _one(
                run_records,
                kind="agent_instance_launch_bound",
                key="entity_id",
                value=attempt.child_instance_id,
            )
            lease = _one(
                run_records, kind="dispatch_lease_acquired", key="entity_id", value=attempt.lease_id
            )
            current = FrozenAttempt.from_verified_records(
                policy_record=policy_record,
                planned_record=planned_record,
                binding_record=binding,
                lease_record=lease,
                child_instance_handle=verified_child_instance_handle(
                    snapshot.records, str(binding["entity_id"])
                ),
            )
            if current != attempt:
                raise PreparationRefusal("reconstruction_mismatch")
            policy = policy_record["payload"]
            host = planned_record["payload"]["governing_host"]
            selection = policy["governing_scope"]["selection"]
            inputs = selection["inputs"]
            bundle = compose_governing_bundle(
                config,
                snapshot,
                inputs["task_paths"],
                message_ref=inputs["message"],
                review_subject=tuple(inputs["review_subject"])
                if inputs["review_subject"]
                else None,
                include_text=True,
            )
            if not bundle["complete"]:
                code = "over_limit" if bundle["state"] == "over_limit" else "unavailable"
                raise PreparationRefusal(
                    code, resource="selection" if code == "over_limit" else None
                )
            fresh_selection = governing_selection(bundle)
            if (
                fresh_selection != selection
                or selection_sha256(fresh_selection) != attempt.selection_sha256
            ):
                raise PreparationRefusal("reconstruction_mismatch")
            text_by_identity = {
                (e["role"], e["decision_id"], e["revision_sha256"], e["path"], e["sha256"]): e.get(
                    "text"
                )
                for e in bundle["entries"]
            }
            documents = [
                text_by_identity[
                    (e["role"], e["decision_id"], e["revision_sha256"], e["path"], e["sha256"])
                ]
                for e in selection["entries"]
            ]
            rendering = host["rendering_inputs"]
            expected_request = rendering["request"]
            request = _message(
                snapshot.conn, expected_request["id"], thread_id=expected_request["thread_id"]
            )
            if request["kind"] != "request":
                raise PreparationRefusal("request_changed")
            observations = [
                DigestObservation(
                    f"request:{request['id']}:title",
                    expected_request["title_sha256"],
                    _hash(request["label"]),
                ),
                DigestObservation(
                    f"request:{request['id']}:body",
                    expected_request["body_sha256"],
                    _hash(request["body"]),
                ),
            ]
            continuation = None
            if rendering["continuation"] is not None:
                frozen = rendering["continuation"]
                response = _message(
                    snapshot.conn, frozen["response_id"], thread_id=expected_request["thread_id"]
                )
                if response["kind"] != "response":
                    raise PreparationRefusal("request_changed")
                messages = []
                for expected in frozen["messages"]:
                    message = _message(
                        snapshot.conn, expected["id"], thread_id=expected_request["thread_id"]
                    )
                    messages.append(message)
                    for field_name, digest_name in (
                        ("label", "label_sha256"),
                        ("body", "body_sha256"),
                    ):
                        observations.append(
                            DigestObservation(
                                f"message:{message['id']}:{field_name}",
                                expected[digest_name],
                                _hash(message[field_name]),
                            )
                        )
                continuation = {
                    "response_id": frozen["response_id"],
                    "messages": messages,
                    "truncated": frozen["truncated"],
                }
            if any(o.expected_sha256 != o.observed_sha256 for o in observations):
                raise PreparationRefusal("request_changed")
            prompt = render_governing_prompt(
                rendering_inputs=rendering,
                request_title=request["label"],
                request_body=request["body"],
                continuation_messages=continuation,
                governing_documents=documents,
            )
            if (
                prompt.host_prompt_sha256 != attempt.host_prompt_sha256
                or prompt.host_prompt_bytes != attempt.host_prompt_bytes
                or prompt.host_prompt_bytes > attempt.host_prompt_budget
            ):
                raise PreparationRefusal("reconstruction_mismatch")
            files = tuple(
                sorted(
                    (
                        DigestObservation(e["path"], e["text_sha256"], _hash(text))
                        for e, text in zip(selection["entries"], documents, strict=True)
                        if "text_sha256" in e
                    ),
                    key=lambda item: (item.key, item.expected_sha256),
                )
            )
            return VerifiedContractInput(
                snapshot.event_seq,
                snapshot.source_log_sha256,
                attempt.selection_sha256,
                prompt.host_prompt_sha256,
                prompt.host_prompt_bytes,
                files,
                tuple(sorted(observations, key=lambda item: item.key)),
                prompt.prompt,
            )
    except PreparationRefusal:
        raise
    except GoverningPromptError:
        raise PreparationRefusal("reconstruction_mismatch") from None
    except Exception:
        raise PreparationRefusal("unavailable") from None


def reconstruct_governing_input_under_lock(store, attempt: FrozenAttempt) -> VerifiedContractInput:
    """Use the concrete store's thread-bound canonical lock for final input reads."""
    from agent_mesh.dispatch.governing_store import CanonicalGoverningStore

    if not isinstance(store, CanonicalGoverningStore):
        raise TypeError("a canonical governing store is required")
    store.assert_lock_held()
    result = reconstruct_governing_input(
        store.config,
        attempt,
        max_log_bytes=store.max_bytes,
        max_events=store.max_events,
        read_timeout_seconds=min(store.read_timeout_seconds, 15),
    )
    store.assert_lock_held()
    return result
