"""Authenticated human-preview adapter for private product feedback.

Construction is the activation boundary: callers must explicitly supply the
private draft store, trusted destination, and server-owned human actor. This
module performs no delivery, network access, or canonical writes.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import re
import secrets
import threading
import time
from typing import Any, Callable

from .payload import FeedbackError
from .payload import SCHEMA, encode_payload
from .store import CONSENT_TTL, Destination, DraftStore, StatusCredentials


REVIEW_PATH = "/api/product-feedback/review"
CONFIRM_PATH = "/api/product-feedback/confirm"
SUBMIT_PATH = "/api/product-feedback/submit"
REVOKE_PATH = "/api/product-feedback/revoke"
DELETE_PATH = "/api/product-feedback/delete"
LIST_PATH = "/api/product-feedback/list"
PREPARE_PATH = "/api/product-feedback/prepare"
UPDATE_PATH = "/api/product-feedback/update"
SEND_PATH = "/api/product-feedback/send"
REMOVE_PATH = "/api/product-feedback/remove"
ROUTES = frozenset(
    {
        REVIEW_PATH, CONFIRM_PATH, SUBMIT_PATH, REVOKE_PATH, DELETE_PATH,
        LIST_PATH, PREPARE_PATH, UPDATE_PATH, SEND_PATH, REMOVE_PATH,
    }
)
MAX_REQUEST_BYTES = 20 * 1024

PRIVACY_NOTICE = (
    "Send this report privately to Agent Mesh maintainers through our feedback service "
    "and GitHub. No GitHub account is needed. Your text may identify you; remove anything "
    "you do not want to share. This will not create a public issue. The relay host receives "
    "network metadata and GitHub receives the relay request and report content. This is not "
    "a guarantee of anonymity."
)
RETENTION_NOTICE = (
    "Local unsent drafts expire after 7 days and local sent records within 90 days of "
    "the first local send attempt. Relay reports and private GitHub issues have a deletion "
    "deadline of 90 days after relay acceptance. If deletion cannot be confirmed by that "
    "deadline, new intake stops, the operator is alerted, and bounded non-content cleanup "
    "evidence is retained until resolution; complete erasure is not claimed. Backups we "
    "control expire no later than 30 days after primary deletion; that is not a promise "
    "for GitHub-controlled backups, legal retention, notifications, or third-party copies. "
    "Transient identifying abuse-rate-limit state expires within 1 hour. Losing this "
    "machine's private status capability makes account-free removal authorization "
    "unrecoverable."
)

_DRAFT_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_CHALLENGE_RE = re.compile(r"[0-9a-f]{64}\Z")
_MAX_CHALLENGES = 1000


def _clock(value: float | None) -> float:
    value = time.time() if value is None else value
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise FeedbackError("invalid_time")
    return float(value)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FeedbackError("duplicate_request_field")
        result[key] = value
    return result


def parse_request(raw: bytes, path: str) -> dict[str, Any]:
    """Parse one closed, bounded Workbench adapter request."""
    if type(raw) is not bytes:
        raise FeedbackError("invalid_request_body")
    if len(raw) > MAX_REQUEST_BYTES:
        raise FeedbackError("request_too_large")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except FeedbackError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise FeedbackError("invalid_request_json") from None
    expected = (
        set()
        if path == LIST_PATH
        else {"draft_id", "preview_challenge"}
        if path in {CONFIRM_PATH, SEND_PATH}
        else {"draft_id"}
        if path in {REVIEW_PATH, SUBMIT_PATH, REVOKE_PATH, DELETE_PATH, REMOVE_PATH}
        else None
    )
    payload_fields = {"category", "description"}
    payload_fields_with_version = payload_fields | {"package_version"}
    if path == PREPARE_PATH and type(value) is dict and set(value) in {
        frozenset(payload_fields), frozenset(payload_fields_with_version)
    }:
        payload = {"schema": SCHEMA, **value}
        encode_payload(payload)
        return value
    if path == UPDATE_PATH and type(value) is dict and set(value) in {
        frozenset(payload_fields | {"draft_id"}),
        frozenset(payload_fields_with_version | {"draft_id"}),
    }:
        draft_id = value.get("draft_id")
        if type(draft_id) is not str or _DRAFT_ID_RE.fullmatch(draft_id) is None:
            raise FeedbackError("invalid_draft_id")
        payload = {
            "schema": SCHEMA,
            **{key: item for key, item in value.items() if key != "draft_id"},
        }
        encode_payload(payload)
        return value
    if expected is None or type(value) is not dict or set(value) != expected:
        raise FeedbackError("invalid_request_fields")
    if path == LIST_PATH:
        return {}
    draft_id = value.get("draft_id")
    if type(draft_id) is not str or _DRAFT_ID_RE.fullmatch(draft_id) is None:
        raise FeedbackError("invalid_draft_id")
    result = {"draft_id": draft_id}
    if path in {CONFIRM_PATH, SEND_PATH}:
        challenge = value.get("preview_challenge")
        if type(challenge) is not str or _CHALLENGE_RE.fullmatch(challenge) is None:
            raise FeedbackError("invalid_preview_challenge")
        result["preview_challenge"] = challenge
    return result


@dataclass(frozen=True)
class _PreviewBinding:
    draft_id: str
    payload_sha256: str
    destination: str
    config_revision: str
    notice_revision: str
    expires_at: float


class ProductFeedbackWorkbenchService:
    """Trusted adapter used only by an authenticated Workbench handler."""

    def __init__(
        self,
        store: DraftStore,
        destination: Destination,
        human_actor: str,
        operator: str,
        *,
        availability_guard: Callable[[], bool] | None = None,
        sender: Callable[[str, float | None], dict[str, str]] | None = None,
        remover: Callable[[StatusCredentials], dict[str, str]] | None = None,
    ):
        if not isinstance(store, DraftStore):
            raise FeedbackError("invalid_feedback_store")
        if not isinstance(destination, Destination):
            raise FeedbackError("invalid_destination")
        if type(human_actor) is not str or not human_actor.strip() or len(human_actor) > 256:
            raise FeedbackError("invalid_human_actor")
        if type(operator) is not str or not operator.strip() or len(operator) > 256:
            raise FeedbackError("invalid_operator")
        if availability_guard is not None and not callable(availability_guard):
            raise FeedbackError("invalid_availability_guard")
        if sender is not None and not callable(sender):
            raise FeedbackError("invalid_feedback_sender")
        if remover is not None and not callable(remover):
            raise FeedbackError("invalid_feedback_remover")
        self._store = store
        self._destination = destination
        self._human_actor = human_actor
        self._operator = operator
        self._availability_guard = availability_guard
        self._sender = sender
        self._remover = remover
        self._lock = threading.Lock()
        self._challenges: dict[str, _PreviewBinding] = {}
        self._completed_sends: dict[str, tuple[str, dict[str, str], float]] = {}
        self._completed_removals: dict[str, dict[str, str]] = {}

    def _purge_challenges(self, now: float) -> None:
        expired = [token for token, binding in self._challenges.items() if binding.expires_at <= now]
        for token in expired:
            del self._challenges[token]
        for token in [
            token
            for token, (_, _, expires_at) in self._completed_sends.items()
            if expires_at <= now
        ]:
            del self._completed_sends[token]

    def _require_current_configuration(self) -> None:
        if self._availability_guard is None:
            return
        try:
            current = self._availability_guard()
        except Exception:
            raise FeedbackError("feedback_configuration_unavailable") from None
        if current is not True:
            raise FeedbackError("feedback_configuration_changed")

    def review(self, draft_id: str, *, now: float | None = None) -> dict[str, Any]:
        """Return exact inert preview data and a short-lived confirmation challenge."""
        with self._lock:
            self._require_current_configuration()
            checked_at = _clock(now)
            try:
                preview = self._store.preview(draft_id, self._destination, now=checked_at)
            except FeedbackError as exc:
                if str(exc) != "destination_changed":
                    raise
                preview = self._store.removal_preview(draft_id, now=checked_at)
            confirmation_available = preview["state"] in {
                "confirmation_required", "delivery_unknown"
            } and not preview.get("removal_only", False) and not preview.get(
                "removal_pending", False
            )
            expires_at = min(float(preview["expires_at"]), checked_at + CONSENT_TTL)
            self._purge_challenges(checked_at)
            replaced = [
                token
                for token, binding in self._challenges.items()
                if binding.draft_id == draft_id
            ]
            for token in replaced:
                del self._challenges[token]
            if confirmation_available and len(self._challenges) >= _MAX_CHALLENGES:
                raise FeedbackError("preview_capacity")
            challenge = ""
            if confirmation_available:
                challenge = secrets.token_hex(32)
                self._challenges[challenge] = _PreviewBinding(
                    draft_id=draft_id,
                    payload_sha256=str(preview["payload_sha256"]),
                    destination=str(preview["destination"]),
                    config_revision=str(preview["config_revision"]),
                    notice_revision=str(preview["notice_revision"]),
                    expires_at=expires_at,
                )
        return {
            "draft_id": draft_id,
            "payload": preview["payload"],
            "payload_sha256": preview["payload_sha256"],
            "destination": preview["destination"],
            "operator": self._operator,
            "config_revision": preview["config_revision"],
            "notice_revision": preview["notice_revision"],
            "recipient": "Private GitHub maintainer inbox",
            "retention": RETENTION_NOTICE,
            "data_fields": list(preview["payload"].keys()),
            "privacy_notice": PRIVACY_NOTICE,
            "preview_challenge": challenge,
            "preview_expires_at": expires_at,
            "state": preview["state"],
            "removal_only": bool(preview.get("removal_only", False)),
            "removal_pending": bool(preview.get("removal_pending", False)),
        }

    def confirm(
        self,
        draft_id: str,
        preview_challenge: str,
        *,
        now: float | None = None,
    ) -> dict[str, str]:
        """Record consent for the exact reviewed binding; never deliver it."""
        with self._lock:
            self._require_current_configuration()
            checked_at = _clock(now)
            self._purge_challenges(checked_at)
            binding = self._challenges.get(preview_challenge)
            if binding is None or binding.draft_id != draft_id:
                raise FeedbackError("preview_challenge_invalid")
            preview = self._store.preview(draft_id, self._destination, now=checked_at)
            current = (
                str(preview["payload_sha256"]),
                str(preview["destination"]),
                str(preview["config_revision"]),
                str(preview["notice_revision"]),
            )
            expected = (
                binding.payload_sha256,
                binding.destination,
                binding.config_revision,
                binding.notice_revision,
            )
            if current != expected:
                raise FeedbackError("preview_binding_changed")
            self._store.record_confirmation(
                draft_id,
                binding.payload_sha256,
                self._destination,
                human_actor=self._human_actor,
                now=checked_at,
            )
            del self._challenges[preview_challenge]
        return {"draft_id": draft_id, "state": "confirmed"}

    def list_reports(self, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_current_configuration()
            return {
                "reports": self._store.list_reports(self._destination, now=_clock(now)),
                "destination": self._destination.origin,
                "operator": self._operator,
                "recipient": "Private GitHub maintainer inbox",
                "privacy_notice": PRIVACY_NOTICE,
                "retention": RETENTION_NOTICE,
            }

    def prepare(self, payload: dict, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_current_configuration()
            prepared = self._store.prepare(payload, self._destination, now=_clock(now))
        return self.review(prepared["draft_id"], now=now)

    def update(self, draft_id: str, payload: dict, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            self._require_current_configuration()
            checked_at = _clock(now)
            self._store.update_draft(draft_id, payload, self._destination, now=checked_at)
            for token in [
                token
                for token, binding in self._challenges.items()
                if binding.draft_id == draft_id
            ]:
                del self._challenges[token]
        return self.review(draft_id, now=now)

    def send_private(
        self,
        draft_id: str,
        preview_challenge: str,
        *,
        now: float | None = None,
    ) -> dict[str, str]:
        """Atomically confirm and start exactly the revision shown to the human."""
        if self._sender is None:
            raise FeedbackError("feedback_submission_unavailable")
        with self._lock:
            self._require_current_configuration()
            checked_at = _clock(now)
            self._purge_challenges(checked_at)
            completed = self._completed_sends.get(preview_challenge)
            if completed is not None:
                completed_draft, result, _ = completed
                if completed_draft != draft_id:
                    raise FeedbackError("preview_challenge_invalid")
                return dict(result)
            binding = self._challenges.get(preview_challenge)
            if binding is None or binding.draft_id != draft_id:
                raise FeedbackError("preview_challenge_invalid")
            preview = self._store.preview(draft_id, self._destination, now=checked_at)
            current = (
                str(preview["payload_sha256"]), str(preview["destination"]),
                str(preview["config_revision"]), str(preview["notice_revision"]),
            )
            expected = (
                binding.payload_sha256, binding.destination,
                binding.config_revision, binding.notice_revision,
            )
            if current != expected:
                raise FeedbackError("preview_binding_changed")
            self._store.record_confirmation(
                draft_id,
                binding.payload_sha256,
                self._destination,
                human_actor=self._human_actor,
                now=checked_at,
            )
            del self._challenges[preview_challenge]
            result = self._sender(draft_id, checked_at)
            if (
                type(result) is not dict
                or set(result) != {"draft_id", "state"}
                or result.get("draft_id") != draft_id
                or result.get("state") not in {"received", "delivery_unknown", "rejected"}
            ):
                raise FeedbackError("submission_unavailable")
            self._completed_sends[preview_challenge] = (
                draft_id, dict(result), binding.expires_at
            )
            return dict(result)

    def remove_report(
        self, draft_id: str, *, now: float | None = None
    ) -> dict[str, str]:
        """Request relay/GitHub removal using only trusted stored credentials."""
        with self._lock:
            existing = self._completed_removals.get(draft_id)
            if existing is not None:
                return dict(existing)
            if self._remover is None:
                raise FeedbackError("feedback_removal_unavailable")
            checked_at = _clock(now)
            credentials = self._store.begin_removal(draft_id, now=checked_at)
            for token in [
                token
                for token, binding in self._challenges.items()
                if binding.draft_id == draft_id
            ]:
                del self._challenges[token]
            result = self._remover(credentials)
            if type(result) is not dict or result.get("state") not in {
                "removal_requested", "unavailable"
            }:
                raise FeedbackError("feedback_removal_unavailable")
            public = {"draft_id": draft_id, "state": str(result["state"])}
            if public["state"] == "removal_requested":
                local = self._store.record_removal_requested(
                    draft_id, credentials, now=checked_at
                )
                public["local_state"] = local["local_state"]
                self._completed_removals[draft_id] = public
            return public

    def submit(self, draft_id: str, *, now: float | None = None) -> dict[str, str]:
        """Perform one explicit foreground send through the trusted callback."""
        if self._sender is None:
            raise FeedbackError("feedback_submission_unavailable")
        # Serialize local destructive controls with the foreground attempt. The
        # callback must use DraftStore.reserve before any transport sees bytes.
        with self._lock:
            self._require_current_configuration()
            checked_at = _clock(now)
            return self._sender(draft_id, checked_at)

    def revoke(self, draft_id: str, *, now: float | None = None) -> dict[str, str]:
        """Revoke local consent even if current delivery configuration is unavailable."""
        with self._lock:
            checked_at = _clock(now)
            self._store.revoke(draft_id, now=checked_at)
            for token in [
                token
                for token, binding in self._challenges.items()
                if binding.draft_id == draft_id
            ]:
                del self._challenges[token]
        return {"draft_id": draft_id, "state": "revoked"}

    def delete(self, draft_id: str) -> dict[str, str]:
        """Delete the local draft and delivery record; remote copies are unaffected."""
        with self._lock:
            self._store.delete(draft_id)
            for token in [
                token
                for token, binding in self._challenges.items()
                if binding.draft_id == draft_id
            ]:
                del self._challenges[token]
        return {"draft_id": draft_id, "state": "deleted"}

    def purge(self, *, now: float | None = None) -> int:
        """Bound local expiry housekeeping; never contacts the destination."""
        if not self._lock.acquire(blocking=False):
            return 0
        try:
            checked_at = _clock(now)
            removed = self._store.purge(now=checked_at)
            self._purge_challenges(checked_at)
            return removed
        finally:
            self._lock.release()
