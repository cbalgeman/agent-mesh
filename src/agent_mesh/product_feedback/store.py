"""Private local draft state for D041.

This module performs no network or canonical writes. ``record_confirmation`` is
an INTERNAL trusted-service primitive, not a human authentication mechanism. No
CLI/MCP route may expose it; an authenticated human preview adapter is required
before these primitives can be activated. Same-UID host compromise is outside
this local storage boundary.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import math
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time
from urllib.parse import urlsplit

from .payload import FeedbackError, decode_payload, encode_payload

DRAFT_TTL = 7 * 86400
SENT_TTL = 90 * 86400
CONSENT_TTL = 600
MAX_ATTEMPTS = 3
MAX_RECORDS = 1000


def _clock(value: float | None) -> float:
    value = time.time() if value is None else value
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise FeedbackError("invalid_time")
    return float(value)


def _text(value: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > 256:
        raise FeedbackError("invalid_binding")
    return value


@dataclass(frozen=True)
class Destination:
    """Trusted service configuration, never a submit-tool argument."""

    origin: str
    revision: str
    notice_revision: str

    def __post_init__(self) -> None:
        try:
            parsed = urlsplit(self.origin)
            valid = (
                type(self.origin) is str and parsed.scheme == "https"
                and parsed.hostname and not parsed.username and not parsed.password
                and not parsed.path and not parsed.query and not parsed.fragment
                and parsed.port in (None, 443)
                and not any(c.isspace() for c in self.origin)
                and "\\" not in self.origin
            )
        except (TypeError, ValueError):
            valid = False
        if not valid:
            raise FeedbackError("invalid_destination")
        _text(self.revision)
        _text(self.notice_revision)


@dataclass(frozen=True)
class Transmission:
    """Transport-private material: NEVER serialize into tool output or logs."""

    draft_id: str
    attempt_id: str
    origin: str
    destination_revision: str
    notice_revision: str
    payload: bytes = field(repr=False)
    idempotency_key: str = field(repr=False)
    status_capability: str = field(repr=False)


@dataclass(frozen=True)
class StatusCredentials:
    draft_id: str
    attempt_id: str
    origin: str
    destination_revision: str
    notice_revision: str
    idempotency_key: str = field(repr=False)
    capability: str = field(repr=False)


class DraftStore:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        if any(part.casefold() in (".agent-mesh", ".git")
               for part in (*self.directory.parts, *self.directory.resolve().parts)):
            raise FeedbackError("unsafe_store_location")
        if self.directory.is_symlink():
            raise FeedbackError("unsafe_store")
        self.directory.mkdir(mode=0o700, parents=False, exist_ok=True)
        info = self.directory.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            raise FeedbackError("unsafe_store")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise FeedbackError("unsafe_store_permissions")
        self.path = self.directory / "feedback.sqlite3"
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
                raise FeedbackError("unsafe_store_permissions")
        finally:
            os.close(fd)
        with self._db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS drafts (
                id TEXT PRIMARY KEY, payload BLOB NOT NULL, digest TEXT NOT NULL,
                origin TEXT NOT NULL, revision TEXT NOT NULL, notice TEXT NOT NULL,
                created REAL NOT NULL, expires REAL NOT NULL,
                state TEXT NOT NULL, consent_until REAL, consent_actor TEXT,
                idem TEXT, capability TEXT, attempts INTEGER NOT NULL DEFAULT 0,
                attempt_id TEXT, revoked INTEGER NOT NULL DEFAULT 0,
                removal_requested INTEGER NOT NULL DEFAULT 0,
                removal_pending INTEGER NOT NULL DEFAULT 0
            )""")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(drafts)")}
            if "removal_requested" not in columns:
                db.execute(
                    "ALTER TABLE drafts ADD COLUMN removal_requested INTEGER NOT NULL DEFAULT 0"
                )
            if "removal_pending" not in columns:
                db.execute(
                    "ALTER TABLE drafts ADD COLUMN removal_pending INTEGER NOT NULL DEFAULT 0"
                )

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _row(db, draft_id, now):
        row = db.execute("SELECT * FROM drafts WHERE id=?", (draft_id,)).fetchone()
        if row is None or row["expires"] <= now:
            raise FeedbackError("draft_unavailable")
        return row

    @staticmethod
    def _binding(row, destination):
        if (row["origin"], row["revision"], row["notice"]) != (
            destination.origin, destination.revision, destination.notice_revision
        ):
            raise FeedbackError("destination_changed")
        if hashlib.sha256(row["payload"]).hexdigest() != row["digest"]:
            raise FeedbackError("draft_changed")
        decode_payload(row["payload"])

    def prepare(self, payload: dict, destination: Destination, *, now=None) -> dict:
        now = _clock(now)
        raw = encode_payload(payload)
        draft_id = secrets.token_hex(16)
        digest = hashlib.sha256(raw).hexdigest()
        with self._db() as db:
            db.execute("DELETE FROM drafts WHERE expires<=?", (now,))
            if db.execute("SELECT count(*) FROM drafts").fetchone()[0] >= MAX_RECORDS:
                raise FeedbackError("draft_limit")
            db.execute("""INSERT INTO drafts
                (id,payload,digest,origin,revision,notice,created,expires,state)
                VALUES (?,?,?,?,?,?,?,?,?)""", (draft_id, raw, digest, destination.origin,
                destination.revision, destination.notice_revision, now, now + DRAFT_TTL,
                "confirmation_required"))
        return {"draft_id": draft_id, "payload": decode_payload(raw),
                "payload_sha256": digest, "destination": destination.origin,
                "notice_revision": destination.notice_revision,
                "expires_at": now + DRAFT_TTL, "state": "confirmation_required"}

    def update_draft(
        self,
        draft_id: str,
        payload: dict,
        destination: Destination,
        *,
        now=None,
    ) -> dict:
        """Replace one unsent draft exactly and invalidate every prior consent."""
        now = _clock(now)
        raw = encode_payload(payload)
        digest = hashlib.sha256(raw).hexdigest()
        with self._db() as db:
            row = self._row(db, draft_id, now)
            self._binding(row, destination)
            if row["state"] != "confirmation_required" or row["attempts"] != 0:
                raise FeedbackError("draft_not_editable")
            if row["removal_pending"]:
                raise FeedbackError("removal_pending")
            db.execute(
                """UPDATE drafts SET payload=?,digest=?,consent_until=NULL,
                consent_actor=NULL,revoked=0 WHERE id=?""",
                (raw, digest, draft_id),
            )
        return {
            "draft_id": draft_id,
            "payload": decode_payload(raw),
            "payload_sha256": digest,
            "destination": destination.origin,
            "notice_revision": destination.notice_revision,
            "expires_at": row["expires"],
            "state": "confirmation_required",
        }

    def list_reports(self, destination: Destination, *, now=None) -> list[dict]:
        """Return bounded local reports for the authenticated human picker."""
        now = _clock(now)
        with self._db() as db:
            db.execute("DELETE FROM drafts WHERE expires<=?", (now,))
            rows = db.execute(
                """SELECT * FROM drafts WHERE removal_requested=0
                ORDER BY created DESC, id DESC LIMIT ?""",
                (MAX_RECORDS,),
            ).fetchall()
            reports = []
            for row in rows:
                if hashlib.sha256(row["payload"]).hexdigest() != row["digest"]:
                    raise FeedbackError("draft_changed")
                payload = decode_payload(row["payload"])
                current_binding = (row["origin"], row["revision"], row["notice"]) == (
                    destination.origin, destination.revision, destination.notice_revision
                )
                if not current_binding and row["capability"] is None:
                    continue
                reports.append(
                    {
                        "draft_id": row["id"],
                        "payload": payload,
                        "payload_sha256": row["digest"],
                        "destination": row["origin"],
                        "config_revision": row["revision"],
                        "notice_revision": row["notice"],
                        "state": row["state"],
                        "attempts": row["attempts"],
                        "expires_at": row["expires"],
                        "removable": row["capability"] is not None,
                        "removal_only": not current_binding,
                        "removal_pending": bool(row["removal_pending"]),
                    }
                )
        return reports

    def record_confirmation(self, draft_id: str, digest: str, destination: Destination,
                            *, human_actor: str, now=None) -> None:
        """Trusted-service only; caller MUST already authenticate human preview.

        The actor is supplied by that service, not by any untrusted request.
        This primitive alone is NOT evidence of a human confirmation.
        """
        now = _clock(now)
        _text(human_actor)
        with self._db() as db:
            row = self._row(db, draft_id, now)
            self._binding(row, destination)
            if digest != row["digest"]:
                raise FeedbackError("draft_changed")
            if row["removal_pending"]:
                raise FeedbackError("removal_pending")
            if row["state"] in ("sending", "received", "rejected"):
                raise FeedbackError("confirmation_not_allowed")
            db.execute("""UPDATE drafts SET consent_until=?, consent_actor=?, revoked=0
                WHERE id=?""", (min(now + CONSENT_TTL, row["expires"]), human_actor, draft_id))

    def preview(self, draft_id: str, destination: Destination, *, now=None) -> dict:
        """Exact local review material, without confirmation or delivery secrets."""
        now = _clock(now)
        with self._db() as db:
            row = self._row(db, draft_id, now)
            self._binding(row, destination)
            return {"draft_id": draft_id, "payload": decode_payload(row["payload"]),
                    "payload_sha256": row["digest"], "destination": row["origin"],
                    "config_revision": row["revision"], "notice_revision": row["notice"],
                    "expires_at": row["expires"], "state": row["state"],
                    "removal_pending": bool(row["removal_pending"]),
                    "removal_only": False}

    def removal_preview(self, draft_id: str, *, now=None) -> dict:
        """Exact read-only report view bound to its original removal destination."""
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            if row["capability"] is None or row["removal_requested"]:
                raise FeedbackError("removal_unavailable")
            if hashlib.sha256(row["payload"]).hexdigest() != row["digest"]:
                raise FeedbackError("draft_changed")
            return {
                "draft_id": draft_id,
                "payload": decode_payload(row["payload"]),
                "payload_sha256": row["digest"],
                "destination": row["origin"],
                "config_revision": row["revision"],
                "notice_revision": row["notice"],
                "expires_at": row["expires"],
                "state": row["state"],
                "removal_only": True,
                "removal_pending": bool(row["removal_pending"]),
            }

    def reserve(self, draft_id: str, destination: Destination, *, now=None) -> Transmission:
        now = _clock(now)
        with self._db() as db:
            row = self._row(db, draft_id, now)
            self._binding(row, destination)
            if row["removal_pending"]:
                raise FeedbackError("removal_pending")
            if row["state"] not in ("confirmation_required", "delivery_unknown"):
                raise FeedbackError("submission_not_available")
            if row["revoked"] or row["consent_until"] is None or row["consent_until"] <= now:
                raise FeedbackError("confirmation_required")
            if row["attempts"] >= MAX_ATTEMPTS:
                raise FeedbackError("attempt_limit")
            idem = row["idem"] or secrets.token_hex(32)
            capability = row["capability"] or secrets.token_hex(32)
            attempt_id = secrets.token_hex(16)
            expires = now + SENT_TTL if row["idem"] is None else row["expires"]
            db.execute("""UPDATE drafts SET state='sending',idem=?,capability=?,
                attempt_id=?,attempts=attempts+1,expires=? WHERE id=?""",
                (idem, capability, attempt_id, expires, draft_id))
            material = Transmission(draft_id, attempt_id, destination.origin,
                                    destination.revision, destination.notice_revision,
                                    row["payload"], idem, capability)
        # Transaction has committed before any transport can receive these bytes.
        return material

    def finish(self, draft_id: str, attempt_id: str, outcome: str, *, now=None) -> dict:
        if outcome not in ("received", "delivery_unknown", "rejected"):
            raise FeedbackError("invalid_outcome")
        now = _clock(now)
        with self._db() as db:
            row = self._row(db, draft_id, now)
            if row["state"] == "received" and row["attempt_id"] == attempt_id:
                # A capability-authenticated status reconciliation may win the race
                # with this sender. Its durable acknowledgment is authoritative and
                # must never be downgraded to rejected or delivery_unknown.
                return {"draft_id": draft_id, "state": "received"}
            if row["state"] != "sending" or row["attempt_id"] != attempt_id:
                raise FeedbackError("stale_attempt")
            if row["removal_requested"]:
                db.execute("DELETE FROM drafts WHERE id=?", (draft_id,))
                return {"draft_id": draft_id, "state": outcome}
            db.execute("UPDATE drafts SET state=? WHERE id=?", (outcome, draft_id))
        return {"draft_id": draft_id, "state": outcome}

    def recover_interrupted(self, draft_id: str, attempt_id: str, *, now=None) -> dict:
        """Call only after transport owner termination is independently verified.

        No elapsed-time heuristic authorizes stealing a live sender's operation.
        """
        return self.finish(draft_id, attempt_id, "delivery_unknown", now=now)

    def revoke(self, draft_id: str, *, now=None) -> None:
        now = _clock(now)
        with self._db() as db:
            self._row(db, draft_id, now)
            db.execute("UPDATE drafts SET revoked=1,consent_until=NULL WHERE id=?", (draft_id,))

    def status_credentials(self, draft_id: str, destination: Destination, *, now=None) -> StatusCredentials:
        """Transport-private status lookup; never expose capability to tool output."""
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            if row["removal_requested"]:
                raise FeedbackError("submission_unavailable")
            self._binding(row, destination)
            if (
                row["attempt_id"] is None
                or row["idem"] is None
                or row["capability"] is None
            ):
                raise FeedbackError("submission_unavailable")
            return StatusCredentials(
                draft_id,
                row["attempt_id"],
                row["origin"],
                row["revision"],
                row["notice"],
                row["idem"],
                row["capability"],
            )

    def removal_credentials(self, draft_id: str, *, now=None) -> StatusCredentials:
        """Return the immutable original removal binding without current config substitution."""
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            if row["removal_requested"]:
                raise FeedbackError("removal_already_requested")
            if row["attempt_id"] is None or row["idem"] is None or row["capability"] is None:
                raise FeedbackError("removal_unavailable")
            return StatusCredentials(
                row["id"], row["attempt_id"], row["origin"], row["revision"], row["notice"],
                row["idem"], row["capability"],
            )

    def begin_removal(self, draft_id: str, *, now=None) -> StatusCredentials:
        """Atomically revoke send consent and return the original removal authority."""
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            if row["removal_requested"]:
                raise FeedbackError("removal_already_requested")
            if row["attempt_id"] is None or row["idem"] is None or row["capability"] is None:
                raise FeedbackError("removal_unavailable")
            credentials = StatusCredentials(
                row["id"], row["attempt_id"], row["origin"], row["revision"], row["notice"],
                row["idem"], row["capability"],
            )
            db.execute(
                """UPDATE drafts SET revoked=1,consent_until=NULL,removal_pending=1
                WHERE id=?""", (draft_id,)
            )
            return credentials

    def record_removal_requested(
        self,
        draft_id: str,
        credentials: StatusCredentials,
        *,
        now=None,
    ) -> dict[str, str]:
        """Consume local access after the relay durably accepts removal."""
        if not isinstance(credentials, StatusCredentials):
            raise FeedbackError("status_credentials_invalid")
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            public_matches = (
                credentials.draft_id == row["id"]
                and credentials.attempt_id == row["attempt_id"]
                and credentials.origin == row["origin"]
                and credentials.destination_revision == row["revision"]
                and credentials.notice_revision == row["notice"]
            )
            secret_matches = (
                type(row["idem"]) is str
                and type(row["capability"]) is str
                and secrets.compare_digest(credentials.idempotency_key, row["idem"])
                and secrets.compare_digest(credentials.capability, row["capability"])
            )
            if not public_matches or not secret_matches:
                raise FeedbackError("stale_status_credentials")
            if row["state"] == "sending":
                scrubbed = b"{}"
                db.execute(
                    """UPDATE drafts SET payload=?,digest=?,consent_until=NULL,
                    consent_actor=NULL,revoked=1,idem=NULL,capability=NULL,
                    removal_requested=1,removal_pending=1 WHERE id=?""",
                    (scrubbed, hashlib.sha256(scrubbed).hexdigest(), draft_id),
                )
                return {"draft_id": draft_id, "state": "removal_requested",
                        "local_state": "sending_locked"}
            db.execute("DELETE FROM drafts WHERE id=?", (draft_id,))
            return {"draft_id": draft_id, "state": "removal_requested",
                    "local_state": "deleted"}

    def reconcile_remote_acknowledgment(
        self,
        draft_id: str,
        destination: Destination,
        credentials: StatusCredentials,
        remote_state: str,
        *,
        now=None,
    ) -> dict[str, str]:
        """Record a capability-authenticated acknowledgment for one exact operation.

        Only trusted transport code may call this after a closed remote status response.
        Tool arguments never supply the credentials or remote state.
        """
        if remote_state not in ("received", "triaged", "closed"):
            raise FeedbackError("remote_acknowledgment_invalid")
        if not isinstance(credentials, StatusCredentials):
            raise FeedbackError("status_credentials_invalid")
        with self._db() as db:
            row = self._row(db, draft_id, _clock(now))
            self._binding(row, destination)
            public_binding_matches = (
                credentials.draft_id == draft_id
                and credentials.attempt_id == row["attempt_id"]
                and credentials.origin == row["origin"]
                and credentials.destination_revision == row["revision"]
                and credentials.notice_revision == row["notice"]
            )
            secret_binding_matches = (
                type(credentials.idempotency_key) is str
                and type(credentials.capability) is str
                and type(row["idem"]) is str
                and type(row["capability"]) is str
                and secrets.compare_digest(credentials.idempotency_key, row["idem"])
                and secrets.compare_digest(credentials.capability, row["capability"])
            )
            if not public_binding_matches or not secret_binding_matches:
                raise FeedbackError("stale_status_credentials")
            if row["state"] not in (
                "sending",
                "delivery_unknown",
                "rejected",
                "received",
            ):
                raise FeedbackError("reconciliation_not_available")
            if row["state"] != "received":
                db.execute("UPDATE drafts SET state='received' WHERE id=?", (draft_id,))
        return {"draft_id": draft_id, "state": "received"}

    def status(self, draft_id: str, *, now=None) -> dict:
        now = _clock(now)
        with self._db() as db:
            row = db.execute("SELECT * FROM drafts WHERE id=?", (draft_id,)).fetchone()
            if row is None:
                raise FeedbackError("draft_unavailable")
            if row["expires"] <= now:
                db.execute("DELETE FROM drafts WHERE id=?", (draft_id,))
                return {"draft_id": draft_id, "state": "expired"}
            if row["removal_requested"]:
                return {"draft_id": draft_id, "state": "unavailable"}
            return {"draft_id": draft_id, "state": row["state"], "attempts": row["attempts"],
                    "expires_at": row["expires"], "revoked": bool(row["revoked"])}

    def delete(self, draft_id: str) -> None:
        with self._db() as db:
            row = db.execute("SELECT state FROM drafts WHERE id=?", (draft_id,)).fetchone()
            if row is not None and row["state"] == "sending":
                raise FeedbackError("deletion_not_available")
            db.execute("DELETE FROM drafts WHERE id=?", (draft_id,))

    def purge(self, *, now=None) -> int:
        with self._db() as db:
            return db.execute("DELETE FROM drafts WHERE expires<=?", (_clock(now),)).rowcount
