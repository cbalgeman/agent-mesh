"""Private persistence contract for accepted product-feedback reports.

This module has no network listener and no operator mutation API. Submitted
content is untrusted inert data. Status capabilities are represented in storage
only by a domain-separated keyed verifier.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
from typing import Iterator

from .payload import FeedbackError, decode_payload
from .github import (
    GitHubBinding,
    GitHubCreateOperation,
    GitHubCreateResult,
    GitHubDeleteOperation,
    GitHubIssueEvidence,
    GitHubReadEvidence,
    GitHubReconcileOperation,
    build_issue,
    issue_matches,
)


_RETENTION_SECONDS = 90 * 24 * 60 * 60
_CAPABILITY_DOMAIN = b"agent-mesh.product-feedback.status-capability.v1\0"
_HEX_256_RE = re.compile(r"[0-9a-fA-F]{64}\Z")
_ACKNOWLEDGMENT = {"state": "received"}
_UNAVAILABLE = {"state": "unavailable"}
_REMOVAL_REQUESTED = {"state": "removal_requested"}
_TOMBSTONE_RETENTION_SECONDS = 90 * 24 * 60 * 60


def _clock(value: float | None) -> float:
    value = time.time() if value is None else value
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise FeedbackError("invalid_time")
    return float(value)


def _hex_256(value: object, *, field: str) -> str:
    if type(value) is not str or _HEX_256_RE.fullmatch(value) is None:
        raise FeedbackError(f"invalid_{field}")
    return value.lower()


def _is_mesh_path(path: Path) -> bool:
    return any(part.casefold() in (".agent-mesh", ".git") for part in path.parts)


class IntakeStore:
    """Atomic private intake storage with capability-authenticated status."""

    def __init__(
        self,
        directory: Path,
        verifier_key: bytes,
        max_reports: int = 1000,
        *,
        github_binding: GitHubBinding | None = None,
    ):
        if type(verifier_key) is not bytes or len(verifier_key) < 32:
            raise FeedbackError("invalid_verifier_key")
        if type(max_reports) is not int or max_reports <= 0:
            raise FeedbackError("invalid_report_limit")

        self.directory = Path(directory)
        try:
            resolved = self.directory.resolve(strict=False)
        except (OSError, RuntimeError):
            raise FeedbackError("unsafe_intake_store") from None
        if _is_mesh_path(self.directory) or _is_mesh_path(resolved):
            raise FeedbackError("canonical_store_forbidden")
        if self.directory.is_symlink():
            raise FeedbackError("unsafe_intake_store")

        created = False
        try:
            self.directory.mkdir(mode=0o700, parents=False, exist_ok=False)
            created = True
        except FileExistsError:
            pass
        except OSError:
            raise FeedbackError("intake_store_unavailable") from None
        if created:
            try:
                os.chmod(self.directory, 0o700)
            except OSError:
                raise FeedbackError("intake_store_unavailable") from None
        self._verify_private_directory()

        self.path = self.directory / "intake.sqlite3"
        self._create_private_database_file()
        self._verifier_key = verifier_key
        self.max_reports = max_reports
        if github_binding is not None and type(github_binding) is not GitHubBinding:
            raise FeedbackError("invalid_github_binding")
        self.github_binding = github_binding
        with self._transaction() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS reports (
                    idempotency_key TEXT PRIMARY KEY,
                    payload BLOB NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    capability_verifier TEXT NOT NULL UNIQUE,
                    state TEXT NOT NULL CHECK(state IN ('received','triaged','closed')),
                    accepted_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS github_outbox (
                    operation_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    marker TEXT NOT NULL UNIQUE,
                    content_sha256 TEXT NOT NULL,
                    repository_id INTEGER NOT NULL,
                    owner_id INTEGER NOT NULL,
                    installation_id INTEGER NOT NULL,
                    app_id INTEGER NOT NULL,
                    app_slug TEXT NOT NULL,
                    app_actor_id INTEGER NOT NULL,
                    state TEXT NOT NULL CHECK(state IN (
                        'pending','creating','github_delivery_unknown','github_rejected',
                        'created','removal_reconciliation','delete_pending','deleting',
                        'deletion_unknown','deleted','expired'
                    )),
                    accepted_at REAL NOT NULL,
                    report_expires_at REAL NOT NULL,
                    tombstone_expires_at REAL NOT NULL,
                    create_reservation_id TEXT,
                    reconcile_reservation_id TEXT,
                    reconcile_attempts INTEGER NOT NULL DEFAULT 0,
                    delete_reservation_id TEXT,
                    delete_attempts INTEGER NOT NULL DEFAULT 0,
                    issue_node_id TEXT,
                    removal_requested INTEGER NOT NULL DEFAULT 0
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS report_tombstones (
                    idempotency_key TEXT PRIMARY KEY,
                    capability_verifier TEXT NOT NULL UNIQUE,
                    expires_at REAL NOT NULL
                )"""
            )

    def _verify_private_directory(self) -> None:
        try:
            info = self.directory.stat(follow_symlinks=False)
        except OSError:
            raise FeedbackError("unsafe_intake_store") from None
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
        ):
            raise FeedbackError("unsafe_intake_store_permissions")

    def _create_private_database_file(self) -> None:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not nofollow:
            raise FeedbackError("safe_file_open_unavailable")
        flags = os.O_CREAT | os.O_RDWR | nofollow
        flags |= getattr(os, "O_CLOEXEC", 0)
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError:
            raise FeedbackError("intake_store_unavailable") from None
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077
            ):
                raise FeedbackError("unsafe_intake_store_permissions")
        finally:
            os.close(descriptor)

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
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

    def _capability_verifier(self, capability: str) -> str:
        material = bytes.fromhex(capability)
        return hmac.new(
            self._verifier_key,
            _CAPABILITY_DOMAIN + material,
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _binding_from_row(row: sqlite3.Row) -> GitHubBinding:
        return GitHubBinding(
            repository_id=row["repository_id"],
            owner_id=row["owner_id"],
            installation_id=row["installation_id"],
            app_id=row["app_id"],
            app_slug=row["app_slug"],
            app_actor_id=row["app_actor_id"],
        )

    @staticmethod
    def _expire_reports(db: sqlite3.Connection, checked_at: float) -> int:
        expired = db.execute(
            """SELECT idempotency_key,capability_verifier
               FROM reports WHERE expires_at<=?""",
            (checked_at,),
        ).fetchall()
        for row in expired:
            db.execute(
                """INSERT INTO report_tombstones
                       (idempotency_key,capability_verifier,expires_at)
                   VALUES (?,?,?)
                   ON CONFLICT(idempotency_key) DO UPDATE SET
                       expires_at=MAX(expires_at,excluded.expires_at)""",
                (
                    row["idempotency_key"],
                    row["capability_verifier"],
                    checked_at + _TOMBSTONE_RETENTION_SECONDS,
                ),
            )
            outbox = db.execute(
                "SELECT state FROM github_outbox WHERE idempotency_key=?",
                (row["idempotency_key"],),
            ).fetchone()
            if outbox is None:
                continue
            state = outbox["state"]
            if state == "pending":
                next_state = "expired"
            elif state in ("created", "delete_pending", "deletion_unknown"):
                next_state = "delete_pending"
            elif state in (
                "github_delivery_unknown",
                "removal_reconciliation",
            ):
                next_state = "removal_reconciliation"
            elif state == "creating":
                # Do not steal a potentially live POST owner.  A trusted caller
                # must independently prove owner death and invoke recovery.
                next_state = "creating"
            else:
                next_state = state
            db.execute(
                """UPDATE github_outbox
                   SET state=?,removal_requested=1,
                       tombstone_expires_at=MAX(tombstone_expires_at,?)
                   WHERE idempotency_key=?""",
                (
                    next_state,
                    checked_at + _TOMBSTONE_RETENTION_SECONDS,
                    row["idempotency_key"],
                ),
            )
        if expired:
            db.executemany(
                "DELETE FROM reports WHERE idempotency_key=?",
                [(row["idempotency_key"],) for row in expired],
            )
        return len(expired)

    @staticmethod
    def _retention_health(
        db: sqlite3.Connection, checked_at: float
    ) -> dict[str, object]:
        row = db.execute(
            """SELECT count(*) AS overdue_count,
                      MIN(report_expires_at) AS oldest_expiry
               FROM github_outbox
               WHERE report_expires_at<=?
                 AND state IN (
                    'creating','github_delivery_unknown','removal_reconciliation',
                    'delete_pending','deleting','deletion_unknown'
                 )""",
            (checked_at,),
        ).fetchone()
        count = int(row["overdue_count"])
        oldest = row["oldest_expiry"]
        return {
            "state": "overdue" if count else "ok",
            "overdue_count": count,
            "oldest_overdue_seconds": (
                max(0.0, checked_at - float(oldest)) if oldest is not None else 0.0
            ),
        }

    def accept(
        self,
        raw: bytes,
        idempotency_key: str,
        capability: str,
        now: float | None = None,
    ) -> dict[str, str]:
        """Durably accept a validated report or replay its stable acknowledgment."""
        payload = decode_payload(raw)
        normalized_idempotency_key = _hex_256(
            idempotency_key, field="idempotency_key"
        )
        normalized_capability = _hex_256(capability, field="capability")
        accepted_at = _clock(now)
        payload_digest = hashlib.sha256(raw).hexdigest()
        capability_verifier = self._capability_verifier(normalized_capability)
        operation_id = secrets.token_hex(16)
        marker = secrets.token_hex(16)
        issue = build_issue(payload, marker) if self.github_binding is not None else None

        with self._transaction() as db:
            self._expire_reports(db, accepted_at)
            existing = db.execute(
                """SELECT payload_sha256, capability_verifier
                   FROM reports WHERE idempotency_key=?""",
                (normalized_idempotency_key,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["payload_sha256"] == payload_digest
                    and hmac.compare_digest(
                        existing["capability_verifier"], capability_verifier
                    )
                ):
                    return dict(_ACKNOWLEDGMENT)
                raise FeedbackError("idempotency_conflict")

            tombstone = db.execute(
                """SELECT 1 FROM github_outbox WHERE idempotency_key=?
                   UNION ALL
                   SELECT 1 FROM report_tombstones
                   WHERE (idempotency_key=? OR capability_verifier=?)
                     AND expires_at>? LIMIT 1""",
                (
                    normalized_idempotency_key,
                    normalized_idempotency_key,
                    capability_verifier,
                    accepted_at,
                ),
            ).fetchone()
            if tombstone is not None:
                raise FeedbackError("report_removed")

            if self._retention_health(db, accepted_at)["overdue_count"]:
                raise FeedbackError("retention_unavailable")

            retained_operations = db.execute(
                """SELECT count(*) FROM (
                       SELECT idempotency_key FROM reports
                       UNION SELECT idempotency_key FROM github_outbox
                       UNION SELECT idempotency_key FROM report_tombstones
                   )"""
            ).fetchone()[0]
            if retained_operations >= self.max_reports:
                raise FeedbackError("intake_quota_exceeded")
            if db.execute(
                "SELECT 1 FROM reports WHERE capability_verifier=?",
                (capability_verifier,),
            ).fetchone() is not None:
                raise FeedbackError("capability_conflict")

            db.execute(
                """INSERT INTO reports
                   (idempotency_key,payload,payload_sha256,capability_verifier,
                    state,accepted_at,expires_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (
                    normalized_idempotency_key,
                    raw,
                    payload_digest,
                    capability_verifier,
                    "received",
                    accepted_at,
                    accepted_at + _RETENTION_SECONDS,
                ),
            )
            if self.github_binding is not None and issue is not None:
                binding = self.github_binding
                db.execute(
                    """INSERT INTO github_outbox (
                        operation_id,idempotency_key,marker,content_sha256,
                        repository_id,owner_id,installation_id,app_id,app_slug,
                        app_actor_id,state,accepted_at,report_expires_at,
                        tombstone_expires_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        operation_id,
                        normalized_idempotency_key,
                        marker,
                        issue.content_sha256,
                        binding.repository_id,
                        binding.owner_id,
                        binding.installation_id,
                        binding.app_id,
                        binding.app_slug,
                        binding.app_actor_id,
                        "pending",
                        accepted_at,
                        accepted_at + _RETENTION_SECONDS,
                        accepted_at + _RETENTION_SECONDS + _TOMBSTONE_RETENTION_SECONDS,
                    ),
                )
        return dict(_ACKNOWLEDGMENT)

    def status(self, capability: str, now: float | None = None) -> dict[str, str]:
        """Return bounded status; all invalid, unknown, and expired lookups coalesce."""
        try:
            normalized_capability = _hex_256(capability, field="capability")
        except FeedbackError:
            return dict(_UNAVAILABLE)
        checked_at = _clock(now)
        capability_verifier = self._capability_verifier(normalized_capability)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            row = db.execute(
                "SELECT state, expires_at FROM reports WHERE capability_verifier=?",
                (capability_verifier,),
            ).fetchone()
        if row is None or row["expires_at"] <= checked_at:
            return dict(_UNAVAILABLE)
        state = row["state"]
        if state not in ("received", "triaged", "closed"):
            return dict(_UNAVAILABLE)
        return {"state": state}

    def remove(
        self,
        capability: str,
        idempotency_key: str | None = None,
        now: float | None = None,
    ) -> dict[str, str]:
        """Revoke status, erase primary content, and schedule private deletion.

        Invalid, unknown, already removed, and valid requests intentionally return
        the same response.  Human-gesture enforcement belongs to the trusted local
        caller; this capability operation is never exposed as an MCP authority input.
        """
        checked_at = _clock(now)
        try:
            normalized = _hex_256(capability, field="capability")
            normalized_idempotency = (
                None
                if idempotency_key is None
                else _hex_256(idempotency_key, field="idempotency_key")
            )
        except FeedbackError:
            return dict(_REMOVAL_REQUESTED)
        verifier = self._capability_verifier(normalized)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            row = db.execute(
                "SELECT idempotency_key FROM reports WHERE capability_verifier=?",
                (verifier,),
            ).fetchone()
            if row is None:
                if normalized_idempotency is not None:
                    report_for_idempotency = db.execute(
                        """SELECT capability_verifier FROM reports
                           WHERE idempotency_key=?""",
                        (normalized_idempotency,),
                    ).fetchone()
                    if report_for_idempotency is not None:
                        # The capability lookup above found no exact report, so this
                        # idempotency key is bound to a different capability.
                        raise FeedbackError("capability_conflict")
                    existing_tombstone = db.execute(
                        """SELECT idempotency_key,capability_verifier
                           FROM report_tombstones
                           WHERE idempotency_key=? OR capability_verifier=?""",
                        (normalized_idempotency, verifier),
                    ).fetchone()
                    if existing_tombstone is not None:
                        if (
                            existing_tombstone["idempotency_key"]
                            == normalized_idempotency
                            and hmac.compare_digest(
                                existing_tombstone["capability_verifier"], verifier
                            )
                        ):
                            return dict(_REMOVAL_REQUESTED)
                        if existing_tombstone["idempotency_key"] == normalized_idempotency:
                            raise FeedbackError("idempotency_conflict")
                        raise FeedbackError("capability_conflict")
                    retained = db.execute(
                        """SELECT count(*) FROM (
                               SELECT idempotency_key FROM reports
                               UNION SELECT idempotency_key FROM github_outbox
                               UNION SELECT idempotency_key FROM report_tombstones
                           )"""
                    ).fetchone()[0]
                    if retained >= self.max_reports:
                        raise FeedbackError("intake_quota_exceeded")
                    try:
                        db.execute(
                            """INSERT INTO report_tombstones
                                   (idempotency_key,capability_verifier,expires_at)
                               VALUES (?,?,?)""",
                            (
                                normalized_idempotency,
                                verifier,
                                checked_at + _TOMBSTONE_RETENTION_SECONDS,
                            ),
                        )
                    except sqlite3.IntegrityError:
                        raced = db.execute(
                            """SELECT idempotency_key,capability_verifier
                               FROM report_tombstones
                               WHERE idempotency_key=? OR capability_verifier=?""",
                            (normalized_idempotency, verifier),
                        ).fetchone()
                        if (
                            raced is not None
                            and raced["idempotency_key"] == normalized_idempotency
                            and hmac.compare_digest(
                                raced["capability_verifier"], verifier
                            )
                        ):
                            return dict(_REMOVAL_REQUESTED)
                        if raced is not None and raced["idempotency_key"] == normalized_idempotency:
                            raise FeedbackError("idempotency_conflict") from None
                        raise FeedbackError("capability_conflict") from None
                return dict(_REMOVAL_REQUESTED)
            if (
                normalized_idempotency is not None
                and normalized_idempotency != row["idempotency_key"]
            ):
                raise FeedbackError("idempotency_conflict")
            existing_tombstone = db.execute(
                """SELECT idempotency_key,capability_verifier
                   FROM report_tombstones
                   WHERE idempotency_key=? OR capability_verifier=?""",
                (row["idempotency_key"], verifier),
            ).fetchone()
            if existing_tombstone is not None and (
                existing_tombstone["idempotency_key"] != row["idempotency_key"]
                or not hmac.compare_digest(
                    existing_tombstone["capability_verifier"], verifier
                )
            ):
                if existing_tombstone["idempotency_key"] == row["idempotency_key"]:
                    raise FeedbackError("capability_conflict")
                raise FeedbackError("idempotency_conflict")
            outbox = db.execute(
                "SELECT state FROM github_outbox WHERE idempotency_key=?",
                (row["idempotency_key"],),
            ).fetchone()
            if outbox is not None:
                state = outbox["state"]
                if state == "pending":
                    next_state = "expired"
                elif state in ("created", "delete_pending", "deletion_unknown"):
                    next_state = "delete_pending"
                elif state in (
                    "github_delivery_unknown",
                    "removal_reconciliation",
                ):
                    next_state = "removal_reconciliation"
                elif state == "creating":
                    next_state = "creating"
                else:
                    next_state = state
                db.execute(
                    """UPDATE github_outbox
                       SET state=?,removal_requested=1,
                           tombstone_expires_at=MAX(tombstone_expires_at,?)
                       WHERE idempotency_key=?""",
                    (
                        next_state,
                        checked_at + _TOMBSTONE_RETENTION_SECONDS,
                        row["idempotency_key"],
                    ),
                )
            db.execute(
                """INSERT INTO report_tombstones
                       (idempotency_key,capability_verifier,expires_at)
                   VALUES (?,?,?)
                   ON CONFLICT(idempotency_key) DO UPDATE SET
                       expires_at=MAX(expires_at,excluded.expires_at)""",
                (
                    row["idempotency_key"],
                    verifier,
                    checked_at + _TOMBSTONE_RETENTION_SECONDS,
                ),
            )
            db.execute(
                "DELETE FROM reports WHERE idempotency_key=?",
                (row["idempotency_key"],),
            )
        return dict(_REMOVAL_REQUESTED)

    def purge(self, now: float | None = None) -> int:
        """Delete reports whose 90-day retention period has ended."""
        checked_at = _clock(now)
        with self._transaction() as db:
            removed = self._expire_reports(db, checked_at)
            db.execute(
                """DELETE FROM github_outbox
                   WHERE tombstone_expires_at<=?
                     AND state IN ('deleted','github_rejected','expired')""",
                (checked_at,),
            )
            db.execute(
                "DELETE FROM report_tombstones WHERE expires_at<=?", (checked_at,)
            )
            return removed

    def github_retention_health(self, now: float | None = None) -> dict[str, object]:
        """Return safe aggregate overdue cleanup health with no operation identity."""
        checked_at = _clock(now)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            return self._retention_health(db, checked_at)

    def reserve_github_create(
        self, now: float | None = None
    ) -> GitHubCreateOperation | None:
        """Reserve one never-before-attempted create operation."""
        checked_at = _clock(now)
        reservation_id = secrets.token_hex(16)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            row = db.execute(
                """SELECT o.*,r.payload FROM github_outbox o
                   JOIN reports r ON r.idempotency_key=o.idempotency_key
                   WHERE o.state='pending' AND o.removal_requested=0
                   ORDER BY o.accepted_at,o.operation_id LIMIT 1"""
            ).fetchone()
            if row is None:
                return None
            updated = db.execute(
                """UPDATE github_outbox
                   SET state='creating',create_reservation_id=?
                   WHERE operation_id=? AND state='pending'""",
                (reservation_id, row["operation_id"]),
            ).rowcount
            if updated != 1:  # pragma: no cover - BEGIN IMMEDIATE invariant
                return None
            issue = build_issue(decode_payload(row["payload"]), row["marker"])
            if not hmac.compare_digest(issue.content_sha256, row["content_sha256"]):
                raise FeedbackError("github_outbox_content_changed")
            return GitHubCreateOperation(
                row["operation_id"],
                reservation_id,
                row["marker"],
                self._binding_from_row(row),
                issue,
            )

    def finish_github_create(
        self,
        operation: GitHubCreateOperation,
        result: GitHubCreateResult,
        now: float | None = None,
    ) -> dict[str, str]:
        """Finish the exact reserved create without ever retrying ambiguity."""
        _clock(now)
        if type(operation) is not GitHubCreateOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["create_reservation_id"] != operation.reservation_id
                or row["state"] not in ("creating", "removal_reconciliation")
            ):
                raise FeedbackError("stale_github_operation")
            binding = self._binding_from_row(row)
            operation_matches = (
                operation.marker == row["marker"]
                and operation.binding == binding
                and operation.issue.content_sha256 == row["content_sha256"]
            )
            if not operation_matches:
                raise FeedbackError("stale_github_operation")
            state = "unknown"
            evidence = None
            if type(result) is GitHubCreateResult:
                state = result.state
                evidence = result.issue
            matched = (
                state == "created"
                and type(evidence) is GitHubIssueEvidence
                and issue_matches(
                    evidence, binding, row["marker"], row["content_sha256"]
                )
            )
            removed = bool(row["removal_requested"])
            if matched:
                next_state = "delete_pending" if removed else "created"
                issue_node_id = evidence.issue_node_id
            elif state == "rejected" and not removed:
                next_state = "github_rejected"
                issue_node_id = None
            elif state == "rejected" and removed:
                next_state = "expired"
                issue_node_id = None
            else:
                next_state = (
                    "removal_reconciliation" if removed else "github_delivery_unknown"
                )
                issue_node_id = None
            db.execute(
                """UPDATE github_outbox
                   SET state=?,issue_node_id=?,create_reservation_id=NULL
                   WHERE operation_id=?""",
                (next_state, issue_node_id, operation.operation_id),
            )
        return {"state": next_state}

    def reserve_github_reconciliation(
        self, now: float | None = None
    ) -> GitHubReconcileOperation | None:
        checked_at = _clock(now)
        reservation_id = secrets.token_hex(16)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            row = db.execute(
                """SELECT * FROM github_outbox
                   WHERE state IN ('github_delivery_unknown','removal_reconciliation')
                     AND reconcile_reservation_id IS NULL
                   ORDER BY reconcile_attempts,accepted_at,operation_id LIMIT 1"""
            ).fetchone()
            if row is None:
                return None
            db.execute(
                """UPDATE github_outbox
                   SET reconcile_reservation_id=?,reconcile_attempts=reconcile_attempts+1
                   WHERE operation_id=?""",
                (reservation_id, row["operation_id"]),
            )
            return GitHubReconcileOperation(
                row["operation_id"],
                reservation_id,
                row["marker"],
                self._binding_from_row(row),
                row["content_sha256"],
            )

    def finish_github_reconciliation(
        self,
        operation: GitHubReconcileOperation,
        evidence: GitHubReadEvidence,
        now: float | None = None,
    ) -> dict[str, str]:
        _clock(now)
        if type(operation) is not GitHubReconcileOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["reconcile_reservation_id"] != operation.reservation_id
                or row["state"]
                not in ("github_delivery_unknown", "removal_reconciliation")
                or operation.marker != row["marker"]
                or operation.binding != self._binding_from_row(row)
                or operation.content_sha256 != row["content_sha256"]
            ):
                raise FeedbackError("stale_github_operation")
            matches: list[GitHubIssueEvidence] = []
            if type(evidence) is GitHubReadEvidence and evidence.complete is True:
                matches = [
                    issue
                    for issue in evidence.issues
                    if type(issue) is GitHubIssueEvidence and issue.marker == row["marker"]
                ]
            exact = (
                len(matches) == 1
                and issue_matches(
                    matches[0],
                    self._binding_from_row(row),
                    row["marker"],
                    row["content_sha256"],
                )
            )
            if exact:
                next_state = (
                    "delete_pending" if row["removal_requested"] else "created"
                )
                issue_node_id = matches[0].issue_node_id
            else:
                next_state = (
                    "removal_reconciliation"
                    if row["removal_requested"]
                    else "github_delivery_unknown"
                )
                issue_node_id = None
            db.execute(
                """UPDATE github_outbox
                   SET state=?,issue_node_id=?,reconcile_reservation_id=NULL
                   WHERE operation_id=?""",
                (next_state, issue_node_id, operation.operation_id),
            )
        return {"state": next_state}

    def recover_interrupted_github_create(
        self, operation: GitHubCreateOperation, now: float | None = None
    ) -> dict[str, str]:
        """Recover only after the exact create owner is independently known dead."""
        _clock(now)
        if type(operation) is not GitHubCreateOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["state"] != "creating"
                or row["create_reservation_id"] != operation.reservation_id
                or operation.marker != row["marker"]
                or operation.binding != self._binding_from_row(row)
                or operation.issue.content_sha256 != row["content_sha256"]
            ):
                raise FeedbackError("stale_github_operation")
            next_state = (
                "removal_reconciliation"
                if row["removal_requested"]
                else "github_delivery_unknown"
            )
            db.execute(
                """UPDATE github_outbox SET state=?,create_reservation_id=NULL
                   WHERE operation_id=?""",
                (next_state, operation.operation_id),
            )
        return {"state": next_state}

    def recover_interrupted_github_reconciliation(
        self, operation: GitHubReconcileOperation, now: float | None = None
    ) -> dict[str, str]:
        """Release an exact dead reconciliation owner; never infer from elapsed time."""
        _clock(now)
        if type(operation) is not GitHubReconcileOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["reconcile_reservation_id"] != operation.reservation_id
                or row["state"]
                not in ("github_delivery_unknown", "removal_reconciliation")
                or operation.marker != row["marker"]
                or operation.binding != self._binding_from_row(row)
                or operation.content_sha256 != row["content_sha256"]
            ):
                raise FeedbackError("stale_github_operation")
            db.execute(
                """UPDATE github_outbox SET reconcile_reservation_id=NULL
                   WHERE operation_id=?""",
                (operation.operation_id,),
            )
            state = row["state"]
        return {"state": state}

    def reserve_github_delete(
        self, now: float | None = None
    ) -> GitHubDeleteOperation | None:
        checked_at = _clock(now)
        reservation_id = secrets.token_hex(16)
        with self._transaction() as db:
            self._expire_reports(db, checked_at)
            row = db.execute(
                """SELECT * FROM github_outbox
                   WHERE state IN ('delete_pending','deletion_unknown')
                     AND issue_node_id IS NOT NULL
                   ORDER BY delete_attempts,accepted_at,operation_id LIMIT 1"""
            ).fetchone()
            if row is None:
                return None
            db.execute(
                """UPDATE github_outbox
                   SET state='deleting',delete_reservation_id=?,
                       delete_attempts=delete_attempts+1
                   WHERE operation_id=?""",
                (reservation_id, row["operation_id"]),
            )
            return GitHubDeleteOperation(
                row["operation_id"],
                reservation_id,
                self._binding_from_row(row),
                row["issue_node_id"],
            )

    def finish_github_delete(
        self,
        operation: GitHubDeleteOperation,
        outcome: str,
        now: float | None = None,
    ) -> dict[str, str]:
        _clock(now)
        if type(operation) is not GitHubDeleteOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["state"] != "deleting"
                or row["delete_reservation_id"] != operation.reservation_id
                or operation.binding != self._binding_from_row(row)
                or operation.issue_node_id != row["issue_node_id"]
            ):
                raise FeedbackError("stale_github_operation")
            next_state = "deleted" if outcome == "deleted" else "deletion_unknown"
            db.execute(
                """UPDATE github_outbox SET state=?,delete_reservation_id=NULL
                   WHERE operation_id=?""",
                (next_state, operation.operation_id),
            )
        return {"state": next_state}

    def recover_interrupted_github_delete(
        self, operation: GitHubDeleteOperation, now: float | None = None
    ) -> dict[str, str]:
        """Recover only after the exact deletion owner is independently known dead."""
        _clock(now)
        if type(operation) is not GitHubDeleteOperation:
            raise FeedbackError("invalid_github_operation")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM github_outbox WHERE operation_id=?",
                (operation.operation_id,),
            ).fetchone()
            if (
                row is None
                or row["state"] != "deleting"
                or row["delete_reservation_id"] != operation.reservation_id
                or operation.binding != self._binding_from_row(row)
                or operation.issue_node_id != row["issue_node_id"]
            ):
                raise FeedbackError("stale_github_operation")
            db.execute(
                """UPDATE github_outbox
                   SET state='deletion_unknown',delete_reservation_id=NULL
                   WHERE operation_id=?""",
                (operation.operation_id,),
            )
        return {"state": "deletion_unknown"}

    def recover_interrupted_github_workers(
        self, now: float | None = None
    ) -> dict[str, int]:
        """Recover durable reservations after all prior owners are proven dead.

        This is a trusted startup primitive, not a timer or liveness heuristic.  A
        caller must establish exclusive ownership of the prior worker process before
        invoking it.  No public HTTP, MCP, or sender-controlled input may call it.
        """
        _clock(now)
        with self._transaction() as db:
            creating = db.execute(
                "SELECT operation_id,removal_requested FROM github_outbox WHERE state='creating'"
            ).fetchall()
            for row in creating:
                db.execute(
                    """UPDATE github_outbox SET state=?,create_reservation_id=NULL
                       WHERE operation_id=?""",
                    (
                        "removal_reconciliation"
                        if row["removal_requested"]
                        else "github_delivery_unknown",
                        row["operation_id"],
                    ),
                )
            reconciliation_count = db.execute(
                """UPDATE github_outbox SET reconcile_reservation_id=NULL
                   WHERE reconcile_reservation_id IS NOT NULL
                     AND state IN ('github_delivery_unknown','removal_reconciliation')"""
            ).rowcount
            deletion_count = db.execute(
                """UPDATE github_outbox
                   SET state='deletion_unknown',delete_reservation_id=NULL
                   WHERE state='deleting'"""
            ).rowcount
        return {
            "create": len(creating),
            "reconcile": reconciliation_count,
            "delete": deletion_count,
        }
