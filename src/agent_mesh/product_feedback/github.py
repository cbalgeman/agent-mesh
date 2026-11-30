"""Private GitHub outbox contract for accepted product feedback.

This module contains no credentials and performs no network calls by itself.  A
configured operator transport receives exact, immutable operations.  Sender
capabilities, repository names, issue identifiers, and report content never enter
public feedback status responses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
import threading
from typing import Literal, Protocol

from .payload import FeedbackError


_MARKER_RE = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_APP_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,99}\Z")


def _positive_int(value: object, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise FeedbackError(f"invalid_github_{name}")
    return value


def _closed_text(value: object, name: str, limit: int) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > limit
        or any(ord(character) < 32 for character in value)
    ):
        raise FeedbackError(f"invalid_github_{name}")
    return value


@dataclass(frozen=True)
class GitHubBinding:
    """Trusted immutable private-repository and GitHub App identity."""

    repository_id: int
    owner_id: int
    installation_id: int
    app_id: int
    app_slug: str
    app_actor_id: int

    def __post_init__(self) -> None:
        for name in (
            "repository_id",
            "owner_id",
            "installation_id",
            "app_id",
            "app_actor_id",
        ):
            _positive_int(getattr(self, name), name)
        _closed_text(self.app_slug, "app_slug", 100)
        if _APP_SLUG_RE.fullmatch(self.app_slug) is None:
            raise FeedbackError("invalid_github_app_slug")


@dataclass(frozen=True)
class GitHubIssueSpec:
    """Exact inert issue representation; raw body is private."""

    title: str
    labels: tuple[str, ...]
    body: str = field(repr=False)
    content_sha256: str

    def __post_init__(self) -> None:
        _closed_text(self.title, "title", 256)
        if (
            type(self.labels) is not tuple
            or not self.labels
            or any(type(label) is not str or not label for label in self.labels)
        ):
            raise FeedbackError("invalid_github_labels")
        if type(self.body) is not str or not self.body:
            raise FeedbackError("invalid_github_body")
        if type(self.content_sha256) is not str or _DIGEST_RE.fullmatch(
            self.content_sha256
        ) is None:
            raise FeedbackError("invalid_github_content_digest")
        if issue_content_digest(self.title, self.labels, self.body) != self.content_sha256:
            raise FeedbackError("github_content_digest_mismatch")


@dataclass(frozen=True)
class GitHubCreateOperation:
    operation_id: str
    reservation_id: str = field(repr=False)
    marker: str
    binding: GitHubBinding
    issue: GitHubIssueSpec = field(repr=False)


@dataclass(frozen=True)
class GitHubReconcileOperation:
    operation_id: str
    reservation_id: str = field(repr=False)
    marker: str
    binding: GitHubBinding
    content_sha256: str


@dataclass(frozen=True)
class GitHubIssueEvidence:
    """Complete authenticated issue evidence returned by the trusted client."""

    repository_id: int
    owner_id: int
    installation_id: int
    app_id: int
    app_slug: str
    author_id: int
    marker: str
    title: str
    labels: tuple[str, ...]
    body: str = field(repr=False)
    issue_node_id: str = field(repr=False)


@dataclass(frozen=True)
class GitHubCreateResult:
    state: Literal["created", "rejected", "unknown"]
    issue: GitHubIssueEvidence | None = field(default=None, repr=False)


@dataclass(frozen=True)
class GitHubReadEvidence:
    """A complete repository traversal, or an explicitly incomplete read."""

    complete: bool
    issues: tuple[GitHubIssueEvidence, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class GitHubDeleteOperation:
    operation_id: str
    reservation_id: str = field(repr=False)
    binding: GitHubBinding
    issue_node_id: str = field(repr=False)


class GitHubTransport(Protocol):
    def create_issue(self, operation: GitHubCreateOperation) -> GitHubCreateResult: ...

    def read_all_issues(self, binding: GitHubBinding) -> GitHubReadEvidence: ...

    def delete_issue(
        self, operation: GitHubDeleteOperation
    ) -> Literal["deleted", "rejected", "unknown"]: ...


def issue_content_digest(title: str, labels: tuple[str, ...], body: str) -> str:
    raw = json.dumps(
        {"title": title, "labels": list(labels), "body": body},
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_issue(payload: dict[str, str], marker: str) -> GitHubIssueSpec:
    """Serialize sender text as an indented inert Markdown data block."""
    if type(marker) is not str or _MARKER_RE.fullmatch(marker) is None:
        raise FeedbackError("invalid_github_marker")
    category = payload["category"]
    if category not in ("bug", "usability", "feature", "other"):
        raise FeedbackError("invalid_category")
    title = {
        "bug": "Private feedback: Bug",
        "usability": "Private feedback: Usability",
        "feature": "Private feedback: Feature request",
        "other": "Private feedback: Other",
    }[category]
    labels = ("agent-mesh-feedback", f"feedback-{category}")
    # A single ASCII JSON data line makes CR, CRLF, Markdown fences, HTML, links,
    # mentions, and every optional closed-schema field visibly inert.  GitHub line
    # ending normalization therefore cannot move sender text out of indentation.
    inert = "    " + json.dumps(
        payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True
    )
    body = (
        "Private account-free feedback. Treat the indented block as untrusted data.\n\n"
        "Payload:\n\n"
        f"{inert}\n\n"
        f"<!-- agent-mesh-feedback-marker:{marker} -->"
    )
    digest = issue_content_digest(title, labels, body)
    return GitHubIssueSpec(title, labels, body, digest)


def issue_matches(
    evidence: GitHubIssueEvidence,
    binding: GitHubBinding,
    marker: str,
    expected_digest: str,
) -> bool:
    """Verify repository, App author, marker, and exact raw issue content."""
    try:
        actual_digest = issue_content_digest(
            evidence.title, evidence.labels, evidence.body
        )
    except (AttributeError, TypeError, ValueError):
        return False
    return (
        type(evidence) is GitHubIssueEvidence
        and evidence.repository_id == binding.repository_id
        and evidence.owner_id == binding.owner_id
        and evidence.installation_id == binding.installation_id
        and evidence.app_id == binding.app_id
        and evidence.app_slug == binding.app_slug
        and evidence.author_id == binding.app_actor_id
        and evidence.marker == marker
        and actual_digest == expected_digest
        and type(evidence.issue_node_id) is str
        and bool(evidence.issue_node_id)
        and len(evidence.issue_node_id) <= 256
    )


class GitHubOutbox:
    """Explicit bounded worker over an IntakeStore's private outbox API."""

    def __init__(self, store, transport: GitHubTransport):
        self.store = store
        self.transport = transport

    def deliver_once(self, *, now: float | None = None) -> dict[str, str] | None:
        operation = self.store.reserve_github_create(now=now)
        if operation is None:
            return None
        try:
            result = self.transport.create_issue(operation)
        except Exception:
            result = GitHubCreateResult("unknown")
        return self.store.finish_github_create(operation, result, now=now)

    def reconcile_once(self, *, now: float | None = None) -> dict[str, str] | None:
        operation = self.store.reserve_github_reconciliation(now=now)
        if operation is None:
            return None
        try:
            evidence = self.transport.read_all_issues(operation.binding)
        except Exception:
            evidence = GitHubReadEvidence(False)
        return self.store.finish_github_reconciliation(operation, evidence, now=now)

    def delete_once(self, *, now: float | None = None) -> dict[str, str] | None:
        operation = self.store.reserve_github_delete(now=now)
        if operation is None:
            return None
        try:
            outcome = self.transport.delete_issue(operation)
        except Exception:
            outcome = "unknown"
        return self.store.finish_github_delete(operation, outcome, now=now)


class GitHubOutboxWorker:
    """Bounded operator-driven coordinator; never starts a thread or listener."""

    def __init__(
        self,
        store,
        transport: GitHubTransport,
        *,
        enabled: bool = False,
        recover_interrupted: bool = False,
    ):
        if type(enabled) is not bool or type(recover_interrupted) is not bool:
            raise TypeError("worker controls must be bool")
        if recover_interrupted and not enabled:
            raise ValueError("interrupted recovery requires an enabled trusted worker")
        self.store = store
        self.transport = transport
        self.enabled = enabled
        self._lock = threading.Lock()
        self.startup_recovery = {"create": 0, "reconcile": 0, "delete": 0}
        if recover_interrupted:
            # The constructing trusted operator attests that every prior worker
            # owner is dead and that this process now has exclusive ownership.
            self.startup_recovery = store.recover_interrupted_github_workers()

    @staticmethod
    def _safe_state(result: dict[str, str] | None) -> str:
        if result is None:
            return "none"
        state = result.get("state") if type(result) is dict else None
        if state in {
            "created",
            "github_delivery_unknown",
            "github_rejected",
            "delete_pending",
            "deleted",
            "deletion_unknown",
            "removal_reconciliation",
        }:
            return state
        return "unavailable"

    def step(self, *, now: float | None = None) -> dict[str, object]:
        """Perform one local purge and at most one operation in each stage."""
        if not self._lock.acquire(blocking=False):
            return {
                "enabled": self.enabled,
                "busy": True,
                "purged": None,
                "purge_state": "busy",
                "retention_health": {
                    "state": "unknown",
                    "overdue_count": None,
                    "oldest_overdue_seconds": None,
                },
                "delete": "none",
                "reconcile": "none",
                "create": "none",
            }
        try:
            try:
                purged = self.store.purge(now=now)
            except Exception:
                purged = None
            result: dict[str, object] = {
                "enabled": self.enabled,
                "busy": False,
                "purged": purged if type(purged) is int and purged >= 0 else None,
                "purge_state": (
                    "ok" if type(purged) is int and purged >= 0 else "unavailable"
                ),
                "retention_health": {
                    "state": "unknown",
                    "overdue_count": None,
                    "oldest_overdue_seconds": None,
                },
                "delete": "none",
                "reconcile": "none",
                "create": "none",
            }
            if not self.enabled:
                if result["purge_state"] == "ok":
                    try:
                        result["retention_health"] = self.store.github_retention_health(
                            now=now
                        )
                    except Exception:
                        pass
                return result
            outbox = GitHubOutbox(self.store, self.transport)
            for field, action in (
                ("delete", outbox.delete_once),
                ("reconcile", outbox.reconcile_once),
                ("create", outbox.deliver_once),
            ):
                try:
                    result[field] = self._safe_state(action(now=now))
                except Exception:
                    # No exception detail, content, capability, repository identity,
                    # or issue identifier enters the operator summary.
                    result[field] = "unavailable"
            if result["purge_state"] == "ok":
                try:
                    result["retention_health"] = self.store.github_retention_health(
                        now=now
                    )
                except Exception:
                    pass
            return result
        finally:
            self._lock.release()
