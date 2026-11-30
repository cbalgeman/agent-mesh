"""Inactive GitHub HTTP adapter. No credentials, endpoint configuration or daemon.

Only a trusted server-side credential provider may supply scoped installation
credentials. Actual permission, rendering and retention proof remains a deployment
requirement. Never construct this adapter from client/MCP report fields.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import http.client
import json
import math
import re
import ssl
import threading
import time

from .delivery import _ResponseDeadline
from .github import (
    GitHubBinding, GitHubCreateResult, GitHubIssueEvidence, GitHubReadEvidence,
)
from .payload import FeedbackError

_API_VERSION = "2026-03-10"
_MAX_RESPONSE = 4 * 1024 * 1024
_SEGMENT = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
_MARKER = re.compile(r"\n\n<!-- agent-mesh-feedback-marker:([0-9a-f]{32}) -->\Z")


@dataclass(frozen=True)
class GitHubCredential:
    binding: GitHubBinding
    expires_at: float
    token: str = field(repr=False)


def _token(value):
    if (type(value) is not str or not 1 <= len(value) <= 16384
            or not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value)):
        raise FeedbackError("github_credentials_unavailable")
    return value


def _closed_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    def invalid(_):
        raise ValueError()
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


class _GitHubHTTP:
    def __init__(self):
        self._cooldown_until = 0.0
        self._cooldown_lock = threading.Lock()

    def request(self, method, route, token, body=None, *, expected_status=200):
        _token(token)
        with self._cooldown_lock:
            if time.monotonic() < self._cooldown_until:
                raise FeedbackError("github_rate_limited")
        encoded = None if body is None else json.dumps(
            body, ensure_ascii=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        connection = http.client.HTTPSConnection(
            "api.github.com", 443, timeout=10, context=ssl.create_default_context()
        )
        deadline = _ResponseDeadline(connection)
        try:
            connection.request(method, route, body=encoded, headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/vnd.github.raw+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": _API_VERSION,
                "User-Agent": "agent-mesh-private-feedback",
            })
            deadline.capture_socket()
            response = connection.getresponse()
            if response.status in (403, 429):
                delay = 60.0
                retry = response.getheader("Retry-After", "")
                reset = response.getheader("X-RateLimit-Reset", "")
                if retry.isascii() and retry.isdigit() and len(retry) <= 8:
                    delay = max(delay, float(retry))
                if reset.isascii() and reset.isdigit() and len(reset) <= 12:
                    delay = max(delay, float(reset) - time.time())
                with self._cooldown_lock:
                    self._cooldown_until = max(self._cooldown_until, time.monotonic() + delay)
            if response.status != expected_status:
                # Includes redirects; never follow a provider-controlled URL or echo errors.
                raise FeedbackError("github_request_unavailable")
            if response.getheader("Content-Type", "").split(";")[0].strip() != "application/json":
                raise FeedbackError("github_response_invalid")
            raw = response.read(_MAX_RESPONSE + 1)
            if len(raw) > _MAX_RESPONSE:
                raise FeedbackError("github_response_invalid")
            return _closed_json(raw), response.getheader("Link", "")
        except FeedbackError:
            raise
        except Exception:
            raise FeedbackError("github_request_unavailable") from None
        finally:
            deadline.cancel()
            connection.close()


def _repo_matches(repo, binding):
    return (type(repo) is dict and type(repo.get("id")) is int
            and repo["id"] == binding.repository_id and repo.get("private") is True
            and type(repo.get("owner")) is dict and type(repo["owner"].get("id")) is int
            and repo["owner"]["id"] == binding.owner_id)


class GitHubAppCredentialProvider:
    """Mint narrow tokens using an operator-supplied private JWT signer.

    The signer is an internal dependency, never user input or a bundled key. It
    must sign for the configured app with a bounded validity period. Provider
    identity and installation ownership are independently checked against GitHub.
    No token is written to disk or exposed in a public result.
    """
    def __init__(self, binding: GitHubBinding, jwt_signer):
        self.binding = binding
        self._signer = jwt_signer
        self._http = _GitHubHTTP()

    def __call__(self):
        try:
            jwt = _token(self._signer())
            app, _ = self._http.request("GET", "/app", jwt)
            if (type(app) is not dict or type(app.get("id")) is not int
                    or app["id"] != self.binding.app_id or app.get("slug") != self.binding.app_slug):
                raise FeedbackError("github_binding_changed")
            installation, _ = self._http.request(
                "GET", f"/app/installations/{self.binding.installation_id}", jwt
            )
            if (type(installation) is not dict
                    or installation.get("id") != self.binding.installation_id
                    or installation.get("app_id") != self.binding.app_id
                    or installation.get("suspended_at") is not None
                    or type(installation.get("account")) is not dict
                    or installation["account"].get("id") != self.binding.owner_id):
                raise FeedbackError("github_binding_changed")
            minted, _ = self._http.request(
                "POST", f"/app/installations/{self.binding.installation_id}/access_tokens", jwt,
                {"repository_ids": [self.binding.repository_id],
                 "permissions": {"issues": "write", "metadata": "read"}}, expected_status=201,
            )
            if (type(minted) is not dict
                    or minted.get("permissions") != {"issues": "write", "metadata": "read"}
                    or type(minted.get("repositories")) is not list
                    or len(minted["repositories"]) != 1
                    or not _repo_matches(minted["repositories"][0], self.binding)):
                raise FeedbackError("github_credentials_unavailable")
            expires = datetime.fromisoformat(minted["expires_at"].replace("Z", "+00:00"))
            if expires.tzinfo is None:
                raise ValueError()
            timestamp = expires.timestamp()
            if not time.time() + 10 < timestamp <= time.time() + 3610:
                raise ValueError()
            return GitHubCredential(self.binding, timestamp, _token(minted["token"]))
        except FeedbackError:
            raise
        except Exception:
            raise FeedbackError("github_credentials_unavailable") from None


class GitHubHttpTransport:
    def __init__(self, binding: GitHubBinding, credential_provider, *, deletion_provider=None):
        self.binding = binding
        self._provider = credential_provider
        self._deletion_provider = deletion_provider
        self._http = _GitHubHTTP()

    def _context(self, binding, *, deletion=False):
        if binding != self.binding:
            raise FeedbackError("github_binding_changed")
        provider = self._deletion_provider if deletion else self._provider
        if provider is None:
            raise FeedbackError("github_deletion_unconfigured")
        credential = provider()
        if (not isinstance(credential, GitHubCredential) or credential.binding != binding
                or type(credential.expires_at) not in (int, float)
                or not math.isfinite(credential.expires_at)
                or not time.time() + 5 < credential.expires_at <= time.time() + 3610):
            raise FeedbackError("github_credentials_unavailable")
        token = _token(credential.token)
        result, link = self._http.request("GET", "/installation/repositories?per_page=100", token)
        if (type(result) is not dict or type(result.get("total_count")) is not int
                or result["total_count"] != 1 or link
                or type(result.get("repositories")) is not list or len(result["repositories"]) != 1):
            raise FeedbackError("github_binding_changed")
        repo = result["repositories"][0]
        if (not _repo_matches(repo, binding) or repo.get("has_issues") is not True
                or repo.get("archived") is not False or repo.get("disabled") is not False):
            raise FeedbackError("github_binding_changed")
        owner, name = repo["owner"].get("login"), repo.get("name")
        if (type(owner) is not str or type(name) is not str or not _SEGMENT.fullmatch(owner)
                or not _SEGMENT.fullmatch(name) or owner in (".", "..") or name in (".", "..")):
            raise FeedbackError("github_binding_changed")
        return token, f"/repos/{owner}/{name}", owner + "/" + name

    def _evidence(self, raw, binding):
        if type(raw) is not dict or "pull_request" in raw:
            raise FeedbackError("github_response_invalid")
        author = raw.get("user")
        app = raw.get("performed_via_github_app")
        if (type(author) is not dict or type(author.get("id")) is not int
                or type(raw.get("node_id")) is not str or not raw["node_id"]
                or type(raw.get("title")) is not str or type(raw.get("body")) is not str
                or type(raw.get("labels")) is not list):
            raise FeedbackError("github_response_invalid")
        labels = []
        for label in raw["labels"]:
            if type(label) is not dict or type(label.get("name")) is not str:
                raise FeedbackError("github_response_invalid")
            labels.append(label["name"])
        markers = _MARKER.findall(raw["body"])
        marker = markers[0] if len(markers) == 1 else ""
        actor_id = author["id"]
        if (author.get("type") != "Bot" or author.get("login") != binding.app_slug + "[bot]"
                or (app is not None and (type(app) is not dict
                    or app.get("id") != binding.app_id or app.get("slug") != binding.app_slug))):
            actor_id = -1  # A non-matching author never becomes app-authored evidence.
        return GitHubIssueEvidence(
            repository_id=binding.repository_id, owner_id=binding.owner_id,
            installation_id=binding.installation_id, app_id=binding.app_id,
            app_slug=binding.app_slug, author_id=actor_id, marker=marker,
            title=raw["title"], labels=tuple(sorted(labels)), body=raw["body"],
            issue_node_id=raw["node_id"],
        )

    def create_issue(self, operation):
        try:
            token, route, _ = self._context(operation.binding)
        except Exception:
            return GitHubCreateResult("rejected", None)
        try:
            raw, _ = self._http.request("POST", route + "/issues", token, {
                "title": operation.issue.title, "labels": list(operation.issue.labels),
                "body": operation.issue.body,
            }, expected_status=201)
            return GitHubCreateResult("created", self._evidence(raw, operation.binding))
        except Exception:
            # Every failure after request entry is ambiguous; there is no POST retry loop.
            return GitHubCreateResult("unknown", None)

    def read_all_issues(self, binding):
        issues = []
        try:
            token, route, _ = self._context(binding)
            for page in range(1, 12):
                raw, link = self._http.request(
                    "GET", route + f"/issues?state=all&sort=created&direction=asc&per_page=100&page={page}", token
                )
                if type(raw) is not list or len(raw) > 100:
                    raise FeedbackError("github_response_invalid")
                for item in raw:
                    if type(item) is not dict:
                        raise FeedbackError("github_response_invalid")
                    if "pull_request" not in item:
                        issues.append(self._evidence(item, binding))
                if link and any(not re.fullmatch(
                    r'<[^<>]+>; rel="(?:next|prev|first|last)"', part.strip()
                ) for part in link.split(",")):
                    raise FeedbackError("github_response_invalid")
                if 'rel="next"' not in link and len(raw) < 100:
                    # Re-check repository privacy/identity after traversal as well.
                    self._context(binding)
                    return GitHubReadEvidence(True, tuple(issues))
                # Never follow provider Link URLs; advance a locally constructed page.
            return GitHubReadEvidence(False, ())
        except Exception:
            return GitHubReadEvidence(False, ())

    def delete_issue(self, operation):
        try:
            token, _, full_name = self._context(operation.binding, deletion=True)
            node_id = operation.issue_node_id
            if type(node_id) is not str or not 1 <= len(node_id) <= 200:
                return "rejected"
            value, _ = self._http.request("POST", "/graphql", token, {
                "query": "query($id:ID!){node(id:$id){... on Issue{id repository{databaseId nameWithOwner isPrivate}}}}",
                "variables": {"id": node_id},
            })
            node = value.get("data", {}).get("node") if type(value) is dict else None
            if (value.get("errors") or type(node) is not dict or node.get("id") != node_id
                    or type(node.get("repository")) is not dict
                    or node["repository"].get("databaseId") != operation.binding.repository_id
                    or node["repository"].get("nameWithOwner") != full_name
                    or node["repository"].get("isPrivate") is not True):
                return "unknown"
            result, _ = self._http.request("POST", "/graphql", token, {
                "query": "mutation($id:ID!){deleteIssue(input:{issueId:$id}){repository{databaseId isPrivate}}}",
                "variables": {"id": node_id},
            })
            repo = result.get("data", {}).get("deleteIssue", {}).get("repository")
            if (result.get("errors") or type(repo) is not dict
                    or repo.get("databaseId") != operation.binding.repository_id
                    or repo.get("isPrivate") is not True):
                return "unknown"
            return "deleted"
        except Exception:
            return "unknown"
