"""Private intake WSGI boundary for a separately configured HTTPS gateway.

No listener, default deployment, operator route, logging or forwarding is provided.
The trusted gateway must enforce TLS, header uniqueness, request deadlines and
concurrency. It must not derive wsgi.url_scheme from untrusted forwarded headers.
"""

from __future__ import annotations

import json
import re
import threading
import time

from .intake import IntakeStore
from .payload import FeedbackError, MAX_BODY_BYTES


class IntakeApplication:
    def __init__(self, store: IntakeStore, *, requests_per_minute: int = 60):
        if type(requests_per_minute) is not int or not 1 <= requests_per_minute <= 10000:
            raise FeedbackError("invalid_request_limit")
        self.store = store
        self.requests_per_minute = requests_per_minute
        self.enabled = False  # Explicit operator activation required, including tests.
        self.removal_enabled = False  # Can remain available during an intake shutdown.
        self._lock = threading.Lock()
        self._window = time.monotonic()
        self._count = 0

    def __call__(self, environ, start_response):
        def respond(status, body):
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers = [("Content-Type", "application/json"),
                       ("Content-Length", str(len(raw))), ("Cache-Control", "no-store"),
                       ("X-Content-Type-Options", "nosniff"),
                       ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")]
            if status.startswith("429"):
                headers.append(("Retry-After", "60"))
            start_response(status, headers)
            return [raw]

        path = environ.get("PATH_INFO")
        if not self.enabled and not (path == "/v1/feedback/remove" and self.removal_enabled):
            return respond("503 Service Unavailable", {"error": "intake_disabled"})
        if environ.get("wsgi.url_scheme") != "https":
            return respond("400 Bad Request", {"error": "https_required"})
        with self._lock:
            now = time.monotonic()
            if now - self._window >= 60:
                self._window, self._count = now, 0
            if self._count >= self.requests_per_minute:
                return respond("429 Too Many Requests", {"error": "rate_limited"})
            self._count += 1
        if path not in ("/v1/feedback", "/v1/feedback/status", "/v1/feedback/remove"):
            return respond("404 Not Found", {"error": "not_found"})
        if environ.get("REQUEST_METHOD") != "POST":
            return respond("405 Method Not Allowed", {"error": "method_not_allowed"})
        # No browser write surface, cookies, URL credentials, query data or chunked
        # ambiguity. TLS gateway must reject duplicate headers before WSGI mapping.
        if (environ.get("QUERY_STRING") or environ.get("HTTP_COOKIE")
                or environ.get("HTTP_ORIGIN") or environ.get("HTTP_TRANSFER_ENCODING")):
            return respond("400 Bad Request", {"error": "invalid_request"})
        length_text = environ.get("CONTENT_LENGTH", "")
        if not isinstance(length_text, str) or not length_text.isascii() or not length_text.isdigit():
            return respond("400 Bad Request", {"error": "invalid_length"})
        if len(length_text) > 8 or int(length_text) > MAX_BODY_BYTES:
            return respond("413 Payload Too Large", {"error": "body_limit"})
        length = int(length_text)
        auth = environ.get("HTTP_AUTHORIZATION", "")
        capability = auth[7:] if isinstance(auth, str) and auth.startswith("Bearer ") else ""
        try:
            if path in ("/v1/feedback/status", "/v1/feedback/remove"):
                if length != 0:
                    return respond("400 Bad Request", {"error": "invalid_request"})
                if path == "/v1/feedback/remove":
                    operation_key = environ.get("HTTP_IDEMPOTENCY_KEY")
                    if (type(operation_key) is not str
                            or re.fullmatch(r"[0-9a-fA-F]{64}", operation_key) is None
                            or re.fullmatch(r"[0-9a-fA-F]{64}", capability) is None):
                        return respond("400 Bad Request", {"error": "invalid_request"})
                    return respond("202 Accepted", self.store.remove(capability, operation_key))
                return respond("200 OK", self.store.status(capability))
            if environ.get("CONTENT_TYPE") != "application/json":
                return respond("415 Unsupported Media Type", {"error": "content_type"})
            raw = environ["wsgi.input"].read(length)
            if type(raw) is not bytes or len(raw) != length:
                return respond("400 Bad Request", {"error": "incomplete_body"})
            result = self.store.accept(raw, environ.get("HTTP_IDEMPOTENCY_KEY"), capability)
            return respond("202 Accepted", result)
        except FeedbackError as exc:
            code = str(exc)
            if code == "removal_unavailable":
                return respond("503 Service Unavailable", {"error": "removal_unavailable"})
            if code == "retention_unavailable":
                return respond("503 Service Unavailable", {"error": "intake_unavailable"})
            if code == "intake_quota_exceeded":
                return respond("429 Too Many Requests", {"error": "capacity_limited"})
            if code in ("idempotency_conflict", "capability_conflict", "report_removed"):
                return respond("409 Conflict", {"error": "report_conflict"})
            return respond("400 Bad Request", {"error": "invalid_request"})
        except Exception:
            # No exception strings, submitted content, secrets or header values.
            return respond("503 Service Unavailable", {"error": "intake_unavailable"})
