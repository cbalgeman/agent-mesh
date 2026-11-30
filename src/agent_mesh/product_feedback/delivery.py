"""Explicit feedback delivery; no background work and no automatic activation.

The HTTPS adapter deliberately bypasses ambient proxies/cookies and redirects.
Tests inject a transport; there is no insecure production URL option.
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
from typing import Protocol
from urllib.parse import urlsplit

from .payload import FeedbackError
from .store import Destination, DraftStore, StatusCredentials, Transmission

MAX_RESPONSE_BYTES = 1024
RESPONSE_DEADLINE_SECONDS = 15


class _ResponseDeadline:
    """Interrupt slow-drip headers/bodies as well as inactive socket reads."""

    def __init__(self, connection):
        self.connection = connection
        self.socket = None
        self.timer = threading.Timer(RESPONSE_DEADLINE_SECONDS, self.expire)
        self.timer.daemon = True
        self.timer.start()

    def capture_socket(self):
        # HTTPConnection may detach its socket when a response says close; retain
        # it to interrupt a still-open response file in that case.
        self.socket = getattr(self.connection, "sock", None)

    def expire(self):
        sock = self.socket or getattr(self.connection, "sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
        try:
            self.connection.close()
        except Exception:
            pass

    def cancel(self):
        self.timer.cancel()


class Transport(Protocol):
    def send(self, material: Transmission) -> str:
        """Return received/rejected/delivery_unknown, never submitted content."""


class HttpsTransport:
    def __init__(self, destination: Destination):
        self.destination = destination

    def send(self, material: Transmission) -> str:
        if (material.origin, material.destination_revision, material.notice_revision) != (
            self.destination.origin, self.destination.revision, self.destination.notice_revision
        ):
            raise FeedbackError("destination_changed")
        parts = urlsplit(self.destination.origin)
        connection = http.client.HTTPSConnection(
            parts.hostname, 443, timeout=10, context=ssl.create_default_context()
        )
        deadline = _ResponseDeadline(connection)
        try:
            connection.request("POST", "/v1/feedback", body=material.payload, headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Idempotency-Key": material.idempotency_key,
                "Authorization": "Bearer " + material.status_capability,
            })
            deadline.capture_socket()
            response = connection.getresponse()
            # Do not follow redirects or reflect their Location/body to the caller.
            if response.status in (400, 401, 403, 409, 413, 415, 422):
                return "rejected"
            if response.status != 202:
                return "delivery_unknown"
            if response.getheader("Content-Type", "").split(";")[0].strip() != "application/json":
                return "delivery_unknown"
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return "delivery_unknown"
            # Accept only our literal closed acknowledgment: no server-authored text.
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate")
                    result[key] = value
                return result
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
            return "received" if value == {"state": "received"} else "delivery_unknown"
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            # A failed response does not establish that the server stored nothing.
            return "delivery_unknown"
        finally:
            deadline.cancel()
            connection.close()

    def status(self, credentials: StatusCredentials) -> dict:
        return self._capability_request(
            credentials, "/v1/feedback/status", 200,
            ("received", "triaged", "closed", "unavailable"),
        )

    def remove(self, credentials: StatusCredentials) -> dict:
        """Request removal after a trusted human gesture; never claim erasure."""
        return self._capability_request(
            credentials, "/v1/feedback/remove", 202, ("removal_requested",),
        )

    def _capability_request(self, credentials, route, expected_status, allowed_states):
        if (credentials.origin, credentials.destination_revision, credentials.notice_revision) != (
            self.destination.origin, self.destination.revision, self.destination.notice_revision
        ):
            raise FeedbackError("destination_changed")
        parts = urlsplit(self.destination.origin)
        connection = http.client.HTTPSConnection(
            parts.hostname, 443, timeout=10, context=ssl.create_default_context()
        )
        deadline = _ResponseDeadline(connection)
        try:
            headers = {
                "Accept": "application/json", "Authorization": "Bearer " + credentials.capability,
            }
            if route == "/v1/feedback/remove":
                # Bind removal even if it reaches the relay before an in-flight submit.
                headers["Idempotency-Key"] = credentials.idempotency_key
            connection.request("POST", route, body=b"", headers=headers)
            deadline.capture_socket()
            response = connection.getresponse()
            if (response.status != expected_status or response.getheader("Content-Type", "").split(";")[0].strip()
                    != "application/json"):
                return {"state": "unavailable"}
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                return {"state": "unavailable"}
            def unique(pairs):
                obj = {}
                for key, value in pairs:
                    if key in obj:
                        raise ValueError("duplicate")
                    obj[key] = value
                return obj
            result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
            if (type(result) is dict and set(result) == {"state"}
                    and result["state"] in allowed_states):
                return result
            return {"state": "unavailable"}
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            return {"state": "unavailable"}
        finally:
            deadline.cancel()
            connection.close()


def submit_once(store: DraftStore, draft_id: str, destination: Destination,
                transport: Transport, *, now=None) -> dict:
    """One explicit attempt. The store enforces consent, concurrency and total cap.

    No retry loop: caller can explicitly retry an unknown outcome with the same
    durable operation. Trusted transport and store are internal service objects.
    """
    if isinstance(transport, HttpsTransport) and transport.destination != destination:
        raise FeedbackError("destination_changed")
    material = store.reserve(draft_id, destination, now=now)
    try:
        outcome = transport.send(material)
    except Exception:
        outcome = "delivery_unknown"
    if outcome not in ("received", "rejected", "delivery_unknown"):
        outcome = "delivery_unknown"
    return store.finish(draft_id, material.attempt_id, outcome, now=now)
