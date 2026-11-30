"""Closed outbound payload contract for private product feedback."""

from __future__ import annotations

import json
from typing import Any


SCHEMA = "agent-mesh.product-feedback.v1"
MAX_BODY_BYTES = 16 * 1024

_CATEGORIES = frozenset({"bug", "usability", "feature", "other"})
_REQUIRED_FIELDS = frozenset({"schema", "category", "description"})
_OPTIONAL_FIELDS = frozenset({"package_version"})
_ALLOWED_FIELDS = _REQUIRED_FIELDS | _OPTIONAL_FIELDS
_MAX_DESCRIPTION_CHARS = 4_000
_MAX_PACKAGE_VERSION_CHARS = 64


class FeedbackError(ValueError):
    """A safe validation error for an outbound feedback payload."""


def _fail(reason: str) -> None:
    raise FeedbackError(reason)


def _require_valid_unicode(value: str, field: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        _fail(f"{field} contains invalid Unicode")


def _validate_payload(payload: Any) -> dict[str, Any]:
    if type(payload) is not dict:
        _fail("payload must be an object")

    if any(type(key) is not str for key in payload):
        _fail("payload field names must be strings")

    fields = set(payload)
    if fields - _ALLOWED_FIELDS:
        _fail("payload contains unknown fields")
    if _REQUIRED_FIELDS - fields:
        _fail("payload is missing required fields")

    schema = payload["schema"]
    if type(schema) is not str or schema != SCHEMA:
        _fail("schema is invalid")

    category = payload["category"]
    if type(category) is not str or category not in _CATEGORIES:
        _fail("category is invalid")

    description = payload["description"]
    if type(description) is not str:
        _fail("description must be a string")
    _require_valid_unicode(description, "description")
    if not description.strip():
        _fail("description must contain non-whitespace text")
    if len(description) > _MAX_DESCRIPTION_CHARS:
        _fail("description exceeds the character limit")

    if "package_version" in payload:
        package_version = payload["package_version"]
        if type(package_version) is not str:
            _fail("package_version must be a string")
        _require_valid_unicode(package_version, "package_version")
        if not package_version:
            _fail("package_version must not be empty")
        if len(package_version) > _MAX_PACKAGE_VERSION_CHARS:
            _fail("package_version exceeds the character limit")

    return payload


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    try:
        body = json.dumps(
            payload,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        _fail("payload cannot be encoded as canonical JSON")
    if len(body) > MAX_BODY_BYTES:
        _fail("payload exceeds the byte limit")
    return body


def encode_payload(payload: dict[str, Any]) -> bytes:
    """Validate and encode a feedback payload as canonical UTF-8 JSON."""
    return _canonical_bytes(_validate_payload(payload))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("JSON contains duplicate object fields")
        result[key] = value
    return result


def _reject_nonfinite(_value: str) -> None:
    _fail("JSON contains a non-finite number")


def decode_payload(raw: bytes) -> dict[str, Any]:
    """Decode and validate a bounded feedback payload without altering its content."""
    if type(raw) is not bytes:
        _fail("payload body must be bytes")
    if len(raw) > MAX_BODY_BYTES:
        _fail("payload exceeds the byte limit")
    try:
        text = raw.decode("utf-8")
        payload = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_nonfinite,
        )
    except FeedbackError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        _fail("payload body is not valid JSON")

    validated = _validate_payload(payload)
    # Enforce the same canonical serialized-body contract used by the encoder.
    _canonical_bytes(validated)
    return validated
