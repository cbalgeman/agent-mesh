"""Parse an already-authorized text diff buffer. No path is opened or followed.

A successful parse binds the JSON bytes only. It does not verify image bytes,
the current ask revision, filesystem authorization, or authority to answer.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
import re


# Candidate resource limit, not a new producer schema field.
MAX_DOCUMENT_BYTES = 512 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}")
SCHEMA_VERSION = re.compile(r"text_diff\.v[1-9][0-9]*")


@dataclass(frozen=True)
class ReadResult:
    status: str
    document: dict | None = None
    detail: str = ""


class InvalidDocument(ValueError):
    pass


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidDocument("Duplicate JSON member")
        result[key] = value
    return result


def _invalid_constant(_):
    raise InvalidDocument("Non-JSON numeric constant")


def _fields(obj, names):
    if not isinstance(obj, dict) or obj.keys() != set(names.split()):
        raise InvalidDocument("Unexpected object shape; expected " + names)


def _text(value):
    if not isinstance(value, str) or not value:
        raise InvalidDocument("Expected nonempty text")
    # JSON escapes can introduce lone surrogates even after strict UTF-8 decoding.
    value.encode("utf-8", errors="strict")
    return value


def _array(value, *, allow_empty=False):
    if not isinstance(value, list) or (not value and not allow_empty):
        raise InvalidDocument("Expected an array" if allow_empty else "Expected a nonempty array")
    return value


def _block(block):
    _fields(block, "kind before_text after_text ops")
    kind = block["kind"]
    if kind not in ("added", "removed", "changed", "unchanged"):
        raise InvalidDocument("Unknown block kind")
    before, after = block["before_text"], block["after_text"]
    for side, absent in ((before, kind == "added"), (after, kind == "removed")):
        if absent:
            if side is not None:
                raise InvalidDocument("Absent paragraph side must be null")
        else:
            _text(side)
    ops = _array(block["ops"])
    before_parts, after_parts = [], []
    for op in ops:
        _fields(op, "op text")
        tag, text = op["op"], _text(op["text"])
        if tag not in ("equal", "insert", "delete"):
            raise InvalidDocument("Unknown operation")
        if tag != "insert":
            before_parts.append(text)
        if tag != "delete":
            after_parts.append(text)
    if "".join(before_parts) != (before or "") or "".join(after_parts) != (after or ""):
        raise InvalidDocument("Operations do not replay the supplied paragraphs")
    if kind == "changed":
        if before == after:
            raise InvalidDocument("Changed paragraph has identical sides")
    else:
        required = {"unchanged": "equal", "removed": "delete", "added": "insert"}[kind]
        if len(ops) != 1 or ops[0]["op"] != required:
            raise InvalidDocument("Wrong operations for " + kind)


def _digest(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _asset(asset):
    _fields(asset, "label before_path after_path status before_sha256 after_sha256")
    _text(asset["label"])
    status = asset["status"]
    if status not in ("added", "removed", "changed"):
        raise InvalidDocument("Unknown asset status")
    for side, absent in (("before", status == "added"), ("after", status == "removed")):
        path, digest = asset[side + "_path"], asset[side + "_sha256"]
        if absent:
            if path is not None or digest is not None:
                raise InvalidDocument("Absent asset side must have null path and digest")
            continue
        _text(path)
        if ("\x00" in path or "\\" in path or ".." in path.split("/") or
                path.startswith("/") or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path)):
            raise InvalidDocument("Asset must name a private project-relative path")
        if not _digest(digest):
            raise InvalidDocument("Present asset side needs a SHA-256 pin")


def read_text_diff(data: bytes | None, expected_sha256: str) -> ReadResult:
    """Only 'parsed' returns producer content; all other outcomes withhold it."""
    if not _digest(expected_sha256):
        return ReadResult("invalid", detail="Invalid reference SHA-256")
    if data is None:
        return ReadResult("missing")
    if not isinstance(data, bytes):
        return ReadResult("invalid", detail="Expected immutable bytes")
    if len(data) > MAX_DOCUMENT_BYTES:
        return ReadResult("oversize")
    if sha256(data).hexdigest() != expected_sha256:
        return ReadResult("stale")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_object,
                              parse_constant=_invalid_constant)
        schema = document.get("schema") if isinstance(document, dict) else None
        if not isinstance(schema, str) or not SCHEMA_VERSION.fullmatch(schema):
            raise InvalidDocument("Missing or invalid schema")
        if schema != "text_diff.v1":
            return ReadResult("unsupported")
        _fields(document, "schema title base_label head_label units assets")
        for key in ("title", "base_label", "head_label"):
            _text(document[key])
        ids = set()
        for unit in _array(document["units"]):
            _fields(unit, "unit_id label url_or_path blocks")
            unit_id = _text(unit["unit_id"])
            if unit_id in ids:
                raise InvalidDocument("Duplicate unit ID")
            ids.add(unit_id)
            _text(unit["label"])
            if unit["url_or_path"] is not None:
                _text(unit["url_or_path"])  # Display only, never a read target.
            for block in _array(unit["blocks"]):
                _block(block)
        for asset in _array(document["assets"], allow_empty=True):
            _asset(asset)
    except InvalidDocument as exc:
        return ReadResult("invalid", detail=str(exc))
    except (ValueError, RecursionError):
        return ReadResult("invalid", detail="Invalid JSON, encoding or nesting")
    return ReadResult("parsed", document)
