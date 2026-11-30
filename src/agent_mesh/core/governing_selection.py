"""Stable semantic identity for a complete governing bundle."""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
import hashlib
from pathlib import PurePosixPath
import re
from typing import Any, NoReturn
import unicodedata

from agent_mesh.core.hashing import canonical_json


SCHEMA = "agent-mesh.governing-selection.v1"
COMPOSER = "agent-mesh.governing-bundle.v1"
MAX_TASK_PATHS = 64
MAX_TASK_PATH_BYTES = 4096
MAX_SELECTED_DECISIONS = 64
MAX_ENTRIES = 64
MAX_PROJECTION_BYTES = 32 * 1024
MAX_TEXT_BYTES = 64 * 1024

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SOURCES = frozenset({"preflight", "message", "review_subject"})
_ROLES = frozenset({"governing", "under_review", "not_governing"})
_STATES = frozenset({"ready", "ready_no_documents", "ready_none_apply"})
_LIFECYCLES = frozenset({"proposed", "accepted", "in_force", "rejected", "retired", "superseded"})


def _fail(message: str) -> NoReturn:
    raise ValueError(f"invalid governing selection: {message}")


def _object(value: Any, *, field: str, fields: set[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"{field} must be an object")
    if set(value) != fields:
        _fail(f"{field} fields are not closed")
    return value


def _bool(value: Any, *, field: str) -> None:
    if not isinstance(value, bool):
        _fail(f"{field} must be boolean")


def _text(value: Any, *, field: str, max_bytes: int | None = None) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        _fail(f"{field} must be non-empty text without surrounding whitespace")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"invalid governing selection: {field} must be valid UTF-8 text") from exc
    if max_bytes is not None and len(encoded) > max_bytes:
        _fail(f"{field} exceeds {max_bytes} UTF-8 bytes")


def _identifier(value: Any, *, field: str) -> None:
    _text(value, field=field, max_bytes=128)
    if any(unicodedata.category(character) in {"Cc", "Cf", "Zl", "Zp"} for character in value):
        _fail(f"{field} must not contain control text")


def _path(value: Any, *, field: str, enforce_dispatch_limits: bool) -> None:
    _text(
        value,
        field=field,
        max_bytes=MAX_TASK_PATH_BYTES if enforce_dispatch_limits else None,
    )
    if "\x00" in value or value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        _fail(f"{field} must be a safe repository-relative path")
    parts = value.split("/")
    if ".." in parts:
        _fail(f"{field} must not contain parent traversal")
    normalized_parts = [part for part in parts if part not in {"", "."}]
    if not normalized_parts:
        _fail(f"{field} must identify a repository entry")
    if PurePosixPath(*normalized_parts).as_posix() != value:
        _fail(f"{field} must be a canonical repository-relative path")


def _sha256(value: Any, *, field: str) -> None:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        _fail(f"{field} must be a lowercase SHA-256 digest")


def _sorted_unique(values: list[Any], *, field: str) -> None:
    keys = [canonical_json(value) for value in values]
    if keys != sorted(keys) or len(keys) != len(set(keys)):
        _fail(f"{field} must be canonically sorted and unique")


def _validate_inputs(value: Any, *, enforce_dispatch_limits: bool) -> Mapping[str, Any]:
    inputs = _object(value, field="inputs", fields={"task_paths", "message", "review_subject"})
    paths = inputs["task_paths"]
    if not isinstance(paths, list):
        _fail("inputs.task_paths must be an array")
    if enforce_dispatch_limits and len(paths) > MAX_TASK_PATHS:
        _fail(f"inputs.task_paths exceeds {MAX_TASK_PATHS} items")
    for index, path in enumerate(paths):
        _path(
            path,
            field=f"inputs.task_paths[{index}]",
            enforce_dispatch_limits=enforce_dispatch_limits,
        )
    if len(paths) != len(set(paths)) or paths != sorted(paths):
        _fail("inputs.task_paths must be sorted and unique")
    message = inputs["message"]
    if message is not None:
        _identifier(message, field="inputs.message")
    subject = inputs["review_subject"]
    if subject is not None:
        if not isinstance(subject, list) or len(subject) != 2:
            _fail("inputs.review_subject must be null or [decision_id, revision_sha256]")
        _identifier(subject[0], field="inputs.review_subject[0]")
        _sha256(subject[1], field="inputs.review_subject[1]")
    return inputs


def _validate_input_results(value: Any, inputs: Mapping[str, Any]) -> None:
    expected = {"preflight"}
    if inputs["message"] is not None:
        expected.add("message")
    if inputs["review_subject"] is not None:
        expected.add("review_subject")
    results = _object(value, field="input_results", fields=expected)
    preflight = _object(results["preflight"], field="input_results.preflight", fields={"complete"})
    if preflight["complete"] is not True:
        _fail("input_results.preflight.complete must be true")
    if "message" in expected:
        message = _object(
            results["message"],
            field="input_results.message",
            fields={"complete", "unresolved_references", "omitted_references"},
        )
        if message["complete"] is not True:
            _fail("input_results.message.complete must be true")
        unresolved = message["unresolved_references"]
        if not isinstance(unresolved, list) or unresolved:
            _fail("input_results.message.unresolved_references must be an empty array")
        if type(message["omitted_references"]) is not int or message["omitted_references"] != 0:
            _fail("input_results.message.omitted_references must be zero")
    if "review_subject" in expected:
        review = _object(
            results["review_subject"],
            field="input_results.review_subject",
            fields={"complete", "reason"},
        )
        if review["complete"] is not True or review["reason"] != "matching":
            _fail("input_results.review_subject must describe a matching complete result")


def _validate_selected(value: Any, *, enforce_dispatch_limits: bool) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        _fail("selected_decisions must be an array")
    if enforce_dispatch_limits and len(value) > MAX_SELECTED_DECISIONS:
        _fail(f"selected_decisions exceeds {MAX_SELECTED_DECISIONS} items")
    rows: list[Mapping[str, Any]] = []
    fields = {
        "source", "role", "decision_id", "revision_sha256", "lifecycle",
        "normative", "applicability_evaluated",
    }
    for index, item in enumerate(value):
        row = _object(item, field=f"selected_decisions[{index}]", fields=fields)
        source, role = row["source"], row["role"]
        if not isinstance(source, str) or source not in _SOURCES:
            _fail(f"selected_decisions[{index}].source is unsupported")
        if not isinstance(role, str) or role not in _ROLES:
            _fail(f"selected_decisions[{index}].role is unsupported")
        _identifier(row["decision_id"], field=f"selected_decisions[{index}].decision_id")
        _sha256(row["revision_sha256"], field=f"selected_decisions[{index}].revision_sha256")
        if not isinstance(row["lifecycle"], str) or row["lifecycle"] not in _LIFECYCLES:
            _fail(f"selected_decisions[{index}].lifecycle is unsupported")
        _bool(row["normative"], field=f"selected_decisions[{index}].normative")
        _bool(
            row["applicability_evaluated"],
            field=f"selected_decisions[{index}].applicability_evaluated",
        )
        normative = row["lifecycle"] in {"accepted", "in_force"}
        expected_role = "under_review" if source == "review_subject" else (
            "governing" if normative else "not_governing"
        )
        if row["normative"] is not normative or role != expected_role:
            _fail(f"selected_decisions[{index}] role or normative flag is inconsistent")
        if row["applicability_evaluated"] is not (source == "preflight"):
            _fail(f"selected_decisions[{index}].applicability_evaluated is inconsistent")
        rows.append(row)
    _sorted_unique(value, field="selected_decisions")
    identities = [(row["source"], row["decision_id"]) for row in rows]
    if len(identities) != len(set(identities)):
        _fail("selected_decisions contains duplicate source and decision identities")
    return rows


def _validate_entries(
    value: Any, *, enforce_dispatch_limits: bool
) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        _fail("entries must be an array")
    if enforce_dispatch_limits and len(value) > MAX_ENTRIES:
        _fail(f"entries exceeds {MAX_ENTRIES} items")
    base_fields = {
        "role", "decision_id", "revision_sha256", "lifecycle", "normative", "path",
        "sha256", "read_status", "sources", "applicability_evaluated",
    }
    rows: list[Mapping[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            _fail(f"entries[{index}] must be an object")
        role = item.get("role")
        fields = set(base_fields)
        if isinstance(role, str) and role in {"governing", "under_review"}:
            fields.update({"text_sha256", "text_bytes"})
        entry = _object(item, field=f"entries[{index}]", fields=fields)
        if not isinstance(role, str) or role not in _ROLES:
            _fail(f"entries[{index}].role is unsupported")
        _identifier(entry["decision_id"], field=f"entries[{index}].decision_id")
        _sha256(entry["revision_sha256"], field=f"entries[{index}].revision_sha256")
        if not isinstance(entry["lifecycle"], str) or entry["lifecycle"] not in _LIFECYCLES:
            _fail(f"entries[{index}].lifecycle is unsupported")
        _bool(entry["normative"], field=f"entries[{index}].normative")
        normative = entry["lifecycle"] in {"accepted", "in_force"}
        if entry["normative"] is not normative:
            _fail(f"entries[{index}].normative is inconsistent")
        if role == "governing" and not normative:
            _fail(f"entries[{index}] governing role requires a normative lifecycle")
        if role == "not_governing" and normative:
            _fail(f"entries[{index}] not_governing role requires a non-normative lifecycle")
        _path(
            entry["path"],
            field=f"entries[{index}].path",
            enforce_dispatch_limits=enforce_dispatch_limits,
        )
        _sha256(entry["sha256"], field=f"entries[{index}].sha256")
        if entry["read_status"] != "matching":
            _fail(f"entries[{index}].read_status must be matching")
        sources = entry["sources"]
        if (
            not isinstance(sources, list)
            or not sources
            or any(not isinstance(source, str) or source not in _SOURCES for source in sources)
        ):
            _fail(f"entries[{index}].sources must be a non-empty supported source array")
        if sources != sorted(set(sources)):
            _fail(f"entries[{index}].sources must be sorted and unique")
        _bool(entry["applicability_evaluated"], field=f"entries[{index}].applicability_evaluated")
        if entry["applicability_evaluated"] is not ("preflight" in sources):
            _fail(f"entries[{index}].applicability_evaluated is inconsistent")
        if role == "under_review" and "review_subject" not in sources:
            _fail(f"entries[{index}] under_review role requires review_subject source")
        if role != "under_review" and "review_subject" in sources:
            _fail(f"entries[{index}] review_subject source requires under_review role")
        if role in {"governing", "under_review"}:
            _sha256(entry["text_sha256"], field=f"entries[{index}].text_sha256")
            if (
                type(entry["text_bytes"]) is not int
                or entry["text_bytes"] < 0
                or (enforce_dispatch_limits and entry["text_bytes"] > MAX_TEXT_BYTES)
            ):
                bound = f" no greater than {MAX_TEXT_BYTES}" if enforce_dispatch_limits else ""
                _fail(f"entries[{index}].text_bytes must be a non-negative integer{bound}")
            if entry["text_sha256"] != entry["sha256"]:
                _fail(f"entries[{index}].text_sha256 must equal sha256")
        rows.append(entry)
    _sorted_unique(value, field="entries")
    identities = [
        (row["role"], row["decision_id"], row["revision_sha256"], row["path"], row["sha256"])
        for row in rows
    ]
    if len(identities) != len(set(identities)):
        _fail("entries contains duplicate document identities")
    return rows


def _validate_projection(projection: Any, *, enforce_dispatch_limits: bool) -> None:
    value = _object(
        projection,
        field="selection",
        fields={
            "schema", "composer", "inputs", "input_results", "selected_decisions",
            "entries", "state",
        },
    )
    if value["schema"] != SCHEMA:
        _fail("schema is unsupported")
    if value["composer"] != COMPOSER:
        _fail("composer is unsupported")
    inputs = _validate_inputs(value["inputs"], enforce_dispatch_limits=enforce_dispatch_limits)
    _validate_input_results(value["input_results"], inputs)
    selected = _validate_selected(
        value["selected_decisions"], enforce_dispatch_limits=enforce_dispatch_limits
    )
    entries = _validate_entries(value["entries"], enforce_dispatch_limits=enforce_dispatch_limits)
    selected_by_source = {
        (row["source"], row["decision_id"], row["revision_sha256"]): row
        for row in selected
    }
    for index, entry in enumerate(entries):
        for source in entry["sources"]:
            selected_row = selected_by_source.get(
                (source, entry["decision_id"], entry["revision_sha256"])
            )
            if selected_row is None:
                _fail(f"entries[{index}] has no matching selected decision for {source}")
            for field in ("role", "lifecycle", "normative"):
                if entry[field] != selected_row[field]:
                    _fail(f"entries[{index}].{field} differs from its selected decision")
    if not isinstance(value["state"], str) or value["state"] not in _STATES:
        _fail("state is unsupported")
    if value["state"] == "ready_none_apply" and (selected or value["entries"]):
        _fail("ready_none_apply requires no selected decisions or entries")
    text_bound = [entry for entry in entries if entry["role"] in {"governing", "under_review"}]
    if value["state"] == "ready" and not text_bound:
        _fail("ready requires at least one text-bound entry")
    if value["state"] == "ready_no_documents" and (not selected or text_bound):
        _fail("ready_no_documents requires selected decisions and no text-bound entries")
    if enforce_dispatch_limits and len(canonical_json(dict(value))) > MAX_PROJECTION_BYTES:
        _fail(f"serialized projection exceeds {MAX_PROJECTION_BYTES} bytes")


def validate_governing_selection(projection: Any) -> None:
    """Validate the closed dispatch selection schema or raise ``ValueError``."""
    _validate_projection(projection, enforce_dispatch_limits=True)


def validate_governing_entry(entry: Any) -> None:
    """Validate one closed selection entry without its surrounding selection."""
    _validate_entries([entry], enforce_dispatch_limits=True)


def selection_sha256(projection: Any) -> str:
    """Return the domain-separated digest of one valid selection projection."""
    validate_governing_selection(projection)
    return hashlib.sha256(SCHEMA.encode("utf-8") + b"\0" + canonical_json(projection)).hexdigest()


def _project_bundle(bundle: Mapping[str, Any]) -> dict[str, Any]:
    try:
        source_inputs = bundle["inputs"]
        inputs = {
            "task_paths": list(source_inputs["task_paths"]),
            "message": source_inputs["message_ref"],
            "review_subject": (
                list(source_inputs["review_subject"])
                if source_inputs["review_subject"] is not None else None
            ),
        }
        input_results = deepcopy(dict(bundle["input_results"]))
        selected = [
            {
                key: item[key] for key in (
                    "source", "role", "decision_id", "revision_sha256", "lifecycle",
                    "normative", "applicability_evaluated",
                )
            }
            for item in bundle["selected_decisions"]
        ]
        entries = []
        entry_fields = (
            "role", "decision_id", "revision_sha256", "lifecycle", "normative", "path",
            "sha256", "read_status", "applicability_evaluated",
        )
        for item in bundle["entries"]:
            entry = {key: item[key] for key in entry_fields}
            entry["sources"] = sorted(item["sources"])
            for key in ("text_sha256", "text_bytes"):
                if key in item:
                    entry[key] = item[key]
            entries.append(entry)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("invalid governing bundle projection source") from exc
    return {
        "schema": SCHEMA,
        "composer": bundle.get("schema"),
        "inputs": inputs,
        "input_results": input_results,
        "selected_decisions": sorted(selected, key=canonical_json),
        "entries": sorted(entries, key=canonical_json),
        "state": bundle.get("state"),
    }


def governing_selection(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Project one complete bundle into its stable dispatch selection identity."""
    if not isinstance(bundle, Mapping):
        raise ValueError("governing bundle must be an object")
    if bundle.get("complete") is not True or bundle.get("state") not in _STATES:
        raise ValueError("governing selection requires a complete ready bundle")
    projection = _project_bundle(bundle)
    validate_governing_selection(projection)
    return projection


def _revalidation_projection(bundle: Mapping[str, Any]) -> dict[str, Any]:
    """Project 1a semantics without applying the narrower dispatch limits."""
    try:
        projection = _project_bundle(bundle)
    except ValueError:
        if bundle.get("complete") is True:
            raise
        # Incomplete 1a refusals intentionally carry sparse inputs. They still
        # need a comparable shape so revalidation can return their diagnostics.
        projection = {
            "schema": SCHEMA,
            "composer": bundle.get("schema"),
            "inputs": deepcopy(bundle.get("inputs", {})),
            "input_results": deepcopy(bundle.get("input_results", {})),
            "selected_decisions": [],
            "entries": [],
            "state": bundle.get("state"),
        }
    if bundle.get("complete") is True and projection["state"] in _STATES:
        _validate_projection(projection, enforce_dispatch_limits=False)
    return projection
