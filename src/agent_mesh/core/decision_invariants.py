"""Structured decision invariants and bounded current-rule projections."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import unicodedata
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.decision_applicability import (
    DecisionApplicabilityBudgetExceeded,
    evaluate_decision_applicability,
    normalize_candidate_paths,
)
from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
from agent_mesh.core.decision_schema import (
    VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1,
    decision_verification_from_projection,
    enforcement_for_tier,
    normalize_safe_verification_definition,
)
from agent_mesh.core.hashing import SENTINEL_PREV_HASH, canonical_json
from agent_mesh.store.sqlite import json_loads, resolve_decision

if TYPE_CHECKING:
    from agent_mesh.store.read_model import ReadModelSnapshot

DECISION_INVARIANT_SCHEMA = "agent-mesh.decision-invariant.v1"
DECISION_INVARIANT_PROJECTION_SCHEMA = "agent-mesh.decision-invariant-projection.v1"
DECISION_INVARIANT_ITEM_DOMAIN = b"agent-mesh.decision-invariant.item.v1"
DECISION_INVARIANT_PROJECTION_DOMAIN = b"agent-mesh.decision-invariant.projection.v1"
DECISION_INVARIANT_ACTIVATION_EVENT = "decision_invariant_contract_activated"
DECISION_INVARIANT_ACTIVATION_META_KEY = "decision_invariant_v1_activation"

MAX_INVARIANTS = 256
MAX_PROPOSED_INVARIANTS = 64
MAX_INVARIANT_PROJECTION_BYTES = 256 * 1024
MAX_PROPOSED_INVARIANT_PROJECTION_BYTES = 64 * 1024
MAX_INVARIANT_RULE_BYTES = 1024
MAX_INVARIANT_RATIONALE_BYTES = 4096
MAX_INVARIANT_PINS = 32
MAX_PINNED_FILE_BYTES = 64 * 1024 * 1024

INVARIANT_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
INVARIANT_PIN_KINDS = frozenset(
    {
        "required_check",
        "verification_definition",
        "test",
        "artifact_evidence",
        "canonical_reference",
    }
)
CANONICAL_REFERENCE_DOMAINS = frozenset(
    {
        "decision",
        "backlog",
        "request",
        "response",
        "review_assurance",
        "human_action",
        "agent_ruling",
    }
)
INVARIANT_CURSOR_FIELDS = frozenset(
    {
        "store_id",
        "event_seq",
        "source_log_sha256",
        "tail_event_sha256",
        "selector_sha256",
        "projection_sha256",
        "cursor_sha256",
    }
)


class DecisionInvariantError(ValueError):
    """Raised when structured invariant data is not canonical or resolvable."""


def invariant_contract_self_check() -> str:
    """Run the installed package's deterministic V1 schema and digest check."""

    fixture = normalize_decision_invariants(
        [
            {
                "invariant_id": "installed-contract",
                "rule": "The installed invariant contract produces deterministic bytes.",
                "pinned_by": [{"kind": "required_check", "check": "self-check"}],
            }
        ]
    )[0]
    pin_identifier = invariant_pin_identifier(fixture["pinned_by"][0])
    item = {
        "schema": DECISION_INVARIANT_SCHEMA,
        "logical_identity": {
            "decision_human_id": "D000",
            "invariant_id": fixture["invariant_id"],
        },
        "version_identity": {
            "decision_human_id": "D000",
            "invariant_id": fixture["invariant_id"],
            "decision_revision_sha256": "0" * 64,
        },
        "decision_revision_sha256": "0" * 64,
        "rule": fixture["rule"],
        "tier": "note",
        "status": "accepted",
        "effective_enforcement": "none",
        "disposition": "advisory",
        "applicability_scope": "manual",
        "matches": [],
        "pinned_by": [{**fixture["pinned_by"][0], "canonical_identifier": pin_identifier}],
    }
    item["item_sha256"] = invariant_item_sha256(item)
    material = {
        "schema": DECISION_INVARIANT_SCHEMA,
        "fixture": fixture,
        "item_sha256": item["item_sha256"],
        "projection_sha256": invariant_projection_sha256([item], []),
    }
    return hashlib.sha256(canonical_json(material)).hexdigest()


def normalize_invariant_activation_payload(value: Any) -> dict[str, str]:
    """Validate the closed canonical activation declaration."""

    if not isinstance(value, Mapping):
        raise DecisionInvariantError("invariant activation payload must be an object")
    fields = {
        "schema",
        "package_version",
        "contract_check_sha256",
        "activated_by",
        "activation_source",
        "activated_utc",
    }
    _require_exact_fields(value, fields, label="invariant activation")
    if value["schema"] != DECISION_INVARIANT_SCHEMA:
        raise DecisionInvariantError("invariant activation schema is unsupported")
    source = _normalized_text(
        value["activation_source"], field="activation_source", max_bytes=64
    )
    if source != "interactive_cli":
        raise DecisionInvariantError("invariant activation requires interactive_cli")
    return {
        "schema": DECISION_INVARIANT_SCHEMA,
        "package_version": _normalized_text(
            value["package_version"], field="package_version", max_bytes=64
        ),
        "contract_check_sha256": _sha256(
            value["contract_check_sha256"], field="contract_check_sha256"
        ),
        "activated_by": _normalized_text(
            value["activated_by"], field="activated_by", max_bytes=128
        ),
        "activation_source": source,
        "activated_utc": _normalized_text(
            value["activated_utc"], field="activated_utc", max_bytes=64
        ),
    }


def invariant_contract_activation(conn: sqlite3.Connection) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT value FROM meta WHERE key=?", (DECISION_INVARIANT_ACTIVATION_META_KEY,)
    ).fetchone()
    if row is None:
        return None
    value = json_loads(row["value"], None)
    return dict(value) if isinstance(value, Mapping) else None


def invariant_activation_acceptance_issues(
    conn: sqlite3.Connection,
    *,
    dec_ulid: str,
    tier: str,
) -> tuple[str, ...]:
    """Return prospective post-activation invariant requirements for one decision."""

    if invariant_contract_activation(conn) is None:
        return ()
    issues: list[str] = []
    unsafe_verification = conn.execute(
        "SELECT command FROM decision_verifications WHERE dec_ulid=? "
        "AND execution_mode!='safe_argv_v1' ORDER BY command LIMIT 1",
        (dec_ulid,),
    ).fetchone()
    if unsafe_verification is not None:
        issues.append(
            "post-activation verification definitions require the complete "
            "agent-mesh.decision-verification.v1 safe profile"
        )
    safe_rows = conn.execute(
        "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
        "runtime_cost, drift_risk FROM decision_verifications WHERE dec_ulid=? "
        "AND execution_mode='safe_argv_v1' ORDER BY command",
        (dec_ulid,),
    ).fetchall()
    pinned_definition_digests: set[str] = set()
    for invariant_row in conn.execute(
        "SELECT invariant_json FROM decision_invariants WHERE dec_ulid=?",
        (dec_ulid,),
    ):
        invariant = json_loads(invariant_row["invariant_json"], {})
        if not isinstance(invariant, Mapping):
            continue
        for pin in invariant.get("pinned_by", []):
            if isinstance(pin, Mapping) and pin.get("kind") == "verification_definition":
                pinned_definition_digests.add(str(pin.get("definition_sha256") or ""))
    for safe_row in safe_rows:
        definition = decision_verification_from_projection(safe_row)
        if verification_definition_sha256(definition) not in pinned_definition_digests:
            issues.append(
                "post-activation safe verification definitions must be pinned by a "
                "structured invariant"
            )
            break
    if tier not in {"production_invariant", "compliance_security"}:
        return tuple(issues)
    row = conn.execute(
        "SELECT COUNT(*) AS count FROM decision_invariants WHERE dec_ulid=?", (dec_ulid,)
    ).fetchone()
    if row is None or int(row["count"] or 0) == 0:
        issues.append(
            "post-activation production_invariant and compliance_security approvals require at "
            "least one structured invariant"
        )
    return tuple(issues)


def _normalized_text(value: Any, *, field: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise DecisionInvariantError(f"{field} must be text")
    normalized = unicodedata.normalize("NFC", value)
    if normalized != value:
        value = normalized
    if not value or value != value.strip():
        raise DecisionInvariantError(f"{field} must be non-empty without outer whitespace")
    for character in value:
        if character == "\t":
            continue
        if character in {"\r", "\n", "\x00"} or unicodedata.category(character).startswith("C"):
            raise DecisionInvariantError(f"{field} contains a forbidden control character")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DecisionInvariantError(f"{field} must be valid UTF-8") from exc
    if len(encoded) > max_bytes:
        raise DecisionInvariantError(f"{field} exceeds {max_bytes} UTF-8 bytes")
    return value


def _normalized_pin_path(value: Any, *, field: str) -> str:
    path = _normalized_text(value, field=field, max_bytes=4096)
    if "\\" in path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise DecisionInvariantError(f"{field} must be a repository-relative POSIX path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise DecisionInvariantError(f"{field} must not contain empty, dot, or parent segments")
    normalized = PurePosixPath(*parts).as_posix()
    if normalized != path:
        raise DecisionInvariantError(f"{field} is not normalized")
    return normalized


def _require_exact_fields(value: Mapping[str, Any], fields: set[str], *, label: str) -> None:
    if set(value) != fields:
        missing = sorted(fields - set(value))
        extra = sorted(set(value) - fields)
        detail = []
        if missing:
            detail.append("missing " + ", ".join(missing))
        if extra:
            detail.append("unknown " + ", ".join(extra))
        raise DecisionInvariantError(f"{label} fields are invalid: {'; '.join(detail)}")


def _sha256(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise DecisionInvariantError(f"{field} must be 64 lowercase hexadecimal characters")
    return value


def normalize_invariant_pin(value: Any) -> dict[str, str]:
    """Validate one closed V1 pin and return canonical authored fields."""

    if not isinstance(value, Mapping):
        raise DecisionInvariantError("invariant pinned_by entries must be objects")
    kind = value.get("kind")
    if kind not in INVARIANT_PIN_KINDS:
        raise DecisionInvariantError(f"unknown invariant pin kind: {kind!r}")
    if kind == "required_check":
        _require_exact_fields(value, {"kind", "check"}, label="required_check pin")
        return {
            "kind": kind,
            "check": _normalized_text(value["check"], field="pin check", max_bytes=4096),
        }
    if kind == "verification_definition":
        _require_exact_fields(
            value, {"kind", "definition_sha256"}, label="verification_definition pin"
        )
        return {
            "kind": kind,
            "definition_sha256": _sha256(
                value["definition_sha256"], field="pin definition_sha256"
            ),
        }
    if kind == "test":
        _require_exact_fields(
            value, {"kind", "path", "selector", "blob_sha256"}, label="test pin"
        )
        return {
            "kind": kind,
            "path": _normalized_pin_path(value["path"], field="test pin path"),
            "selector": _normalized_text(
                value["selector"], field="test pin selector", max_bytes=4096
            ),
            "blob_sha256": _sha256(value["blob_sha256"], field="test pin blob_sha256"),
        }
    if kind == "artifact_evidence":
        _require_exact_fields(
            value, {"kind", "path", "artifact_sha256"}, label="artifact_evidence pin"
        )
        return {
            "kind": kind,
            "path": _normalized_pin_path(value["path"], field="artifact pin path"),
            "artifact_sha256": _sha256(
                value["artifact_sha256"], field="artifact pin artifact_sha256"
            ),
        }
    _require_exact_fields(
        value,
        {"kind", "domain", "public_id", "revision_sha256"},
        label="canonical_reference pin",
    )
    domain = _normalized_text(value["domain"], field="pin domain", max_bytes=64)
    if domain not in CANONICAL_REFERENCE_DOMAINS:
        raise DecisionInvariantError(f"unsupported canonical reference domain: {domain!r}")
    return {
        "kind": kind,
        "domain": domain,
        "public_id": _normalized_text(
            value["public_id"], field="pin public_id", max_bytes=256
        ),
        "revision_sha256": _sha256(
            value["revision_sha256"], field="pin revision_sha256"
        ),
    }


def invariant_pin_identifier(pin: Mapping[str, Any]) -> str:
    """Return the computed stable identifier for one canonical pin."""

    normalized = normalize_invariant_pin(pin)
    return f"{normalized['kind']}:{hashlib.sha256(canonical_json(normalized)).hexdigest()}"


def normalize_decision_invariants(values: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Validate and canonicalize one ordered structured invariant collection."""

    raw_values = list(values or ())
    if len(raw_values) > MAX_INVARIANTS:
        raise DecisionInvariantError(f"invariants exceeds {MAX_INVARIANTS} items")
    result: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_rules: set[str] = set()
    for index, raw in enumerate(raw_values, start=1):
        if not isinstance(raw, Mapping):
            raise DecisionInvariantError(f"invariant {index} must be an object")
        allowed = {"invariant_id", "rule", "pinned_by", "rationale"}
        required = {"invariant_id", "rule", "pinned_by"}
        if not required.issubset(raw) or not set(raw).issubset(allowed):
            missing = sorted(required - set(raw))
            extra = sorted(set(raw) - allowed)
            detail = []
            if missing:
                detail.append("missing " + ", ".join(missing))
            if extra:
                detail.append("unknown " + ", ".join(extra))
            raise DecisionInvariantError(
                f"invariant {index} fields are invalid: {'; '.join(detail)}"
            )
        invariant_id = str(raw["invariant_id"])
        if not INVARIANT_ID_RE.fullmatch(invariant_id):
            raise DecisionInvariantError(f"invalid invariant_id: {invariant_id!r}")
        if invariant_id in seen_ids:
            raise DecisionInvariantError(f"duplicate invariant_id: {invariant_id}")
        rule = _normalized_text(raw["rule"], field=f"invariant {invariant_id} rule", max_bytes=MAX_INVARIANT_RULE_BYTES)
        if rule in seen_rules:
            raise DecisionInvariantError(f"duplicate normalized invariant rule: {rule}")
        raw_pins = raw["pinned_by"]
        if not isinstance(raw_pins, list) or not raw_pins:
            raise DecisionInvariantError(f"invariant {invariant_id} pinned_by must be non-empty")
        if len(raw_pins) > MAX_INVARIANT_PINS:
            raise DecisionInvariantError(
                f"invariant {invariant_id} exceeds {MAX_INVARIANT_PINS} pins"
            )
        pins = [normalize_invariant_pin(pin) for pin in raw_pins]
        pins.sort(key=lambda pin: (pin["kind"], invariant_pin_identifier(pin)))
        identifiers = [invariant_pin_identifier(pin) for pin in pins]
        if len(identifiers) != len(set(identifiers)):
            raise DecisionInvariantError(f"invariant {invariant_id} contains duplicate pins")
        item: dict[str, Any] = {
            "invariant_id": invariant_id,
            "rule": rule,
            "pinned_by": pins,
        }
        if "rationale" in raw:
            item["rationale"] = _normalized_text(
                raw["rationale"],
                field=f"invariant {invariant_id} rationale",
                max_bytes=MAX_INVARIANT_RATIONALE_BYTES,
            )
        result.append(item)
        seen_ids.add(invariant_id)
        seen_rules.add(rule)
    return result


def verification_definition_sha256(value: Mapping[str, Any]) -> str:
    """Digest the complete authority-bearing portion of one argv verification."""

    if value.get("schema") == "agent-mesh.decision-verification.v1":
        from agent_mesh.core.decision_schema import safe_verification_definition_material

        definition = safe_verification_definition_material(value)
    else:
        definition = {
            key: value.get(key)
            for key in (
                "command",
                "execution_mode",
                "argv",
                "expected_signal",
                "runtime_cost",
                "drift_risk",
            )
            if value.get(key) is not None
        }
    return hashlib.sha256(canonical_json(definition)).hexdigest()


def decision_invariant_revision_material(values: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Return normalized invariant data for inclusion in decision revision hashes."""

    return normalize_decision_invariants(values)


def _stable_project_file(project_root: Path, relative_path: str) -> tuple[bytes, Path]:
    root = project_root.resolve()
    lexical = project_root / relative_path
    try:
        lexical_stat = lexical.lstat()
    except OSError as exc:
        raise DecisionInvariantError(f"pin path is unavailable: {relative_path}: {exc}") from exc
    if stat.S_ISLNK(lexical_stat.st_mode):
        raise DecisionInvariantError(f"pin path must not be a symlink: {relative_path}")
    candidate = lexical.resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise DecisionInvariantError(f"pin path escapes the repository: {relative_path}") from exc
    try:
        with candidate.open("rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise DecisionInvariantError(f"pin path is not a regular file: {relative_path}")
            if before.st_size > MAX_PINNED_FILE_BYTES:
                raise DecisionInvariantError(
                    f"pin path exceeds {MAX_PINNED_FILE_BYTES} bytes: {relative_path}"
                )
            data = handle.read(MAX_PINNED_FILE_BYTES + 1)
            after = os.fstat(handle.fileno())
    except OSError as exc:
        raise DecisionInvariantError(f"pin path cannot be read: {relative_path}: {exc}") from exc
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        raise DecisionInvariantError(f"pin path changed while being read: {relative_path}")
    if len(data) > MAX_PINNED_FILE_BYTES:
        raise DecisionInvariantError(
            f"pin path exceeds {MAX_PINNED_FILE_BYTES} bytes: {relative_path}"
        )
    return data, candidate


def resolve_safe_verification_definition(
    project_root: Path, value: Mapping[str, Any]
) -> tuple[dict[str, Any], Path, Path, str]:
    """Resolve the executable and cwd bound by one safe verification definition."""

    definition = normalize_safe_verification_definition(value)
    root = project_root.resolve()
    executable = definition["executable"]
    authored_path = Path(str(executable["path"]))
    lexical = root / authored_path if executable["kind"] == "repository" else authored_path
    try:
        lexical_stat = lexical.lstat()
    except OSError as exc:
        raise DecisionInvariantError(f"safe verification executable is unavailable: {exc}") from exc
    if stat.S_ISLNK(lexical_stat.st_mode):
        raise DecisionInvariantError("safe verification executable must not be a symlink")
    resolved_executable = lexical.resolve()
    if executable["kind"] == "repository":
        try:
            resolved_executable.relative_to(root)
        except ValueError as exc:
            raise DecisionInvariantError(
                "safe verification executable escapes the repository"
            ) from exc
    try:
        with resolved_executable.open("rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise DecisionInvariantError(
                    "safe verification executable is not a regular file"
                )
            if before.st_size > 256 * 1024 * 1024:
                raise DecisionInvariantError("safe verification executable exceeds 256 MiB")
            digest = hashlib.sha256()
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
            after = os.fstat(handle.fileno())
    except OSError as exc:
        raise DecisionInvariantError(
            f"safe verification executable cannot be read: {exc}"
        ) from exc
    before_identity = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    if before_identity != after_identity:
        raise DecisionInvariantError("safe verification executable changed while being read")
    observed_sha = digest.hexdigest()
    if observed_sha != executable["sha256"]:
        raise DecisionInvariantError(
            "safe verification executable digest does not match its pin"
        )
    if not os.access(resolved_executable, os.X_OK):
        raise DecisionInvariantError("safe verification executable is not executable")

    resolved_cwd = (root / str(definition["cwd"])).resolve()
    try:
        resolved_cwd.relative_to(root)
    except ValueError as exc:
        raise DecisionInvariantError("safe verification cwd escapes the repository") from exc
    if not resolved_cwd.is_dir():
        raise DecisionInvariantError("safe verification cwd is not a repository directory")
    if definition["network_policy"] == "deny":
        raise DecisionInvariantError(
            "network_policy=deny is unavailable without a verified isolation backend"
        )
    return definition, resolved_executable, resolved_cwd, observed_sha


def _canonical_reference_revision(
    conn: sqlite3.Connection, *, domain: str, public_id: str
) -> str | None:
    if domain == "decision":
        dec_ulid = resolve_decision(conn, public_id)
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone() if dec_ulid else None
        return decision_revision_sha_from_projection(conn, row) if row is not None else None
    if domain in {"request", "response"}:
        row = conn.execute(
            "SELECT body_sha FROM messages WHERE id=? AND kind=?",
            (public_id, "request" if domain == "request" else "response"),
        ).fetchone()
        return str(row["body_sha"]) if row is not None else None
    if domain in {"backlog", "review_assurance"}:
        if domain == "backlog":
            row = conn.execute("SELECT * FROM backlog_items WHERE id=?", (public_id,)).fetchone()
            projection_domain = "agent-mesh.backlog-projection-ref.v1"
        else:
            row = conn.execute(
                "SELECT * FROM review_assurances WHERE assurance_id=?", (public_id,)
            ).fetchone()
            projection_domain = "agent-mesh.review-assurance-projection-ref.v1"
        if row is None:
            return None
        material = {
            key: row[key]
            for key in row.keys()
            if key not in {"event_seq", "updated_utc"}
        }
        return hashlib.sha256(
            projection_domain.encode("utf-8") + b"\x00" + canonical_json(material)
        ).hexdigest()
    table_fields = {
        "human_action": ("human_actions", "action_id"),
        "agent_ruling": ("agent_rulings", "ruling_id"),
    }
    table, id_field = table_fields[domain]
    row = conn.execute(
        f"SELECT revision_sha256 FROM {table} WHERE {id_field}=?", (public_id,)
    ).fetchone()
    return str(row["revision_sha256"]) if row is not None else None


def invariant_resolution_issues(
    conn: sqlite3.Connection,
    project_root: Path,
    *,
    invariants: Iterable[Any] | None,
    required_checks: Iterable[Any] | None,
    verification: Iterable[Any] | None,
) -> tuple[str, ...]:
    """Resolve every authored pin against one current projection and repository view."""

    try:
        normalized = normalize_decision_invariants(invariants)
    except DecisionInvariantError as exc:
        return (str(exc),)
    checks = {str(value) for value in required_checks or ()}
    try:
        from agent_mesh.core.decision_schema import normalize_decision_verification

        normalized_verification = normalize_decision_verification(verification)
    except (ValueError, TypeError) as exc:
        return (f"verification definitions are invalid: {exc}",)
    safe_verification = {
        verification_definition_sha256(value): value
        for value in normalized_verification
        if isinstance(value, Mapping)
        and str(value.get("execution_mode") or "") == "safe_argv_v1"
        and isinstance(value.get("argv"), list)
    }
    issues: list[str] = []
    for invariant in normalized:
        invariant_id = invariant["invariant_id"]
        for pin in invariant["pinned_by"]:
            kind = pin["kind"]
            if kind == "required_check" and pin["check"] not in checks:
                issues.append(
                    f"invariant {invariant_id} required-check pin does not resolve: {pin['check']}"
                )
            elif kind == "verification_definition":
                definition = safe_verification.get(pin["definition_sha256"])
                if definition is None:
                    issues.append(
                        f"invariant {invariant_id} verification pin does not resolve: "
                        f"{pin['definition_sha256']}"
                    )
                else:
                    try:
                        resolve_safe_verification_definition(project_root, definition)
                    except DecisionInvariantError as exc:
                        issues.append(f"invariant {invariant_id}: {exc}")
            elif kind in {"test", "artifact_evidence"}:
                try:
                    data, _path = _stable_project_file(project_root, pin["path"])
                except DecisionInvariantError as exc:
                    issues.append(f"invariant {invariant_id}: {exc}")
                    continue
                digest = hashlib.sha256(data).hexdigest()
                expected_field = "blob_sha256" if kind == "test" else "artifact_sha256"
                if digest != pin[expected_field]:
                    issues.append(
                        f"invariant {invariant_id} {kind} pin digest does not match {pin['path']}"
                    )
                elif kind == "test" and pin["selector"].encode("utf-8") not in data:
                    issues.append(
                        f"invariant {invariant_id} test selector is not present in {pin['path']}: {pin['selector']}"
                    )
            elif kind == "canonical_reference":
                actual = _canonical_reference_revision(
                    conn, domain=pin["domain"], public_id=pin["public_id"]
                )
                if actual != pin["revision_sha256"]:
                    issues.append(
                        f"invariant {invariant_id} canonical reference does not resolve at the pinned revision: "
                        f"{pin['domain']}:{pin['public_id']}"
                    )
    return tuple(issues)


def invariant_item_sha256(item: Mapping[str, Any]) -> str:
    material = {key: value for key, value in item.items() if key != "item_sha256"}
    return hashlib.sha256(
        DECISION_INVARIANT_ITEM_DOMAIN + b"\x00" + canonical_json(material)
    ).hexdigest()


def invariant_projection_sha256(items: list[dict[str, Any]], withdrawals: list[dict[str, Any]]) -> str:
    return hashlib.sha256(
        DECISION_INVARIANT_PROJECTION_DOMAIN
        + b"\x00"
        + canonical_json({"items": items, "withdrawals": withdrawals})
    ).hexdigest()


def build_invariant_cursor(
    config: AgentMeshConfig,
    snapshot: ReadModelSnapshot,
    *,
    selector: Mapping[str, Any],
    projection_sha256: str,
) -> dict[str, Any]:
    cursor: dict[str, Any] = {
        "store_id": config.store_id,
        "event_seq": snapshot.event_seq,
        "source_log_sha256": snapshot.source_log_sha256,
        "tail_event_sha256": snapshot.tail_event_sha256,
        "selector_sha256": hashlib.sha256(canonical_json(selector)).hexdigest(),
        "projection_sha256": projection_sha256,
    }
    cursor["cursor_sha256"] = hashlib.sha256(canonical_json(cursor)).hexdigest()
    return cursor


def validate_invariant_cursor(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != INVARIANT_CURSOR_FIELDS:
        raise DecisionInvariantError("changed-since cursor must use the exact invariant cursor fields")
    cursor = dict(value)
    if not isinstance(cursor["event_seq"], int) or isinstance(cursor["event_seq"], bool) or cursor["event_seq"] < 0:
        raise DecisionInvariantError("changed-since cursor event_seq is invalid")
    if not isinstance(cursor["store_id"], str) or not cursor["store_id"]:
        raise DecisionInvariantError("changed-since cursor store_id is invalid")
    for field in INVARIANT_CURSOR_FIELDS - {"store_id", "event_seq"}:
        _sha256(cursor[field], field=f"changed-since cursor {field}")
    material = {key: value for key, value in cursor.items() if key != "cursor_sha256"}
    if hashlib.sha256(canonical_json(material)).hexdigest() != cursor["cursor_sha256"]:
        raise DecisionInvariantError("changed-since cursor self-hash is invalid")
    return cursor


def compare_invariant_cursors(
    prior_value: Any,
    current: Mapping[str, Any],
    *,
    successor_prev_event_hash: str | None,
    prior_prefix_source_log_sha256: str | None,
    has_records: bool,
) -> str:
    prior = validate_invariant_cursor(prior_value)
    if prior["store_id"] != current["store_id"]:
        return "store_mismatch"
    if prior["selector_sha256"] != current["selector_sha256"]:
        return "selector_changed"
    prior_seq = int(prior["event_seq"])
    current_seq = int(current["event_seq"])
    if prior_seq > current_seq:
        return "rolled_back"
    if prior_seq == current_seq:
        return "unchanged" if prior == dict(current) else "history_changed"
    if prior_seq == 0:
        empty_sha = hashlib.sha256(b"").hexdigest()
        return (
            "advanced"
            if has_records
            and prior["tail_event_sha256"] == SENTINEL_PREV_HASH
            and prior["source_log_sha256"] == empty_sha
            else "history_changed"
        )
    return (
        "advanced"
        if successor_prev_event_hash == prior["tail_event_sha256"]
        and prior_prefix_source_log_sha256 == prior["source_log_sha256"]
        else "history_changed"
    )


def _selected_decision_rows(
    conn: sqlite3.Connection,
    *,
    selector: Mapping[str, Any],
    include_proposed: bool,
) -> tuple[list[sqlite3.Row], dict[str, list[dict[str, Any]]]]:
    statuses = {"accepted", "in_force"}
    if include_proposed:
        statuses.add("proposed")
    matches_by_decision: dict[str, list[dict[str, Any]]] = {}
    if selector["kind"] == "path":
        _paths, applicable = evaluate_decision_applicability(
            conn,
            selector["paths"],
            include_proposed=include_proposed,
            max_operations=250_000,
            max_result_items=20_000,
            max_estimated_bytes=2 * 1024 * 1024,
        )
        ids = [str(item["id"]) for item in applicable]
        for item in applicable:
            matches_by_decision[str(item["id"])] = list(item.get("matches", []))
    elif selector["kind"] == "decision":
        ids = [str(selector["decision"])]
    else:
        linked_ids: list[str] = []
        if selector["kind"] == "work":
            linked_ids = [str(selector["work"])]
        else:
            linked_ids = [
                str(row["id"])
                for row in conn.execute(
                    "SELECT id FROM backlog_items WHERE lane=? ORDER BY id",
                    (selector["lane"],),
                )
            ]
        ids = [
            str(row["human_id"])
            for row in conn.execute(
                "SELECT DISTINCT d.human_id FROM decisions d "
                "LEFT JOIN decision_evidence e ON e.dec_ulid=d.dec_ulid "
                "WHERE d.applicability_scope='repository' OR e.ref_value IN ("
                + ",".join("?" for _ in linked_ids)
                + ") ORDER BY d.human_id",
                tuple(linked_ids),
            )
        ] if linked_ids else [
            str(row["human_id"])
            for row in conn.execute(
                "SELECT human_id FROM decisions WHERE applicability_scope='repository' ORDER BY human_id"
            )
        ]
    rows: list[sqlite3.Row] = []
    seen: set[str] = set()
    for identifier in ids:
        dec_ulid = resolve_decision(conn, identifier)
        row = conn.execute("SELECT * FROM decisions WHERE dec_ulid=?", (dec_ulid,)).fetchone() if dec_ulid else None
        if row is None or str(row["status"]) not in statuses or str(row["dec_ulid"]) in seen:
            continue
        rows.append(row)
        seen.add(str(row["dec_ulid"]))
    rows.sort(key=lambda row: str(row["human_id"]).encode("utf-8"))
    return rows, matches_by_decision


def _projected_invariant_items(
    config: AgentMeshConfig,
    conn: sqlite3.Connection,
    *,
    selector: Mapping[str, Any],
    include_proposed: bool,
    resolve_pins: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    rows, matches = _selected_decision_rows(
        conn, selector=selector, include_proposed=include_proposed
    )
    authoritative: list[dict[str, Any]] = []
    proposed: list[dict[str, Any]] = []
    warnings: list[str] = []
    for row in rows:
        raw_meta = json_loads(row["meta_json"], {})
        meta = raw_meta if isinstance(raw_meta, dict) else {}
        raw_invariants = meta.get("invariants", [])
        try:
            invariants = normalize_decision_invariants(raw_invariants)
        except DecisionInvariantError as exc:
            raise DecisionInvariantError(
                f"{row['human_id']} invariants are invalid: {exc}"
            ) from exc
        checks = [
            str(item["check_name"])
            for item in conn.execute(
                "SELECT check_name FROM decision_checks WHERE dec_ulid=? ORDER BY rowid",
                (row["dec_ulid"],),
            )
        ]
        verification = [
            decision_verification_from_projection(item)
            for item in conn.execute(
                "SELECT command, execution_mode, argv_json, definition_json, expected_signal, "
                "runtime_cost, drift_risk FROM decision_verifications "
                "WHERE dec_ulid=? ORDER BY rowid",
                (row["dec_ulid"],),
            )
        ]
        has_executable_verification = any(
            item.get("execution_mode") == VERIFICATION_EXECUTION_MODE_SAFE_ARGV_V1
            for item in verification
        )
        if resolve_pins:
            issues = invariant_resolution_issues(
                conn,
                config.project_root,
                invariants=invariants,
                required_checks=checks,
                verification=verification,
            )
            if issues:
                raise DecisionInvariantError(
                    f"{row['human_id']} has unresolved invariant pins: {'; '.join(issues)}"
                )
        revision_sha = decision_revision_sha_from_projection(conn, row)
        status = str(row["status"])
        for invariant in invariants:
            pins = [
                {
                    **pin,
                    "canonical_identifier": invariant_pin_identifier(pin),
                    "resolution": "current",
                }
                for pin in invariant["pinned_by"]
            ]
            item: dict[str, Any] = {
                "schema": DECISION_INVARIANT_SCHEMA,
                "logical_identity": {
                    "decision_human_id": str(row["human_id"]),
                    "invariant_id": invariant["invariant_id"],
                },
                "version_identity": {
                    "decision_human_id": str(row["human_id"]),
                    "invariant_id": invariant["invariant_id"],
                    "decision_revision_sha256": revision_sha,
                },
                "decision_revision_sha256": revision_sha,
                "rule": invariant["rule"],
                "tier": str(row["tier"]),
                "status": status,
                "effective_enforcement": (
                    "none"
                    if status == "proposed"
                    else "advisory"
                    if enforcement_for_tier(str(row["tier"])) != "none"
                    else "none"
                ),
                "disposition": (
                    "requires_check"
                    if status != "proposed" and has_executable_verification
                    else "advisory"
                ),
                "applicability_scope": str(row["applicability_scope"]),
                "matches": matches.get(str(row["human_id"]), []),
                "pinned_by": pins,
            }
            item["item_sha256"] = invariant_item_sha256(item)
            (proposed if status == "proposed" else authoritative).append(item)

    def item_order(item: dict[str, Any]) -> tuple[bytes, bytes, str]:
        return (
            item["logical_identity"]["decision_human_id"].encode("utf-8"),
            item["logical_identity"]["invariant_id"].encode("utf-8"),
            item["decision_revision_sha256"],
        )

    authoritative.sort(key=item_order)
    proposed.sort(key=item_order)
    return authoritative, proposed, warnings


def _historical_projection_items(
    config: AgentMeshConfig,
    snapshot: ReadModelSnapshot,
    *,
    event_seq: int,
    selector: Mapping[str, Any],
    include_proposed: bool,
) -> list[dict[str, Any]]:
    """Replay the verified prefix needed to compute an exact bounded delta."""

    from agent_mesh.store.rebuild import apply_record
    from agent_mesh.store.sqlite import initialize_schema

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in snapshot.records[:event_seq]:
            apply_record(record, config, conn=conn, require_next=True)
        authoritative, proposed, _warnings = _projected_invariant_items(
            config,
            conn,
            selector=selector,
            include_proposed=include_proposed,
            resolve_pins=False,
        )
        return sorted(
            [*authoritative, *proposed],
            key=lambda item: (
                item["logical_identity"]["decision_human_id"].encode("utf-8"),
                item["logical_identity"]["invariant_id"].encode("utf-8"),
                item["decision_revision_sha256"],
            ),
        )
    finally:
        conn.close()


def normalize_invariant_selector(
    *,
    paths: Iterable[str] = (),
    decision: str = "",
    work: str = "",
    lane: str = "",
    include_proposed: bool = False,
) -> dict[str, Any]:
    normalized_paths = tuple(paths)
    selector_count = sum(bool(value) for value in (normalized_paths, decision, work, lane))
    if selector_count != 1:
        raise DecisionInvariantError(
            "select exactly one invariant scope: path, decision, linked work, or lane"
        )
    if normalized_paths:
        selector: dict[str, Any] = {
            "kind": "path",
            "paths": list(normalize_candidate_paths(normalized_paths)),
        }
    elif decision:
        selector = {"kind": "decision", "decision": decision.strip()}
    elif work:
        selector = {"kind": "work", "work": work.strip()}
    else:
        selector = {"kind": "lane", "lane": lane.strip()}
    if not all(value for key, value in selector.items() if key != "kind"):
        raise DecisionInvariantError("invariant selector value must not be empty")
    selector["include_proposed"] = include_proposed
    return selector


def validate_invariant_projection_limits(*, max_items: int, max_bytes: int) -> None:
    if not 1 <= max_items <= MAX_INVARIANTS:
        raise DecisionInvariantError(f"max_items must be from 1 to {MAX_INVARIANTS}")
    if not 1024 <= max_bytes <= MAX_INVARIANT_PROJECTION_BYTES:
        raise DecisionInvariantError(
            f"max_bytes must be from 1024 to {MAX_INVARIANT_PROJECTION_BYTES}"
        )


def build_unavailable_invariant_projection(
    config: AgentMeshConfig,
    *,
    selector: Mapping[str, Any],
    diagnostic: str,
) -> dict[str, Any]:
    from agent_mesh.core.context_delivery import default_delivery_report

    return {
        "schema": DECISION_INVARIANT_PROJECTION_SCHEMA,
        "complete": False,
        "context_status": "incomplete",
        "repository": {
            "project_key": config.project_key,
            "store_id": config.store_id,
            "event_seq": None,
            "privacy_class": "project_private",
            "invariant_contract_activation": None,
            "automatic_delivery": default_delivery_report(),
        },
        "request": dict(selector),
        "freshness": {
            "status": "unavailable",
            "projection_changed": None,
            "cursor": None,
        },
        "items": [],
        "withdrawals": [],
        "warnings": [diagnostic[:1000]],
        "required_follow_up": [
            "Restore a stable hash-chain-verified canonical snapshot and retry."
        ],
    }


def build_invariant_projection(
    config: AgentMeshConfig,
    snapshot: ReadModelSnapshot,
    *,
    paths: Iterable[str] = (),
    decision: str = "",
    work: str = "",
    lane: str = "",
    include_proposed: bool = False,
    changed_since: Any = None,
    max_items: int = MAX_INVARIANTS,
    max_bytes: int = MAX_INVARIANT_PROJECTION_BYTES,
) -> dict[str, Any]:
    """Build one bounded, deterministic provider-neutral Current Rules envelope."""

    validate_invariant_projection_limits(max_items=max_items, max_bytes=max_bytes)
    selector = normalize_invariant_selector(
        paths=paths,
        decision=decision,
        work=work,
        lane=lane,
        include_proposed=include_proposed,
    )
    from agent_mesh.core.context_delivery import default_delivery_report

    repository = {
        "project_key": config.project_key,
        "store_id": config.store_id,
        "event_seq": snapshot.event_seq,
        "privacy_class": "project_private",
        "invariant_contract_activation": invariant_contract_activation(snapshot.conn),
        "automatic_delivery": default_delivery_report(),
        "compatibility_projection": {
            "mode": config.decision_invariants.markdown_mode,
            "selector_paths": list(config.decision_invariants.selector_paths),
            "target": (
                config.decision_invariants.separate_path
                if config.decision_invariants.markdown_mode == "separate_file"
                else config.decision_invariants.managed_target
            ),
        },
    }

    try:
        authoritative, proposed, projection_warnings = _projected_invariant_items(
            config,
            snapshot.conn,
            selector=selector,
            include_proposed=include_proposed,
            resolve_pins=True,
        )
    except (DecisionApplicabilityBudgetExceeded, DecisionInvariantError) as exc:
        return _incomplete_projection(config, snapshot, selector, str(exc))
    warnings = [*snapshot.warnings, *projection_warnings]
    if len(proposed) > MAX_PROPOSED_INVARIANTS or len(canonical_json(proposed)) > MAX_PROPOSED_INVARIANT_PROJECTION_BYTES:
        return _incomplete_projection(
            config,
            snapshot,
            selector,
            "Proposed invariant projection exceeds its independent bound",
            first_omitted=(proposed[MAX_PROPOSED_INVARIANTS]["logical_identity"] if len(proposed) > MAX_PROPOSED_INVARIANTS else proposed[-1]["logical_identity"]),
        )
    if len(authoritative) > max_items:
        return _incomplete_projection(
            config,
            snapshot,
            selector,
            "authoritative invariant projection exceeds its item bound",
            first_omitted=authoritative[max_items]["logical_identity"],
        )
    current_items = sorted(
        [*authoritative, *proposed],
        key=lambda item: (
            item["logical_identity"]["decision_human_id"].encode("utf-8"),
            item["logical_identity"]["invariant_id"].encode("utf-8"),
            item["decision_revision_sha256"],
        ),
    )
    withdrawals: list[dict[str, Any]] = []
    projection_sha = invariant_projection_sha256(current_items, withdrawals)
    cursor = build_invariant_cursor(
        config, snapshot, selector=selector, projection_sha256=projection_sha
    )
    full_probe = {
        "schema": DECISION_INVARIANT_PROJECTION_SCHEMA,
        "complete": True,
        "context_status": "complete",
        "repository": repository,
        "request": selector,
        "freshness": {
            "status": "current",
            "projection_changed": None,
            "cursor": cursor,
        },
        "items": current_items,
        "withdrawals": [],
        "warnings": sorted(set(warnings)),
        "required_follow_up": [],
    }
    if len(canonical_json(full_probe)) > max_bytes:
        first = current_items[0]["logical_identity"] if current_items else None
        return _incomplete_projection(
            config,
            snapshot,
            selector,
            "authoritative invariant projection exceeds its rendered-byte bound",
            first_omitted=first,
        )
    freshness_status = "current"
    projection_changed: bool | None = None
    items = current_items
    if changed_since is not None:
        try:
            prior = validate_invariant_cursor(changed_since)
        except DecisionInvariantError:
            return _incomplete_projection(
                config, snapshot, selector, "changed-since cursor is invalid", freshness="invalid_prior"
            )
        successor_prev = None
        prefix_source_sha = None
        if 0 <= int(prior["event_seq"]) < len(snapshot.records):
            successor_prev = str(snapshot.records[int(prior["event_seq"])].get("prev_event_hash") or "")
        if 0 <= int(prior["event_seq"]) <= len(snapshot.records):
            prefix_source_sha = hashlib.sha256(
                b"".join(
                    canonical_json(record) + b"\n"
                    for record in snapshot.records[: int(prior["event_seq"])]
                )
            ).hexdigest()
        freshness_status = compare_invariant_cursors(
            prior,
            cursor,
            successor_prev_event_hash=successor_prev,
            prior_prefix_source_log_sha256=prefix_source_sha,
            has_records=bool(snapshot.records),
        )
        if freshness_status not in {"unchanged", "advanced"}:
            return _incomplete_projection(
                config,
                snapshot,
                selector,
                f"canonical cursor lineage is {freshness_status}",
                freshness=freshness_status,
            )
        projection_changed = prior["projection_sha256"] != projection_sha
        if freshness_status == "unchanged" or not projection_changed:
            items = []
        else:
            try:
                prior_items = _historical_projection_items(
                    config,
                    snapshot,
                    event_seq=int(prior["event_seq"]),
                    selector=selector,
                    include_proposed=include_proposed,
                )
            except (DecisionApplicabilityBudgetExceeded, DecisionInvariantError, RuntimeError) as exc:
                return _incomplete_projection(
                    config,
                    snapshot,
                    selector,
                    f"prior projection cannot be reconstructed: {exc}",
                    freshness="unavailable",
                )
            current_versions = {
                canonical_json(item["version_identity"]): item for item in current_items
            }
            prior_versions = {
                canonical_json(item["version_identity"]): item for item in prior_items
            }
            items = [
                item
                for key, item in current_versions.items()
                if key not in prior_versions
            ]
            withdrawals = [
                {
                    "logical_identity": item["logical_identity"],
                    "version_identity": item["version_identity"],
                    "item_sha256": item["item_sha256"],
                    "reason": "replaced_or_withdrawn",
                }
                for key, item in prior_versions.items()
                if key not in current_versions
            ]
    envelope: dict[str, Any] = {
        "schema": DECISION_INVARIANT_PROJECTION_SCHEMA,
        "complete": True,
        "context_status": "complete",
        "repository": repository,
        "request": selector,
        "freshness": {
            "status": freshness_status,
            "projection_changed": projection_changed,
            "cursor": cursor,
        },
        "items": items,
        "withdrawals": withdrawals,
        "warnings": sorted(set(warnings)),
        "required_follow_up": [],
    }
    if len(canonical_json(envelope)) > max_bytes:
        first = (
            current_items[0]["logical_identity"]
            if current_items
            else withdrawals[0]["logical_identity"]
            if withdrawals
            else None
        )
        return _incomplete_projection(
            config,
            snapshot,
            selector,
            "authoritative invariant projection exceeds its rendered-byte bound",
            first_omitted=first,
        )
    return envelope


def _incomplete_projection(
    config: AgentMeshConfig,
    snapshot: ReadModelSnapshot,
    selector: Mapping[str, Any],
    diagnostic: str,
    *,
    first_omitted: Mapping[str, Any] | None = None,
    freshness: str = "unavailable",
) -> dict[str, Any]:
    from agent_mesh.core.context_delivery import default_delivery_report

    follow_up = "Narrow the exact selector or raise the caller's bounded limits."
    if freshness not in {"unavailable"}:
        follow_up = "Discard the prior cursor and perform a complete bounded rehydration."
    return {
        "schema": DECISION_INVARIANT_PROJECTION_SCHEMA,
        "complete": False,
        "context_status": "incomplete",
        "repository": {
            "project_key": config.project_key,
            "store_id": config.store_id,
            "event_seq": snapshot.event_seq,
            "privacy_class": "project_private",
            "invariant_contract_activation": invariant_contract_activation(snapshot.conn),
            "automatic_delivery": default_delivery_report(),
            "compatibility_projection": {
                "mode": config.decision_invariants.markdown_mode,
                "selector_paths": list(config.decision_invariants.selector_paths),
                "target": (
                    config.decision_invariants.separate_path
                    if config.decision_invariants.markdown_mode == "separate_file"
                    else config.decision_invariants.managed_target
                ),
            },
        },
        "request": dict(selector),
        "freshness": {"status": freshness, "projection_changed": None, "cursor": None},
        "items": [],
        "withdrawals": [],
        "warnings": [
            diagnostic[:1000],
            *( 
                [
                    "first omitted logical identity: "
                    f"{first_omitted.get('decision_human_id', '')}:"
                    f"{first_omitted.get('invariant_id', '')}"
                ]
                if first_omitted
                else []
            ),
        ],
        "required_follow_up": [follow_up],
    }
