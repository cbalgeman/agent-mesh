"""D045 project-scoped, default-off Human Action writer capability.

Canonical grant validation/replay is deterministic. Current installed readers,
managed load, and producer receipts are separate, ephemeral admission facts.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import sqlite3
import re
import secrets
import stat
import threading
import unicodedata
from datetime import datetime, timezone
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, Mapping

from agent_mesh.core.hashing import canonical_json, hash_event_line
from agent_mesh.store.sqlite import json_dumps


WRITER_CAPABILITY_SCHEMA = "agent-mesh.human-action-writer-capability.v1"
WRITER_CAPABILITY_EVENT = "human_action_writer_capability_changed"
WRITER_CAPABILITY_ENTITY = "human-action-writer-capability"
WRITER_CAPABILITY_NAME = "human_action_v2_response_v3"
D045_REVISION_SHA256 = "477921488da0d20d19a79ae0d40dc153ea1e355a13d5f3896636ebf6e0470a00"
D046_REVISION_SHA256 = "627157d8aade30f5184fee7cb393a6fc56e56d108bbf9432e96f284ae73b4aaf"
FROZEN_WRITER_FIXTURE_EVENTS_SHA256 = "b9deb3a0a9026b5cbedfa24779ca125c208244c0137eb5ce80305bf687128e99"
FROZEN_WRITER_FIXTURE_MANIFEST_SHA256 = "34a35bb9703b6ed1547644709b507081dec20969010ab6a810f9c1861822a168"


def writer_contract_manifest_sha256() -> str:
    from agent_mesh.store.rebuild import PROJECTION_VERSION
    manifest = {
        "schema": "agent-mesh.human-action-writer-contract.v1",
        "decision_id": "D045",
        "decision_revision_sha256": D045_REVISION_SHA256,
        "supplements": [{"decision_id": "D046", "decision_revision_sha256": D046_REVISION_SHA256}],
        "projection_version": PROJECTION_VERSION,
        "read": {
            "configuration": ["agent-mesh.human-action-config.v1"],
            "action": ["agent-mesh.human-action.v1", "agent-mesh.human-action.v2"],
            "response": ["agent-mesh.human-action.v1", "agent-mesh.human-action-response.v2", "agent-mesh.human-action-response.v3"],
            "capability": [WRITER_CAPABILITY_SCHEMA],
        },
        "supported_write": {
            "action": ["agent-mesh.human-action.v1", "agent-mesh.human-action.v2"],
            "response": ["agent-mesh.human-action.v1", "agent-mesh.human-action-response.v2", "agent-mesh.human-action-response.v3"],
        },
        "reason_ceiling_utf8_bytes": {"v1": 2048, "v2": 4096},
        "grouped_answer_commit": "atomic_exact_revision_all_questions",
    }
    return hashlib.sha256(canonical_json(manifest)).hexdigest()
ABSENT_WRITER_REVISION_SHA256 = hashlib.sha256(
    b"agent-mesh.human-action-writer-capability.absent.v1"
).hexdigest()
_WRITER_GUARDS: dict[int, tuple[object, str, str, str, Any, Mapping[str, Any], Any]] = {}
_CAPABILITY_APPEND_RECEIPTS: dict[int, tuple[object, str, int, str, bytes]] = {}
_HUMAN_CONFIRMATIONS: dict[int, object] = {}
_READINESS_REFRESH_ATTEMPTS: set[tuple[str, str, str, str, str]] = set()
_FIXTURE_ADMISSIONS: dict[int, tuple[object, dict[str, Any]]] = {}
_FIXTURE_RESERVATIONS: dict[int, tuple[object, object]] = {}
_FIXTURE_ADMISSIONS_LOCK = threading.Lock()
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_EVENT_ID = re.compile(r"ev_[0-9A-HJKMNP-TV-Z]{26}\Z")
_OPERATION_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_CAPABILITY_FIELDS = frozenset({
    "schema", "capability", "store_id", "state", "generation",
    "expected_revision_sha256", "configuration_revision_sha256", "contract",
    "bindings", "activation_evidence", "reason", "human_authority_mode",
    "human_authority_revision", "human_source", "preview_revision_sha256",
    "operation_key", "revision_sha256",
})
_CONTRACT_FIELDS = frozenset({
    "authority_store_id", "decision_id", "decision_revision_sha256",
    "acceptance_event_id", "contract_manifest_sha256",
})
_BINDING_FIELDS = frozenset({
    "project_root", "project_root_identity", "scope_manifest_sha256",
    "supported_reader_set_sha256", "writer_implementation_sha256",
    "writer_installation_identity",
})
_ROOT_ID_FIELDS = frozenset({"device", "inode", "store_id"})
_INSTALL_ID_FIELDS = frozenset({
    "python_executable", "import_root", "module_manifest_sha256",
})
_EVIDENCE_FIELDS = frozenset({
    "inventory_revision_sha256", "managed_load_at_confirmation",
    "compatibility_receipt_summaries", "experience_review_receipt",
    "proof_manifest_sha256",
})
_MANAGED_FIELDS = frozenset({
    "service_owner_revision", "process_generation", "loaded_implementation_sha256",
    "contract_manifest_sha256", "handshake_sha256",
})
_PROBE_SUMMARY_FIELDS = frozenset({
    "receipt_id", "producer_generation", "runner_implementation_sha256",
    "surface_id", "installation_identity", "implementation_sha256",
    "contract_manifest_sha256", "fixture_manifest_sha256", "case_set_sha256",
    "captured_result_sha256", "canonical_before_sha256", "canonical_after_sha256",
    "observed_utc",
})
_EXPERIENCE_FIELDS = frozenset({
    "review_subject_sha256", "reviewer_identity", "review_record_sha256",
    "outcome", "observation_receipt_ids", "completeness",
})


class HumanActionWriterError(ValueError):
    """A capability grant or current writer admission is invalid."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _closed(value: Any, fields: frozenset[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    return value


def _text(value: Any, label: str, *, max_bytes: int = 2048) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    if unicodedata.normalize("NFC", value) != value or any(
        unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"} for c in value
    ) or len(value.encode("utf-8")) > max_bytes:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    return value


def _sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or _SHA.fullmatch(value) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    return value


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    return value


def _event_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or _EVENT_ID.fullmatch(value) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    return value


def _utc(value: Any, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label)
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", label) from exc
    return value


def writer_capability_revision_sha256(payload: Mapping[str, Any]) -> str:
    """Bind all semantic fields including generation, excluding retry identity."""

    material = {key: value for key, value in payload.items()
                if key not in {"revision_sha256", "operation_key"}}
    return hashlib.sha256(WRITER_CAPABILITY_SCHEMA.encode() + b"\0" + canonical_json(material)).hexdigest()


def normalize_writer_capability_payload(value: Any) -> dict[str, Any]:
    """Validate a closed capability event without consulting current runtime."""

    payload = dict(_closed(value, _CAPABILITY_FIELDS, "payload"))
    if payload["schema"] != WRITER_CAPABILITY_SCHEMA or payload["capability"] != WRITER_CAPABILITY_NAME:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "schema/capability")
    from agent_mesh.config import STORE_ID_RE
    if not isinstance(payload["store_id"], str) or STORE_ID_RE.fullmatch(payload["store_id"]) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "store_id")
    state = payload["state"]
    if state not in {"enabled", "disabled"}:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "state")
    _positive_int(payload["generation"], "generation")
    _sha(payload["expected_revision_sha256"], "expected_revision_sha256")
    configuration_revision = payload["configuration_revision_sha256"]
    if state == "enabled" or configuration_revision is not None:
        _sha(configuration_revision, "configuration_revision_sha256")
    contract = _closed(payload["contract"], _CONTRACT_FIELDS, "contract")
    if not isinstance(contract["authority_store_id"], str) or STORE_ID_RE.fullmatch(contract["authority_store_id"]) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONTRACT_INVALID", "authority_store_id")
    if contract["decision_id"] != "D045" or contract["decision_revision_sha256"] != D045_REVISION_SHA256:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONTRACT_INVALID", "D045 revision")
    _event_id(contract["acceptance_event_id"], "acceptance_event_id")
    _sha(contract["contract_manifest_sha256"], "contract_manifest_sha256")
    if state == "enabled":
        bindings = _closed(payload["bindings"], _BINDING_FIELDS, "bindings")
        _text(bindings["project_root"], "project_root", max_bytes=4096)
        if not bindings["project_root"].startswith("/"):
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "project_root")
        root_id = _closed(bindings["project_root_identity"], _ROOT_ID_FIELDS, "project_root_identity")
        _positive_int(root_id["device"], "root device")
        _positive_int(root_id["inode"], "root inode")
        if root_id["store_id"] != payload["store_id"]:
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_STORE_MISMATCH")
        for key in ("scope_manifest_sha256", "supported_reader_set_sha256", "writer_implementation_sha256"):
            _sha(bindings[key], key)
        install = _closed(bindings["writer_installation_identity"], _INSTALL_ID_FIELDS, "writer_installation_identity")
        _text(install["python_executable"], "python_executable", max_bytes=4096)
        _text(install["import_root"], "import_root", max_bytes=4096)
        if not install["python_executable"].startswith("/") or not install["import_root"].startswith("/"):
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "writer_installation_identity")
        _sha(install["module_manifest_sha256"], "module_manifest_sha256")
        evidence = _closed(payload["activation_evidence"], _EVIDENCE_FIELDS, "activation_evidence")
        _sha(evidence["inventory_revision_sha256"], "inventory_revision_sha256")
        managed = _closed(evidence["managed_load_at_confirmation"], _MANAGED_FIELDS, "managed_load_at_confirmation")
        _positive_int(managed["service_owner_revision"], "service_owner_revision")
        _text(managed["process_generation"], "process_generation", max_bytes=256)
        for key in ("loaded_implementation_sha256", "contract_manifest_sha256", "handshake_sha256"):
            _sha(managed[key], key)
        summaries = evidence["compatibility_receipt_summaries"]
        if not isinstance(summaries, list) or not summaries or len(summaries) > 32:
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "compatibility_receipt_summaries")
        seen_receipts: set[str] = set()
        seen_surfaces: set[str] = set()
        for summary in summaries:
            item = _closed(summary, _PROBE_SUMMARY_FIELDS, "compatibility receipt")
            for key in _PROBE_SUMMARY_FIELDS - {"installation_identity", "observed_utc", "surface_id", "receipt_id", "producer_generation"}:
                _sha(item[key], key)
            for key in ("installation_identity", "observed_utc", "surface_id", "receipt_id", "producer_generation"):
                _text(item[key], key, max_bytes=4096)
            _utc(item["observed_utc"], "observed_utc")
            if item["receipt_id"] in seen_receipts or item["surface_id"] in seen_surfaces:
                raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "duplicate receipt/surface")
            seen_receipts.add(item["receipt_id"])
            seen_surfaces.add(item["surface_id"])
        review = _closed(evidence["experience_review_receipt"], _EXPERIENCE_FIELDS, "experience review")
        for key in ("review_subject_sha256", "review_record_sha256"):
            _sha(review[key], key)
        _text(review["reviewer_identity"], "reviewer_identity", max_bytes=128)
        if review["outcome"] != "pass" or review["completeness"] is not True:
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_EXPERIENCE_UNVERIFIED")
        ids = review["observation_receipt_ids"]
        if (not isinstance(ids, list) or not 1 <= len(ids) <= 32
                or any(not isinstance(x, str) or not x for x in ids)
                or len(set(ids)) != len(ids)):
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_EXPERIENCE_UNVERIFIED", "observations")
        _sha(evidence["proof_manifest_sha256"], "proof_manifest_sha256")
    elif payload["bindings"] is not None or payload["activation_evidence"] is not None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "disabled evidence")
    _text(payload["reason"], "reason", max_bytes=2048)
    if payload["human_authority_mode"] not in {"explicit_human_approvers", "legacy_participants"}:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID")
    _sha(payload["human_authority_revision"], "human_authority_revision")
    if payload["human_source"] != "interactive_cli":
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID", "source")
    _sha(payload["preview_revision_sha256"], "preview_revision_sha256")
    if not isinstance(payload["operation_key"], str) or _OPERATION_KEY.fullmatch(payload["operation_key"]) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "operation_key")
    _sha(payload["revision_sha256"], "revision_sha256")
    if payload["revision_sha256"] != writer_capability_revision_sha256(payload):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_REVISION_MISMATCH")
    if len(canonical_json(payload)) > 32768:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PAYLOAD_TOO_LARGE")
    return payload


def writer_capability_row(conn: Any) -> Any:
    return conn.execute(
        "SELECT * FROM human_action_writer_capability WHERE singleton_id=1"
    ).fetchone()


def writer_capability_grant(conn: Any) -> dict[str, Any] | None:
    row = writer_capability_row(conn)
    if row is None:
        return None
    # The authority that approved the current grant is immutable event data.
    # Never reinterpret historical capability replay using today's config.
    event_row = conn.execute(
        "SELECT payload_json FROM human_action_writer_capability_events "
        "WHERE event_seq=? AND generation=? AND revision_sha256=?",
        (row["event_seq"], row["generation"], row["revision_sha256"]),
    ).fetchone()
    event_payload = json.loads(str(event_row["payload_json"])) if event_row is not None else {}
    authority_valid = bool(
        event_payload.get("state") == row["state"]
        and event_payload.get("store_id") == row["store_id"]
        and event_payload.get("revision_sha256") == row["revision_sha256"]
    )
    return {
        "state": str(row["state"]),
        "generation": int(row["generation"]),
        "revision_sha256": str(row["revision_sha256"]),
        "store_id": str(row["store_id"]),
        "configuration_revision_sha256": row["configuration_revision_sha256"],
        "contract": json.loads(str(row["contract_json"])),
        "bindings": json.loads(str(row["bindings_json"])) if row["bindings_json"] is not None else None,
        "activation_evidence": json.loads(str(row["activation_evidence_json"])) if row["activation_evidence_json"] is not None else None,
        "human_authority_mode": event_payload.get("human_authority_mode") if authority_valid else None,
        "human_authority_revision": event_payload.get("human_authority_revision") if authority_valid else None,
    }


def human_action_writer_status(
    config: Any, *, conn: Any = None, producer: Any = None,
) -> dict[str, Any]:
    """Read one project's canonical grant and cheap, current producer evidence."""
    if conn is None:
        from agent_mesh.store.read_model import open_read_model
        with open_read_model(config) as snapshot:
            return human_action_writer_status(config, conn=snapshot.conn, producer=producer)
    if producer is None:
        from agent_mesh.core.human_action_writer_probe import default_writer_probe_producer
        producer = default_writer_probe_producer()
    grant = writer_capability_grant(conn)
    reasons: list[str] = []
    current: Mapping[str, Any] = {}
    if grant is None:
        reasons.append("project_capability_absent")
    elif grant["state"] != "enabled":
        reasons.append("project_capability_disabled")
    else:
        try:
            from agent_mesh.config import load_config
            fresh_config = load_config(config.project_root)
            authority_current = (
                fresh_config.store_id == config.store_id
                and fresh_config.events_path.resolve() == config.events_path.resolve()
                and fresh_config.decision_approval_authority_mode == grant["human_authority_mode"]
                and fresh_config.decision_approval_authority_revision == grant["human_authority_revision"]
            )
        except (OSError, RuntimeError, ValueError, KeyError):
            authority_current = False
        if not authority_current:
            reasons.append("human_authority_changed")
        if grant["store_id"] != config.store_id:
            reasons.append("project_store_mismatch")
        binding = grant["bindings"]
        if binding is None:
            reasons.append("project_root_mismatch")
        else:
            try:
                root = config.project_root.resolve(strict=True)
                identity = os.stat(root, follow_symlinks=False)
                expected = binding["project_root_identity"]
                if (str(root) != binding["project_root"] or
                        identity.st_dev != expected["device"] or
                        identity.st_ino != expected["inode"] or
                        config.store_id != expected["store_id"]):
                    reasons.append("project_root_mismatch")
            except (OSError, KeyError, TypeError):
                reasons.append("project_root_mismatch")
        row = conn.execute(
            "SELECT revision_sha256,enabled FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        if row is None or not bool(row["enabled"]):
            reasons.append("configuration_disabled")
        if row is None or row["revision_sha256"] != grant["configuration_revision_sha256"]:
            reasons.append("configuration_revision_changed")
        if (grant["contract"]["decision_revision_sha256"] != D045_REVISION_SHA256 or
                grant["contract"]["contract_manifest_sha256"] != writer_contract_manifest_sha256()):
            reasons.append("contract_revision_mismatch")
        if (grant["activation_evidence"] is None or
                grant["activation_evidence"].get("experience_review_receipt", {}).get("outcome") != "pass"):
            reasons.append("experience_review_missing")
        try:
            current = producer.cached_readiness(config, grant)
            if not isinstance(current, Mapping):
                current = {}
            if not current.get("ready"):
                reasons.extend(str(x) for x in current.get("reason_codes", ["reader_compatibility_unverified"]))
        except (AttributeError, RuntimeError, ValueError, OSError):
            reasons.append("reader_compatibility_unverified")
    effective = not reasons
    known_unavailable = [
        reason for reason in reasons
        if reason in {"reader_inventory_incomplete", "reader_compatibility_unverified",
                      "managed_handshake_unavailable", "writer_implementation_unverified",
                      "experience_review_missing"}
    ]
    checks = {}
    active_grant = grant is not None and grant["state"] == "enabled"
    for name, accepted in (
        ("canonical_grant", active_grant),
        ("project_binding", active_grant and not any(x in reasons for x in ("project_store_mismatch", "project_root_mismatch"))),
        ("configuration", active_grant and not any(x in reasons for x in ("configuration_disabled", "configuration_revision_changed"))),
        ("contract", active_grant and "contract_revision_mismatch" not in reasons),
        ("reader_inventory", current.get("inventory") is not None and "reader_inventory_incomplete" not in reasons),
        ("managed_load", current.get("managed_load") is not None and "managed_handshake_unavailable" not in reasons),
        ("installed_readers", bool(current.get("ready"))),
    ):
        if name != "canonical_grant" and not active_grant:
            check_state = "not_applicable"
        else:
            check_state = "pass" if accepted else ("unknown" if name in {"reader_inventory", "managed_load", "installed_readers"} else "fail")
        checks[name] = {
            "state": check_state,
            "evidence_sha256": None, "producer_receipt_id": None,
            "detail": "current" if accepted else ("not_applicable" if check_state == "not_applicable" else "unavailable_or_failed"),
        }
    return {
        "schema": "agent-mesh.human-action-writer-readiness.v1",
        "store_id": config.store_id,
        "project_root": str(config.project_root.resolve()),
        "canonical_state": grant["state"] if grant else "absent",
        "capability_revision_sha256": grant["revision_sha256"] if grant else ABSENT_WRITER_REVISION_SHA256,
        "generation": grant["generation"] if grant else 0,
        "effective_enabled": effective,
        "activation_ready": effective,
        "reason_codes": list(dict.fromkeys(reasons)),
        "checks": checks,
        "read_schemas": {
            "configuration": ["agent-mesh.human-action-config.v1"],
            "action": ["agent-mesh.human-action.v1", "agent-mesh.human-action.v2"],
            "response": ["agent-mesh.human-action.v1", "agent-mesh.human-action-response.v2", "agent-mesh.human-action-response.v3"],
            "capability": [WRITER_CAPABILITY_SCHEMA],
        },
        "write_schemas": {
            "action": ["agent-mesh.human-action.v1"] + (["agent-mesh.human-action.v2"] if effective else []),
            "response": ["agent-mesh.human-action.v1", "agent-mesh.human-action-response.v2"] + (["agent-mesh.human-action-response.v3"] if effective else []),
        },
        "contract": grant["contract"] if grant else None,
        "observed_bindings": grant["bindings"] if grant else None,
        "current_managed_load": current.get("managed_load"),
        "inventory": current.get("inventory"),
        "preview_revision_sha256": None,
        "completeness": {"complete": effective, "omitted_count": 0, "unavailable_inputs": known_unavailable},
        "observed_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "exact_receipt_route": "agent-q human-actions writer-status --json",
    }


def requires_writer_capability(kind: str, payload: Mapping[str, Any]) -> bool:
    schema = payload.get("schema") if isinstance(payload, Mapping) else None
    return (
        kind in {"human_action_created", "human_action_revised"}
        and schema == "agent-mesh.human-action.v2"
    ) or (
        kind == "human_action_responded"
        and schema == "agent-mesh.human-action-response.v3"
    )


class _DisposableWriterFixtureAdmission:
    __slots__ = ("session_nonce",)

    def __init__(self) -> None:
        self.session_nonce = secrets.token_urlsafe(32)


def _fixture_path_without_symlinks(path: Path) -> Path:
    """Require an existing, absolute, canonical path with no symlink ancestor."""
    path = path.absolute()
    if path != path.resolve(strict=True):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "path changed")
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        cursor /= part
        if stat.S_ISLNK(cursor.lstat().st_mode):
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "symlink path")
    return path


def _fixture_file(path: Path, *, maximum: int) -> bytes:
    _fixture_path_without_symlinks(path)
    if not stat.S_ISREG(path.stat(follow_symlinks=False).st_mode):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "not a regular file")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "file exceeds bound")
    return data


def _fixture_overlaps(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def _fixture_golden(golden_fixture_root: Path) -> dict[str, Any]:
    from agent_mesh.core.chain import verify_chain_bytes
    root = _fixture_path_without_symlinks(Path(golden_fixture_root))
    manifest_bytes = _fixture_file(root / "writer-fixture-manifest.json", maximum=65536)
    full = _fixture_file(root / ".agent-mesh" / "events.jsonl", maximum=8 * 1024 * 1024)
    if (hashlib.sha256(manifest_bytes).hexdigest() != FROZEN_WRITER_FIXTURE_MANIFEST_SHA256
            or hashlib.sha256(full).hexdigest() != FROZEN_WRITER_FIXTURE_EVENTS_SHA256
            or not verify_chain_bytes(full).ok):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_GOLDEN_INVALID")
    manifest = json.loads(manifest_bytes)
    required = {
        "schema", "store_id", "v1_action_id", "v2_action_id",
        "v2_created_revision_sha256", "v2_revised_revision_sha256",
        "v3_response_event_id", "capability_enable_event_id",
        "capability_disable_event_id", "events_sha256",
    }
    lines = full.splitlines(keepends=True)
    records = [json.loads(line) for line in lines]
    if (set(manifest) != required or manifest["schema"] != "agent-mesh.human-action-writer-fixture.v1"
            or manifest["events_sha256"] != FROZEN_WRITER_FIXTURE_EVENTS_SHA256
            or len(records) != 9 or [record.get("event_seq") for record in records] != list(range(1, 10))):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_GOLDEN_INVALID", "manifest/history")
    enable, v1, created, revised, answer, disable = records[3:]
    if (enable.get("kind") != WRITER_CAPABILITY_EVENT or enable.get("event_id") != manifest["capability_enable_event_id"]
            or enable["payload"].get("state") != "enabled"
            or v1.get("kind") != "human_action_created" or v1.get("entity_id") != manifest["v1_action_id"]
            or v1["payload"].get("schema") != "agent-mesh.human-action.v1"
            or created.get("kind") != "human_action_created" or revised.get("kind") != "human_action_revised"
            or created.get("entity_id") != manifest["v2_action_id"]
            or revised.get("entity_id") != manifest["v2_action_id"]
            or created["payload"].get("revision_sha256") != manifest["v2_created_revision_sha256"]
            or revised["payload"].get("revision_sha256") != manifest["v2_revised_revision_sha256"]
            or revised["payload"].get("schema") != "agent-mesh.human-action.v2"
            or answer.get("kind") != "human_action_responded"
            or answer.get("event_id") != manifest["v3_response_event_id"]
            or answer.get("entity_id") != manifest["v2_action_id"]
            or answer["payload"].get("schema") != "agent-mesh.human-action-response.v3"
            or answer["payload"].get("expected_revision_sha256") != manifest["v2_revised_revision_sha256"]
            or disable.get("kind") != WRITER_CAPABILITY_EVENT
            or disable.get("event_id") != manifest["capability_disable_event_id"]
            or disable["payload"].get("state") != "disabled"
            or enable["payload"].get("store_id") != manifest["store_id"]
            or disable["payload"].get("store_id") != manifest["store_id"]
            or revised["payload"].get("recipient") != answer.get("actor")
            or answer["payload"].get("configuration_revision_sha256")
               != revised["payload"].get("configuration_revision_sha256")):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_GOLDEN_INVALID", "fixed cases")
    questions = revised["payload"].get("questions")
    selections = answer["payload"].get("selected_answers")
    if (not isinstance(questions, list) or not isinstance(selections, list)
            or len(questions) != len(selections) or not questions):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_GOLDEN_INVALID", "complete answers")
    for question, selection in zip(questions, selections, strict=True):
        options = question.get("options")
        selected = selection.get("selected_option")
        if (not isinstance(options, list) or selection.get("question_id") != question.get("id")
                or selected not in options or selected.get("id") != selection.get("selected_choice_id")):
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_GOLDEN_INVALID", "answer order/options")
    request_payload = dict(answer["payload"])
    request_payload["selected_answers"] = [
        {"question_id": item["question_id"], "selected_choice_id": item["selected_choice_id"]}
        for item in selections
    ]
    return {
        "root": root, "manifest": manifest, "prefix": b"".join(lines[:7]),
        "answer": answer, "request_payload": request_payload,
        "config_sha256": hashlib.sha256(_fixture_file(root / ".agent-mesh" / "config.toml", maximum=131072)).hexdigest(),
    }


def _fixture_current_subject(config: Any, state: Mapping[str, Any]) -> None:
    from agent_mesh.config import load_config
    from agent_mesh.project_registry import registry_path
    from agent_mesh.store.read_model import capture_event_snapshot, open_read_model

    root = _fixture_path_without_symlinks(Path(state["root"]))
    if root != config.project_root.resolve(strict=True) or config.store_id != state["store_id"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "project")
    root_stat = root.stat(follow_symlinks=False)
    if (root_stat.st_dev, root_stat.st_ino) != state["root_identity"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "root replaced")
    fresh = load_config(root)
    if (fresh.events_path.resolve() != Path(state["events_path"])
            or fresh.config_path.resolve() != Path(state["config_path"])
            or fresh.store_id != state["store_id"]
            or fresh.decision_approval_authority_mode != state["human_authority_mode"]
            or fresh.decision_approval_authority_revision != state["human_authority_revision"]):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "configuration")
    for key, identity in (("events_path", state["events_identity"]),
                          ("config_path", state["config_identity"])):
        path = _fixture_path_without_symlinks(Path(state[key]))
        observed = path.stat(follow_symlinks=False)
        if (observed.st_dev, observed.st_ino) != identity:
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "file replaced")
    if hashlib.sha256(_fixture_file(fresh.config_path, maximum=131072)).hexdigest() != state["config_sha256"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "config bytes")
    registry = _fixture_path_without_symlinks(Path(state["registry_path"]))
    if hashlib.sha256(_fixture_file(registry, maximum=2 * 1024 * 1024)).hexdigest() != state["registry_sha256"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "registry changed")
    if registry != registry_path().resolve(strict=True):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "registry selector")
    for protected in state["protected_roots"]:
        if _fixture_overlaps(root, Path(protected).resolve(strict=False)):
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "protected root")
    snapshot = capture_event_snapshot(fresh, retain_source_bytes=True)
    if (snapshot.event_seq != 7 or snapshot.source_bytes != state["prefix"]
            or snapshot.source_log_sha256 != state["prefix_sha256"]):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_PREFIX_CHANGED")
    with open_read_model(fresh) as read_model:
        row = read_model.conn.execute(
            "SELECT state,recipient,revision_sha256,revision_number,contract_version,configuration_revision "
            "FROM human_actions WHERE action_id=?", (state["action_id"],),
        ).fetchone()
        configuration = read_model.conn.execute(
            "SELECT enabled,revision_sha256,recipients_json FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        if (row is None or row["state"] != "pending" or row["recipient"] != state["actor"]
                or row["revision_sha256"] != state["action_revision_sha256"]
                or int(row["revision_number"]) != 2
                or row["contract_version"] != "agent-mesh.human-action.v2"
                or row["configuration_revision"] != state["configuration_revision_sha256"]
                or configuration is None or not configuration["enabled"]
                or configuration["revision_sha256"] != state["configuration_revision_sha256"]
                or state["actor"] not in json.loads(str(configuration["recipients_json"]))):
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "projected action")


def _issue_disposable_writer_fixture_admission(
    config: Any, *, golden_fixture_root: Path, scope_manifest: Mapping[str, Any],
) -> _DisposableWriterFixtureAdmission:
    """Mint only for a fixed golden disposable prefix, never a production grant."""
    from agent_mesh.core.agent_instances import selected_agent_instance
    from agent_mesh.core.human_action_writer_probe import capture_explicit_root_inventory
    from agent_mesh.project_registry import registry_path

    if selected_agent_instance(""):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_HUMAN_REQUIRED")
    golden = _fixture_golden(golden_fixture_root)
    root = _fixture_path_without_symlinks(config.project_root)
    scratch_name = os.environ.get("TMPDIR", "").strip()
    if not scratch_name:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "scratch unavailable")
    # macOS publishes TMPDIR through /var, a system alias for /private/var.
    # Resolve only this OS-provided anchor; the fixture and project paths must
    # still be physically canonical with no symlink in any ancestor.
    scratch = _fixture_path_without_symlinks(Path(scratch_name).resolve(strict=True))
    if (root == scratch or scratch not in root.parents or _fixture_overlaps(root, golden["root"])):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "not a separate scratch clone")
    inventory = capture_explicit_root_inventory(scope_manifest)
    if (not inventory.get("scope_complete") or inventory.get("registry_parse_status") != "ok"
            or inventory.get("rows_accounted_for") != inventory.get("registry_row_count")
            or inventory.get("client_surfaces_complete") is not True):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_INVENTORY_INCOMPLETE")
    registry = _fixture_path_without_symlinks(registry_path())
    registry_sha = hashlib.sha256(_fixture_file(registry, maximum=2 * 1024 * 1024)).hexdigest()
    if registry_sha != inventory.get("registry_sha256"):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_INVENTORY_CHANGED")
    protected: list[str] = []
    known_stores: set[str] = set()
    for item in inventory.get("row_results", []):
        if item.get("root"):
            protected.append(str(Path(item["root"]).resolve(strict=False)))
        if item.get("reported_store_id"):
            known_stores.add(str(item["reported_store_id"]))
        if item.get("observed_store_id"):
            known_stores.add(str(item["observed_store_id"]))
    for item in scope_manifest.get("projects", []):
        protected.append(str(Path(item["root"]).resolve(strict=False)))
        known_stores.add(str(item["expected_store_id"]))
    if (config.store_id in known_stores
            or any(_fixture_overlaps(root, Path(item)) for item in protected)):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "live or registered project")
    if hashlib.sha256(_fixture_file(config.config_path, maximum=131072)).hexdigest() != golden["config_sha256"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "fixture config")
    manifest = golden["manifest"]
    answer = golden["answer"]
    state = {
        "pid": os.getpid(), "root": str(root), "store_id": manifest["store_id"],
        "root_identity": (root.stat(follow_symlinks=False).st_dev, root.stat(follow_symlinks=False).st_ino),
        "events_path": str(_fixture_path_without_symlinks(config.events_path)),
        "events_identity": (config.events_path.stat(follow_symlinks=False).st_dev,
                            config.events_path.stat(follow_symlinks=False).st_ino),
        "config_path": str(_fixture_path_without_symlinks(config.config_path)),
        "config_identity": (config.config_path.stat(follow_symlinks=False).st_dev,
                            config.config_path.stat(follow_symlinks=False).st_ino),
        "config_sha256": golden["config_sha256"],
        "human_authority_mode": config.decision_approval_authority_mode,
        "human_authority_revision": config.decision_approval_authority_revision,
        "registry_path": str(registry), "registry_sha256": registry_sha,
        "protected_roots": tuple(protected),
        "prefix": golden["prefix"], "prefix_sha256": hashlib.sha256(golden["prefix"]).hexdigest(),
        "actor": answer["actor"], "action_id": manifest["v2_action_id"],
        "thread_id": answer["thread_id"],
        "action_revision_sha256": manifest["v2_revised_revision_sha256"],
        "configuration_revision_sha256": answer["payload"]["configuration_revision_sha256"],
        "expected_payload": answer["payload"], "request_payload": golden["request_payload"],
    }
    if config.store_id != state["store_id"]:
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_SUBJECT_INVALID", "fixture store")
    _fixture_current_subject(config, state)
    token = _DisposableWriterFixtureAdmission()
    with _FIXTURE_ADMISSIONS_LOCK:
        if len(_FIXTURE_ADMISSIONS) >= 8:
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_CAPACITY_EXHAUSTED")
        _FIXTURE_ADMISSIONS[id(token)] = (token, state)
    return token


def _disposable_writer_fixture_subject(token: object) -> dict[str, Any] | None:
    with _FIXTURE_ADMISSIONS_LOCK:
        current = _FIXTURE_ADMISSIONS.get(id(token))
    if current is None or current[0] is not token:
        return None
    state = current[1]
    return {
        "session_nonce": token.session_nonce,
        "store_id": state["store_id"], "project_root": state["root"],
        "action_id": state["action_id"],
        "revision_sha256": state["action_revision_sha256"],
        "configuration_revision_sha256": state["configuration_revision_sha256"],
        "operation_key": state["expected_payload"]["operation_key"],
        "selected_answers": state["request_payload"]["selected_answers"],
    }


def _invalidate_disposable_writer_fixture_admission(token: object) -> None:
    with _FIXTURE_ADMISSIONS_LOCK:
        if (current := _FIXTURE_ADMISSIONS.get(id(token))) is not None and current[0] is token:
            _FIXTURE_ADMISSIONS.pop(id(token), None)
        for key, (_, admission) in list(_FIXTURE_RESERVATIONS.items()):
            if admission is token:
                _FIXTURE_RESERVATIONS.pop(key, None)


def _reserve_disposable_writer_fixture_admission(
    config: Any, token: object, *, kind: str, actor: str, action_id: str | None,
    payload: Mapping[str, Any],
) -> object:
    from agent_mesh.core.agent_instances import selected_agent_instance
    with _FIXTURE_ADMISSIONS_LOCK:
        current = _FIXTURE_ADMISSIONS.get(id(token))
    if current is None or current[0] is not token or current[1]["pid"] != os.getpid():
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_ADMISSION_INVALID")
    state = current[1]
    if (selected_agent_instance("") or kind != "human_action_responded"
            or actor != state["actor"] or action_id != state["action_id"]
            or canonical_json(payload) != canonical_json(state["request_payload"])):
        raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_ADMISSION_INVALID", "operation")
    _fixture_current_subject(config, state)
    reservation = object()
    with _FIXTURE_ADMISSIONS_LOCK:
        if _FIXTURE_ADMISSIONS.get(id(token)) != current:
            raise HumanActionWriterError("HUMAN_ACTION_FIXTURE_ADMISSION_INVALID", "session ended")
        _FIXTURE_RESERVATIONS[id(reservation)] = (reservation, token)
    return reservation


def _discard_disposable_writer_fixture_reservation(reservation: object) -> None:
    with _FIXTURE_ADMISSIONS_LOCK:
        if (current := _FIXTURE_RESERVATIONS.get(id(reservation))) is not None and current[0] is reservation:
            _FIXTURE_RESERVATIONS.pop(id(reservation), None)


def _validate_disposable_writer_fixture_guard(
    reservation: object, lock_handle: Any, events_path: Path, event: Any,
) -> bool:
    from agent_mesh.config import config_from_agent_dir
    from agent_mesh.core.agent_instances import selected_agent_instance
    from agent_mesh.core.lock import is_active_lock_handle
    with _FIXTURE_ADMISSIONS_LOCK:
        reserved = _FIXTURE_RESERVATIONS.get(id(reservation))
        current = _FIXTURE_ADMISSIONS.get(id(reserved[1])) if reserved and reserved[0] is reservation else None
    if current is None or current[0] is not reserved[1]:
        return False
    state = current[1]
    try:
        path = _fixture_path_without_symlinks(Path(events_path))
        if (not is_active_lock_handle(lock_handle, path.parent / ".mail-lock")
                or selected_agent_instance("") or event.actor_instance_id
                or state["pid"] != os.getpid() or str(path) != state["events_path"]
                or event.kind != "human_action_responded"
                or event.entity_id != state["action_id"] or event.thread_id != state["thread_id"]
                or event.actor != state["actor"]
                or canonical_json(event.payload) != canonical_json(state["expected_payload"])):
            return False
        _fixture_current_subject(config_from_agent_dir(path.parent), state)
        return True
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return False


def _consume_disposable_writer_fixture_guard(
    reservation: object, lock_handle: Any, events_path: Path, event: Any,
) -> bool:
    if not _validate_disposable_writer_fixture_guard(reservation, lock_handle, events_path, event):
        return False
    with _FIXTURE_ADMISSIONS_LOCK:
        reserved = _FIXTURE_RESERVATIONS.pop(id(reservation), None)
        if reserved is None or reserved[0] is not reservation:
            return False
        token = reserved[1]
        current = _FIXTURE_ADMISSIONS.pop(id(token), None)
        return current is not None and current[0] is token


def refresh_writer_readiness_if_cold(config: Any, *, producer: Any = None) -> None:
    """One bounded installed-proof attempt before any project/owner append lock.

    Ordinary status polling is cache-only. Missing selectors or failed evidence
    leave the capability OFF; an explicit read-only refresh can retry later.
    """
    scope_file = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_SCOPE_FILE", "").strip()
    fixture_file = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_FIXTURE_FILE", "").strip()
    if not scope_file or not fixture_file:
        return
    if producer is None:
        from agent_mesh.core.human_action_writer_probe import default_writer_probe_producer
        producer = default_writer_probe_producer()
    from agent_mesh.store.read_model import open_read_model
    with open_read_model(config) as snapshot:
        grant = writer_capability_grant(snapshot.conn)
        if grant is None or grant["state"] != "enabled":
            return
        if (grant["human_authority_mode"] != config.decision_approval_authority_mode
                or grant["human_authority_revision"] != config.decision_approval_authority_revision):
            return
        if producer.cached_readiness(config, grant).get("ready"):
            return
    key = (
        str(getattr(producer, "generation", id(producer))), config.store_id,
        grant["revision_sha256"], scope_file, fixture_file,
    )
    if key in _READINESS_REFRESH_ATTEMPTS:
        return
    _READINESS_REFRESH_ATTEMPTS.add(key)
    try:
        producer.refresh_readiness(config)
    except (AttributeError, OSError, RuntimeError, ValueError):
        # The caller's subsequent status reports the remaining unknown gates.
        return


@contextmanager
def writer_event_append_guard(config: Any, kind: str, payload: Mapping[str, Any]):
    """Acquire and retain managed ownership BEFORE the project mail lock."""
    from agent_mesh.core.human_action_writer_probe import default_writer_probe_producer
    producer = default_writer_probe_producer()
    refresh_writer_readiness_if_cold(config, producer=producer)
    status = human_action_writer_status(config, producer=producer)
    if not status["effective_enabled"]:
        raise HumanActionWriterError(
            "HUMAN_ACTION_CONTRACT_WRITE_DISABLED", ",".join(status["reason_codes"])
        )
    from agent_mesh.store.read_model import open_read_model
    with open_read_model(config) as snapshot:
        grant = writer_capability_grant(snapshot.conn)
    assert grant is not None
    current = producer.cached_readiness(config, grant)
    if not current.get("ready") or not current.get("managed_load"):
        raise HumanActionWriterError("HUMAN_ACTION_CONTRACT_WRITE_DISABLED", "managed_handshake_unavailable")
    with producer.current_managed_lease(config, current["managed_load"]) as witness:
        status = human_action_writer_status(config, producer=producer)
        if not status["effective_enabled"]:
            raise HumanActionWriterError(
                "HUMAN_ACTION_CONTRACT_WRITE_DISABLED", ",".join(status["reason_codes"])
            )
        marker = object()
        _WRITER_GUARDS[id(marker)] = (
            marker, str(config.events_path.resolve()), kind,
            status["capability_revision_sha256"], witness, current["managed_load"], producer,
        )
        try:
            yield marker
        finally:
            _WRITER_GUARDS.pop(id(marker), None)


def validate_writer_guard(marker: object, events_path: Any, kind: str, payload: Mapping[str, Any]) -> bool:
    current = _WRITER_GUARDS.get(id(marker))
    if not (current and current[0] is marker and current[1] == str(events_path.resolve())
            and current[2] == kind and requires_writer_capability(kind, payload)):
        return False
    from agent_mesh.config import config_from_agent_dir
    config = config_from_agent_dir(events_path.parent)
    try:
        current[4].assert_held(config, current[5])
        from agent_mesh.store.read_model import open_read_model
        with open_read_model(config) as snapshot:
            grant = writer_capability_grant(snapshot.conn)
            if grant is None or grant["state"] != "enabled" or grant["revision_sha256"] != current[3]:
                return False
            if (config.decision_approval_authority_mode != grant["human_authority_mode"]
                    or config.decision_approval_authority_revision != grant["human_authority_revision"]):
                return False
            current[6].assert_current_subject(config, grant, current[5])
            if grant["store_id"] != config.store_id:
                return False
            row = snapshot.conn.execute(
                "SELECT revision_sha256,enabled FROM human_action_configuration WHERE singleton_id=1"
            ).fetchone()
            if row is None or not row["enabled"] or row["revision_sha256"] != grant["configuration_revision_sha256"]:
                return False
            binding = grant["bindings"]
            root = config.project_root.resolve(strict=True)
            identity = os.stat(root, follow_symlinks=False)
            expected = binding["project_root_identity"]
            return bool(
                str(root) == binding["project_root"] and
                identity.st_dev == expected["device"] and identity.st_ino == expected["inode"]
                and config.store_id == expected["store_id"]
                and grant["contract"]["decision_revision_sha256"] == D045_REVISION_SHA256
                and grant["contract"]["contract_manifest_sha256"] == writer_contract_manifest_sha256()
            )
    except (AttributeError, KeyError, OSError, RuntimeError, ValueError):
        return False


def _mint_writer_capability_append_receipt(
    confirmation: object, lock_handle: Any, events_path: Any,
    actor: str, payload: Mapping[str, Any],
) -> object:
    from agent_mesh.core.lock import is_active_lock_handle
    lock_dir = events_path.parent / ".mail-lock"
    if (_HUMAN_CONFIRMATIONS.pop(id(confirmation), None) is not confirmation
            or not is_active_lock_handle(lock_handle, lock_dir)):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_APPEND_AUTHORITY_REQUIRED")
    marker = object()
    _CAPABILITY_APPEND_RECEIPTS[id(marker)] = (
        marker, str(events_path.resolve()), id(lock_handle), actor, canonical_json(payload)
    )
    return marker


def consume_writer_capability_append_receipt(
    marker: object, lock_handle: Any, events_path: Any, actor: str,
    payload: Mapping[str, Any],
) -> bool:
    from agent_mesh.core.lock import is_active_lock_handle
    current = _CAPABILITY_APPEND_RECEIPTS.pop(id(marker), None)
    return bool(
        current and current[0] is marker
        and current[1] == str(events_path.resolve())
        and current[2] == id(lock_handle)
        and current[3] == actor
        and current[4] == canonical_json(payload)
        and is_active_lock_handle(lock_handle, events_path.parent / ".mail-lock")
    )


def _preparation(
    config: Any, *, actor: str, state: str, reason: str,
    producer: Any, scope_manifest: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], Any, dict[str, Any]]:
    """Capture a fresh exact preview; missing proof is a reason, never a pass."""
    _text(actor, "actor", max_bytes=128)
    _text(reason, "reason", max_bytes=2048)
    if state not in {"enabled", "disabled"}:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "state")
    if actor not in config.decision_approval_identities:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID", "actor")
    from agent_mesh.store.read_model import open_read_model
    with open_read_model(config) as snapshot:
        grant = writer_capability_grant(snapshot.conn)
        config_row = snapshot.conn.execute(
            "SELECT revision_sha256,enabled FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
        configuration_revision = str(config_row["revision_sha256"]) if config_row is not None else None
        configuration_enabled = bool(config_row["enabled"]) if config_row is not None else False
    previous = grant["revision_sha256"] if grant else ABSENT_WRITER_REVISION_SHA256
    generation = grant["generation"] + 1 if grant else 1
    reasons: list[str] = []
    preparation_receipt = None
    managed = None
    inventory = None
    governing_supplement = None
    if state == "enabled":
        if not configuration_enabled:
            reasons.append("configuration_disabled")
        contract = producer.capture_governing_acceptance(config)
        if not isinstance(contract, Mapping):
            reasons.append("governing_contract_unavailable")
        elif (contract.get("decision_id") != "D045"
              or contract.get("decision_revision_sha256") != D045_REVISION_SHA256
              or contract.get("contract_manifest_sha256") != writer_contract_manifest_sha256()):
            reasons.append("governing_contract_not_current_accepted")
        else:
            try:
                governing_supplement = producer.accepted_governing_supplement(config, contract)
            except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
                governing_supplement = None
            if (not isinstance(governing_supplement, Mapping)
                    or set(governing_supplement) != {
                        "authority_store_id", "decision_id", "decision_revision_sha256",
                        "acceptance_event_id",
                    }
                    or governing_supplement.get("authority_store_id") != contract.get("authority_store_id")
                    or governing_supplement.get("decision_id") != "D046"
                    or governing_supplement.get("decision_revision_sha256") != D046_REVISION_SHA256
                    or not isinstance(governing_supplement.get("acceptance_event_id"), str)
                    or _EVENT_ID.fullmatch(governing_supplement["acceptance_event_id"]) is None):
                governing_supplement = None
                reasons.append("governing_contract_not_current_accepted")
        inventory = producer.capture_inventory(scope_manifest)
        if not inventory.get("scope_complete"):
            reasons.append("reader_inventory_incomplete")
        identity = producer.writer_identity(config)
        if not isinstance(identity, Mapping):
            reasons.append("writer_implementation_unverified")
        readers = producer.capture_readers(config, inventory=inventory) if inventory.get("scope_complete") else []
        if not readers:
            reasons.append("reader_compatibility_unverified")
        managed = producer.capture_managed_load(config)
        if not managed:
            reasons.append("managed_handshake_unavailable")
        review_receipt = producer.capture_experience(
            config, inventory=inventory, reader_receipts=readers, managed_load=managed,
        )
        try:
            review = producer.summary_for_experience(review_receipt)
        except (AttributeError, RuntimeError, TypeError, ValueError):
            review = None
        if not isinstance(review, Mapping) or review.get("outcome") != "pass" or review.get("completeness") is not True:
            reasons.append("experience_review_missing")
        try:
            root = config.project_root.resolve(strict=True)
            stat = os.stat(root, follow_symlinks=False)
            bindings = {
                "project_root": str(root),
                "project_root_identity": {"device": stat.st_dev, "inode": stat.st_ino, "store_id": config.store_id},
                "scope_manifest_sha256": inventory["scope_manifest_sha256"],
                "supported_reader_set_sha256": inventory["supported_reader_set_sha256"],
                "writer_implementation_sha256": identity["writer_implementation_sha256"],
                "writer_installation_identity": identity["writer_installation_identity"],
            }
            summaries = [asdict(item) for item in readers]
            evidence = {
                "inventory_revision_sha256": inventory["inventory_revision_sha256"],
                "managed_load_at_confirmation": managed,
                "compatibility_receipt_summaries": summaries,
                "experience_review_receipt": dict(review),
                "proof_manifest_sha256": hashlib.sha256(canonical_json({
                    "inventory": inventory["inventory_revision_sha256"],
                    "readers": [item["captured_result_sha256"] for item in summaries],
                    "managed": managed, "experience": review,
                    "governing_supplement": governing_supplement,
                })).hexdigest(),
            }
        except (OSError, KeyError, TypeError, AttributeError):
            bindings = None
            evidence = None
            reasons.append("writer_implementation_unverified")
        if not reasons:
            try:
                preparation_receipt = producer.issue_preparation(
                    config, inventory=inventory, reader_receipts=readers,
                    managed_load=managed, experience_receipt=review_receipt,
                )
            except (ValueError, RuntimeError, AttributeError):
                reasons.append("reader_compatibility_unverified")
    else:
        if grant is None:
            reasons.append("project_capability_absent")
            contract = None
        else:
            contract = grant["contract"]
        bindings = None
        evidence = None
    semantic_evidence = None
    if evidence is not None:
        semantic_evidence = {
            **{key: value for key, value in evidence.items() if key != "proof_manifest_sha256"},
            "managed_load_at_confirmation": {
                key: value for key, value in evidence["managed_load_at_confirmation"].items()
                if key != "handshake_sha256"
            },
            "experience_review_receipt": {
                key: value for key, value in evidence["experience_review_receipt"].items()
                if key != "observation_receipt_ids"
            },
            "compatibility_receipt_summaries": [
                {key: value for key, value in item.items() if key not in {"receipt_id", "producer_generation", "observed_utc"}}
                for item in evidence["compatibility_receipt_summaries"]
            ],
        }
    preview_subject = {
        "schema": WRITER_CAPABILITY_SCHEMA,
        "state": state, "actor": actor, "reason": reason,
        "store_id": config.store_id,
        "expected_revision_sha256": previous, "generation": generation,
        "configuration_revision_sha256": configuration_revision,
        "human_authority_mode": config.decision_approval_authority_mode,
        "human_authority_revision": config.decision_approval_authority_revision,
        "contract": contract, "governing_supplement": governing_supplement,
        "bindings": bindings, "evidence": semantic_evidence,
    }
    preview_revision = hashlib.sha256(
        b"agent-mesh.human-action-writer-preview.v1\0" + canonical_json(preview_subject)
    ).hexdigest()
    reason_set = set(reasons)
    preview_checks: dict[str, dict[str, Any]] = {}
    for name, blockers in (
        ("configuration", {"configuration_disabled"}),
        ("governing_contract", {"governing_contract_unavailable", "governing_contract_not_current_accepted"}),
        ("reader_inventory", {"reader_inventory_incomplete"}),
        ("installed_readers", {"reader_compatibility_unverified"}),
        ("managed_load", {"managed_handshake_unavailable"}),
        ("writer_implementation", {"writer_implementation_unverified"}),
        ("experience_review", {"experience_review_missing"}),
        ("human_authority", set()),
    ):
        if state == "disabled" and name not in {"human_authority"}:
            check_state = "not_applicable"
        elif reason_set & blockers:
            check_state = "unknown" if name in {"governing_contract", "reader_inventory", "installed_readers", "managed_load", "experience_review", "writer_implementation"} else "fail"
        else:
            check_state = "pass"
        preview_checks[name] = {
            "state": check_state, "evidence_sha256": None,
            "producer_receipt_id": None,
            "detail": "current" if check_state == "pass" else check_state,
        }
    current_status = human_action_writer_status(config, producer=producer)
    return ({
        "schema": "agent-mesh.human-action-writer-preview.v1",
        "state": state, "store_id": config.store_id,
        "project_root": str(config.project_root.resolve()),
        "actor": actor, "reason": reason,
        "generation": generation,
        "canonical_state": grant["state"] if grant else "absent",
        "capability_revision_sha256": previous,
        "effective_enabled": bool(current_status["effective_enabled"]),
        "expected_capability_revision_sha256": previous,
        "configuration_revision_sha256": configuration_revision,
        "human_authority_mode": config.decision_approval_authority_mode,
        "human_authority_revision": config.decision_approval_authority_revision,
        "contract": contract, "bindings": bindings,
        "activation_evidence": evidence,
        "observed_bindings": bindings,
        "current_managed_load": managed,
        "inventory": inventory,
        "checks": preview_checks,
        "read_schemas": {
            "configuration": ["agent-mesh.human-action-config.v1"],
            "action": ["agent-mesh.human-action.v1", "agent-mesh.human-action.v2"],
            "response": ["agent-mesh.human-action.v1", "agent-mesh.human-action-response.v2", "agent-mesh.human-action-response.v3"],
            "capability": [WRITER_CAPABILITY_SCHEMA],
        },
        "write_schemas": current_status["write_schemas"],
        "preview_revision_sha256": preview_revision,
        "activation_ready": not reasons,
        "reason_codes": list(dict.fromkeys(reasons)),
        "completeness": {"complete": not reasons, "omitted_count": 0,
                         "unavailable_inputs": [value for value in reasons if value != "project_capability_absent"]},
        "observed_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "exact_receipt_route": "agent-q human-actions writer-status --json",
    }, preparation_receipt, {"inventory": inventory, "managed_load": managed,
                             "governing_supplement": governing_supplement})


def prepare_human_action_writer_change(
    config: Any, *, actor: str, state: str, reason: str,
    producer: Any = None, scope_manifest: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if producer is None:
        from agent_mesh.core.human_action_writer_probe import default_writer_probe_producer
        producer = default_writer_probe_producer()
    preview, _receipt, _details = _preparation(
        config, actor=actor, state=state, reason=reason,
        producer=producer, scope_manifest=scope_manifest,
    )
    return preview


def _capability_receipt(
    config: Any, record: Mapping[str, Any], *, verified: bool,
    producer: Any, event_hash: str | None = None,
) -> dict[str, Any]:
    payload = record["payload"]
    if event_hash is None:
        event_hash = hash_event_line(canonical_json(record) + b"\n")
    try:
        status = human_action_writer_status(config, producer=producer)
        effective = bool(status["effective_enabled"])
        reasons = status["reason_codes"]
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        effective = False
        reasons = ["readback_unavailable"]
    return {
        "schema": "agent-mesh.human-action-writer-receipt.v1",
        "store_id": config.store_id,
        "event_id": record["event_id"],
        "event_seq": int(record["event_seq"]),
        "event_hash": event_hash,
        "operation_key": payload["operation_key"],
        "capability_revision_sha256": payload["revision_sha256"],
        "generation": payload["generation"],
        "recorded_state": payload["state"],
        "actor": record["actor"],
        "preview_revision_sha256": payload["preview_revision_sha256"],
        "canonical_readback_verified": verified,
        "effective_enabled": effective,
        "reason_codes": reasons,
    }


def _exact_capability_readback(
    config: Any, event_id: str, payload: Mapping[str, Any], *,
    expected_event_seq: int | None = None, expected_event_hash: str | None = None,
) -> dict[str, Any] | None:
    from agent_mesh.store.read_model import open_read_model
    try:
        with open_read_model(config) as snapshot:
            matching = [record for record in snapshot.records if record.get("event_id") == event_id]
            if len(matching) != 1 or matching[0].get("payload") != payload:
                return None
            record = matching[0]
            event_seq = int(record["event_seq"])
            event_hash = hash_event_line(canonical_json(record) + b"\n")
            if ((expected_event_seq is not None and event_seq != expected_event_seq)
                    or (expected_event_hash is not None and event_hash != expected_event_hash)):
                return None
            row = snapshot.conn.execute(
                "SELECT event_seq,revision_sha256,generation,state,actor,payload_json "
                "FROM human_action_writer_capability_events WHERE event_id=?", (event_id,),
            ).fetchone()
            current = snapshot.conn.execute(
                "SELECT event_seq,revision_sha256,generation,state FROM human_action_writer_capability "
                "WHERE singleton_id=1"
            ).fetchone()
            if (row is None or int(row["event_seq"]) != event_seq
                    or row["actor"] != record["actor"]
                    or row["revision_sha256"] != payload["revision_sha256"]
                    or int(row["generation"]) != payload["generation"]
                    or row["state"] != payload["state"]
                    or json.loads(str(row["payload_json"])) != payload):
                return None
            if current is None or int(current["event_seq"]) < event_seq:
                return None
            if int(current["event_seq"]) == event_seq and (
                current["revision_sha256"] != payload["revision_sha256"]
                or int(current["generation"]) != payload["generation"]
                or current["state"] != payload["state"]
            ):
                return None
            return record
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        return None


def append_human_action_writer_change(
    config: Any, *, actor: str, state: str, reason: str,
    preview_revision_sha256: str, operation_key: str,
    producer: Any = None, scope_manifest: Mapping[str, Any] | None = None,
    expected_capability_revision_sha256: str | None = None,
) -> dict[str, Any]:
    """Interactive, one-event human ceremony; never an agent/MCP mutation route."""
    from contextlib import nullcontext
    from agent_mesh.core.agent_instances import selected_agent_instance
    from agent_mesh.core.events import Event, append_event, generate_event_id
    from agent_mesh.core.lock import acquire
    from agent_mesh.store.rebuild import rebuild_all
    from agent_mesh.store.sqlite import connect
    if producer is None:
        from agent_mesh.core.human_action_writer_probe import default_writer_probe_producer
        producer = default_writer_probe_producer()
    _sha(preview_revision_sha256, "preview_revision_sha256")
    if not isinstance(operation_key, str) or _OPERATION_KEY.fullmatch(operation_key) is None:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_SCHEMA_INVALID", "operation_key")
    if selected_agent_instance(""):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID", "agent binding")
    if not sys.stdin.isatty():
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_INTERACTIVE_REQUIRED")
    from agent_mesh.store.read_model import open_read_model
    with open_read_model(config) as snapshot:
        prior = snapshot.conn.execute(
            "SELECT * FROM human_action_writer_capability_events WHERE operation_key=?",
            (operation_key,),
        ).fetchone()
        if prior is not None:
            stored = json.loads(str(prior["payload_json"]))
            if (stored["state"] == state and stored["reason"] == reason
                    and stored["preview_revision_sha256"] == preview_revision_sha256
                    and (expected_capability_revision_sha256 is None
                         or stored["expected_revision_sha256"] == expected_capability_revision_sha256)
                    and str(prior["actor"]) == actor):
                record = next(
                    item for item in snapshot.records if item.get("event_id") == prior["event_id"]
                )
                return _capability_receipt(
                    config, record, verified=True, producer=producer,
                )
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_OPERATION_CONFLICT")
    preview, preparation_receipt, details = _preparation(
        config, actor=actor, state=state, reason=reason,
        producer=producer, scope_manifest=scope_manifest,
    )
    if preview["preview_revision_sha256"] != preview_revision_sha256:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE")
    if (expected_capability_revision_sha256 is not None
            and expected_capability_revision_sha256 != preview["expected_capability_revision_sha256"]):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREDECESSOR_MISMATCH")
    if not preview["activation_ready"]:
        raise HumanActionWriterError(
            "HUMAN_ACTION_WRITER_ACTIVATION_BLOCKED", ",".join(preview["reason_codes"])
        )
    instruction = f"{'ENABLE' if state == 'enabled' else 'DISABLE'} {config.store_id} {preview_revision_sha256}"
    entered = input(f"Only project {preview['project_root']} changes. Type {instruction}: ")
    if entered != instruction:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONFIRMATION_CANCELLED")
    if state == "enabled":
        current_contract = producer.capture_governing_acceptance(config)
        try:
            current_supplement = producer.accepted_governing_supplement(config, current_contract)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError):
            current_supplement = None
        if (current_contract != preview["contract"]
                or current_supplement != details["governing_supplement"]):
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "governing acceptance")
    lease_context = (
        producer.current_managed_lease(config, details["managed_load"])
        if state == "enabled" else nullcontext(None)
    )
    with lease_context as witness:
        confirmation = object()
        _HUMAN_CONFIRMATIONS[id(confirmation)] = confirmation
        try:
            lock_handle = acquire(config.agent_dir / ".mail-lock")
        except BaseException:
            _HUMAN_CONFIRMATIONS.pop(id(confirmation), None)
            raise
        last_event_seq = None
        try:
            from agent_mesh.config import load_config
            fresh_config = load_config(config.project_root)
            if (fresh_config.store_id != config.store_id
                    or fresh_config.events_path.resolve() != config.events_path.resolve()
                    or fresh_config.db_path.resolve() != config.db_path.resolve()
                    or fresh_config.decision_approval_authority_revision != preview["human_authority_revision"]
                    or fresh_config.decision_approval_authority_mode != preview["human_authority_mode"]
                    or actor not in fresh_config.decision_approval_identities):
                raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "project configuration changed")
            rebuild_all(config)
            conn = connect(config.db_path)
            try:
                existing = conn.execute(
                    "SELECT * FROM human_action_writer_capability_events WHERE operation_key=?",
                    (operation_key,),
                ).fetchone()
                if existing is not None:
                    stored = json.loads(str(existing["payload_json"]))
                    if (stored["state"] == state and stored["reason"] == reason
                            and stored["preview_revision_sha256"] == preview_revision_sha256
                            and (expected_capability_revision_sha256 is None
                                 or stored["expected_revision_sha256"] == expected_capability_revision_sha256)
                            and str(existing["actor"]) == actor):
                        readback = _exact_capability_readback(config, str(existing["event_id"]), stored)
                        if readback is None:
                            raise HumanActionWriterError("HUMAN_ACTION_WRITER_READBACK_UNAVAILABLE")
                        return _capability_receipt(
                            config, readback, verified=True, producer=producer,
                        )
                    raise HumanActionWriterError("HUMAN_ACTION_WRITER_OPERATION_CONFLICT")
                grant = writer_capability_grant(conn)
                current_revision = grant["revision_sha256"] if grant else ABSENT_WRITER_REVISION_SHA256
                current_generation = grant["generation"] if grant else 0
                if (current_revision != preview["expected_capability_revision_sha256"]
                        or current_generation + 1 != preview["generation"]):
                    raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "capability changed")
                configuration = conn.execute(
                    "SELECT revision_sha256,enabled FROM human_action_configuration WHERE singleton_id=1"
                ).fetchone()
                observed_config = str(configuration["revision_sha256"]) if configuration is not None else None
                if observed_config != preview["configuration_revision_sha256"]:
                    raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "configuration changed")
                if state == "enabled" and (configuration is None or not bool(configuration["enabled"])):
                    raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONFIGURATION_CHANGED")
                if (actor not in config.decision_approval_identities
                        or config.decision_approval_authority_mode != preview["human_authority_mode"]
                        or config.decision_approval_authority_revision != preview["human_authority_revision"]):
                    raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID")
                if state == "enabled":
                    witness.assert_held(config, details["managed_load"])
                    if not producer.validate_preparation(
                        preparation_receipt, config=config,
                        inventory=details["inventory"], managed_load=details["managed_load"],
                        consume=True,
                    ):
                        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PROBE_RECEIPT_INVALID")
                    try:
                        producer.assert_current_subject(config, {
                            "store_id": config.store_id,
                            "contract": preview["contract"],
                            "bindings": preview["bindings"],
                            "activation_evidence": preview["activation_evidence"],
                        }, details["managed_load"])
                    except (AttributeError, OSError, RuntimeError, ValueError) as exc:
                        raise HumanActionWriterError(
                            "HUMAN_ACTION_WRITER_PREVIEW_STALE", "installed subject changed"
                        ) from exc
                    current_identity = producer.writer_identity(config)
                    if (not current_identity or
                            current_identity["writer_implementation_sha256"] != preview["bindings"]["writer_implementation_sha256"]
                            or current_identity["writer_installation_identity"] != preview["bindings"]["writer_installation_identity"]):
                        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "writer bytes changed")
                    root = config.project_root.resolve(strict=True)
                    stat = os.stat(root, follow_symlinks=False)
                    root_identity = preview["bindings"]["project_root_identity"]
                    if (str(root) != preview["bindings"]["project_root"]
                            or stat.st_dev != root_identity["device"] or stat.st_ino != root_identity["inode"]):
                        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREVIEW_STALE", "project root changed")
                payload = {
                    "schema": WRITER_CAPABILITY_SCHEMA,
                    "capability": WRITER_CAPABILITY_NAME,
                    "store_id": config.store_id,
                    "state": state,
                    "generation": preview["generation"],
                    "expected_revision_sha256": current_revision,
                    "configuration_revision_sha256": observed_config,
                    "contract": preview["contract"],
                    "bindings": preview["bindings"],
                    "activation_evidence": preview["activation_evidence"],
                    "reason": reason,
                    "human_authority_mode": preview["human_authority_mode"],
                    "human_authority_revision": preview["human_authority_revision"],
                    "human_source": "interactive_cli",
                    "preview_revision_sha256": preview_revision_sha256,
                    "operation_key": operation_key,
                }
                payload["revision_sha256"] = writer_capability_revision_sha256(payload)
                normalize_writer_capability_payload(payload)
                receipt = _mint_writer_capability_append_receipt(
                    confirmation, lock_handle, config.events_path, actor, payload,
                )
            finally:
                conn.close()
            event = Event(
                event_id=generate_event_id(), actor=actor,
                kind=WRITER_CAPABILITY_EVENT,
                entity_id=WRITER_CAPABILITY_ENTITY,
                thread_id=WRITER_CAPABILITY_ENTITY,
                payload=payload,
            )
            try:
                result = append_event(
                    config.events_path, event,
                    lock_acquired=True, _lock_handle=lock_handle,
                    _writer_capability_receipt=receipt,
                )
            except Exception:
                # A durable line can exist even if subsequent projection failed.
                # Reconcile that exact operation from verified canonical bytes;
                # never retry the append in this exception path.
                try:
                    from agent_mesh.store.read_model import capture_event_snapshot
                    canonical = capture_event_snapshot(config)
                    committed = [item for item in canonical.records
                                 if item.get("kind") == WRITER_CAPABILITY_EVENT
                                 and item.get("event_id") == event.event_id
                                 and item.get("actor") == actor
                                 and item.get("payload") == payload]
                    if len(committed) == 1:
                        last_event_seq = int(committed[0]["event_seq"])
                        return _capability_receipt(
                            config, committed[0], verified=False,
                            producer=producer,
                        )
                except (OSError, RuntimeError, ValueError, sqlite3.Error):
                    pass
                raise
            last_event_seq = int(result.event.event_seq)
            readback = _exact_capability_readback(
                config, result.event.event_id, payload,
                expected_event_seq=last_event_seq, expected_event_hash=result.event_hash,
            )
            return _capability_receipt(
                config, readback if readback is not None else result.event.to_dict(),
                verified=readback is not None, producer=producer,
                event_hash=result.event_hash,
            )
        finally:
            _HUMAN_CONFIRMATIONS.pop(id(confirmation), None)
            lock_handle.release(last_event_seq=last_event_seq)


def project_writer_capability_event(conn: Any, record: Mapping[str, Any], config: Any) -> None:
    """Replay only persisted facts; never read current files or external stores."""

    if record.get("kind") != WRITER_CAPABILITY_EVENT or record.get("entity_id") != WRITER_CAPABILITY_ENTITY or record.get("thread_id") != WRITER_CAPABILITY_ENTITY:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_ENVELOPE_INVALID")
    if record.get("actor_instance_id") or not str(record.get("actor") or ""):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_HUMAN_AUTHORITY_INVALID", "actor instance")
    payload = normalize_writer_capability_payload(record.get("payload"))
    if payload != record["payload"] or payload["store_id"] != config.store_id:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_STORE_MISMATCH")
    current = writer_capability_row(conn)
    previous_revision = str(current["revision_sha256"]) if current else ABSENT_WRITER_REVISION_SHA256
    previous_generation = int(current["generation"]) if current else 0
    if payload["expected_revision_sha256"] != previous_revision or payload["generation"] != previous_generation + 1:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_PREDECESSOR_MISMATCH")
    if current is not None and payload["state"] == "disabled" and payload["contract"] != json.loads(str(current["contract_json"])):
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONTRACT_INVALID", "disable contract")
    configured = conn.execute(
        "SELECT revision_sha256, enabled FROM human_action_configuration WHERE singleton_id=1"
    ).fetchone()
    observed_revision = str(configured["revision_sha256"]) if configured is not None else None
    if payload["configuration_revision_sha256"] != observed_revision:
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONFIGURATION_CHANGED")
    if payload["state"] == "enabled":
        if configured is None or not bool(configured["enabled"]) or str(configured["revision_sha256"]) != payload["configuration_revision_sha256"]:
            raise HumanActionWriterError("HUMAN_ACTION_WRITER_CONFIGURATION_CHANGED")
    if conn.execute(
        "SELECT 1 FROM human_action_writer_capability_events WHERE operation_key=?",
        (payload["operation_key"],),
    ).fetchone():
        raise HumanActionWriterError("HUMAN_ACTION_WRITER_OPERATION_CONFLICT")
    conn.execute(
        "INSERT INTO human_action_writer_capability_events("
        "event_id,event_seq,generation,revision_sha256,expected_revision_sha256,"
        "operation_key,state,actor,occurred_utc,payload_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (record["event_id"], int(record["event_seq"]), payload["generation"],
         payload["revision_sha256"], payload["expected_revision_sha256"],
         payload["operation_key"], payload["state"], record["actor"],
         record["occurred_utc"], json_dumps(payload)),
    )
    conn.execute(
        "INSERT INTO human_action_writer_capability("
        "singleton_id,state,generation,revision_sha256,store_id,contract_json,"
        "bindings_json,activation_evidence_json,configuration_revision_sha256,"
        "actor,occurred_utc,event_seq) VALUES (1,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(singleton_id) DO UPDATE SET state=excluded.state,"
        "generation=excluded.generation,revision_sha256=excluded.revision_sha256,"
        "store_id=excluded.store_id,contract_json=excluded.contract_json,"
        "bindings_json=excluded.bindings_json,activation_evidence_json=excluded.activation_evidence_json,"
        "configuration_revision_sha256=excluded.configuration_revision_sha256,"
        "actor=excluded.actor,occurred_utc=excluded.occurred_utc,event_seq=excluded.event_seq",
        (payload["state"], payload["generation"], payload["revision_sha256"],
         payload["store_id"], json_dumps(payload["contract"]),
         json_dumps(payload["bindings"]) if payload["bindings"] is not None else None,
         json_dumps(payload["activation_evidence"]) if payload["activation_evidence"] is not None else None,
         payload["configuration_revision_sha256"], record["actor"],
         record["occurred_utc"], int(record["event_seq"])),
    )
