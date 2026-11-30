"""Process-local, automatic fixed-fixture proof for role maintenance readers."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import time
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Iterator
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from agent_mesh.core.hashing import canonical_json

_FIXTURE_SHA256 = "813bab3c8a411edbffdc6c34d0ba3e941a1a0bfbed5033269979abdb213601bb"
_FIXTURE_CONFIG_SHA256 = "c2ea00cec5a90d00038eb11967854791c138053b93b2c13216a2edb50e917333"
_FIXTURE_STORE = "store_01M5382TVYCHQESV5R6MW5JV8T"
_FIXTURE_ROOT = Path(__file__).resolve().parent


def _fixed_fixture_bytes(path: Path, limit: int) -> bytes:
    """Read a packaged fixture through one bounded, no-follow descriptor."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            identity = os.fstat(descriptor)
            if not stat.S_ISREG(identity.st_mode) or identity.st_size > limit:
                raise ValueError("maintenance fixture identity changed")
            data = os.read(descriptor, limit + 1)
            if len(data) > limit or len(data) != identity.st_size:
                raise ValueError("maintenance fixture identity changed")
            return data
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ValueError("maintenance fixture unavailable") from exc


def _directory_witness(path: Path) -> tuple[int | None, dict[str, Any]]:
    """Classify each absolute component without following symlinks or hiding errors."""
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise ValueError("noncanonical registered path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open("/", flags)
    current = Path("/")
    try:
        for component in path.parts[1:]:
            parent = os.fstat(descriptor)
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except FileNotFoundError:
                return None, {"status": "absent", "boundary": str(current / component),
                              "parent_device": parent.st_dev, "parent_inode": parent.st_ino}
            os.close(descriptor)
            descriptor = child
            current /= component
        identity = os.fstat(descriptor)
        return descriptor, {"status": "present", "device": identity.st_dev,
                            "inode": identity.st_ino}
    finally:
        if descriptor is not None and (current != path):
            os.close(descriptor)


def _local_file_witness(path: Path, limit: int) -> tuple[bytes | None, dict[str, Any]]:
    parent, parent_witness = _directory_witness(path.parent)
    if parent is None:
        return None, parent_witness
    try:
        identity = os.fstat(parent)
        try:
            descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                                 | getattr(os, "O_CLOEXEC", 0), dir_fd=parent)
        except FileNotFoundError:
            return None, {"status": "absent", "boundary": str(path),
                          "parent_device": identity.st_dev, "parent_inode": identity.st_ino}
        try:
            file_stat = os.fstat(descriptor)
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size > limit:
                raise ValueError("local reader surface unavailable")
            data = os.read(descriptor, limit + 1)
            if len(data) > limit or len(data) != file_stat.st_size:
                raise ValueError("local reader surface changed")
            return data, {"status": "present", "sha256": hashlib.sha256(data).hexdigest(),
                          "device": file_stat.st_dev, "inode": file_stat.st_ino}
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def _managed_installation_witness(
    installation: Any, expected_fingerprint: str,
) -> dict[str, Any]:
    """Bind the authenticated managed reader to its own local package bytes."""
    from agent_mesh.workbench_freshness import workbench_code_fingerprint

    if (not isinstance(installation, dict)
            or set(installation) != {"python_executable", "import_root", "module_manifest_sha256"}
            or not all(isinstance(value, str) for value in installation.values())
            or installation["module_manifest_sha256"] != expected_fingerprint):
        raise ValueError("managed reader installation identity invalid")
    root = Path(installation["import_root"])
    python = Path(installation["python_executable"])
    if (not root.is_absolute() or not python.is_absolute()
            or str(root) != os.path.normpath(str(root))
            or str(python) != os.path.normpath(str(python))):
        raise ValueError("managed reader installation path invalid")
    descriptor, root_witness = _directory_witness(root)
    if descriptor is None:
        raise ValueError("managed reader package unavailable")
    os.close(descriptor)
    python_bytes, python_witness = _local_file_witness(python, 16 * 1024 * 1024)
    if (not python_bytes or not os.access(python, os.X_OK)
            or workbench_code_fingerprint(root) != expected_fingerprint):
        raise ValueError("managed reader package bytes changed")
    descriptor, current_root = _directory_witness(root)
    if descriptor is None:
        raise ValueError("managed reader package disappeared")
    os.close(descriptor)
    if current_root != root_witness:
        raise ValueError("managed reader package path changed")
    return {"root_witness": root_witness, "python_witness": python_witness}


def _maintenance_registry_snapshot(*, selected_store_id: str | None = None) -> Any:
    """Keep the strict registry contract, except one accounted absent legacy key."""
    from agent_mesh.project_registry import (
        MAX_PROJECT_REGISTRY_BYTES, REGISTRY_SCHEMA_VERSION,
        ProjectRegistrySnapshot, ProjectRegistrySnapshotError,
        RegisteredProjectSnapshot, _bounded_registry_read,
        read_project_registry_snapshot, registry_path,
    )
    from agent_mesh.core.human_action_maintenance_writer import D047_AUTHORITY_STORE_ID

    deadline = time.monotonic() + 5
    try:
        return read_project_registry_snapshot(max_entries=16, deadline=deadline)
    except ProjectRegistrySnapshotError as exc:
        if exc.category != "incompatible" or "requires non-empty strings" not in str(exc):
            raise
    path = registry_path()
    bounded = _bounded_registry_read(path, maximum=MAX_PROJECT_REGISTRY_BYTES)
    if time.monotonic() >= deadline:
        raise ValueError("registry enumeration exceeded time bound")
    try:
        data = tomllib.loads(bounded.payload.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("registry unavailable") from exc
    if (not isinstance(data, dict) or data.get("schema_version") != REGISTRY_SCHEMA_VERSION
            or set(data) - {"schema_version", "projects"}):
        raise ValueError("registry schema incompatible")
    rows = data.get("projects", [])
    if not isinstance(rows, list) or len(rows) > 16:
        raise ValueError("registry rows incompatible")
    entries = []
    exceptional = 0
    for raw in rows:
        if time.monotonic() >= deadline:
            raise ValueError("registry enumeration exceeded time bound")
        if not isinstance(raw, dict) or set(raw) != {"id", "key", "name", "root"}:
            raise ValueError("registry row shape incompatible")
        if not all(isinstance(raw[field], str) for field in raw):
            raise ValueError("registry row type incompatible")
        if not all(raw[field].strip() for field in ("id", "name", "root")):
            raise ValueError("registry row identity incomplete")
        normalized = {field: raw[field].strip() for field in sorted(raw)}
        root = Path(normalized["root"])
        if (not root.is_absolute() or str(root) != os.path.normpath(str(root))):
            raise ValueError("registry root noncanonical")
        if not normalized["key"]:
            if (raw["key"] != "" or normalized["id"] in
                    {D047_AUTHORITY_STORE_ID, selected_store_id}):
                raise ValueError("registry legacy key not admissible")
            descriptor, witness = _directory_witness(root)
            if descriptor is not None:
                os.close(descriptor)
            if witness["status"] != "absent":
                raise ValueError("registry legacy key root present")
            exceptional += 1
        revision = hashlib.sha256(
            b"agent-mesh:project-registry-entry:v1\x00" + canonical_json(normalized)
        ).hexdigest()
        entries.append(RegisteredProjectSnapshot(
            id=normalized["id"], key=normalized["key"],
            name=normalized["name"], root=root, revision_sha256=revision,
        ))
    if exceptional != 1:
        raise ValueError("registry legacy key exception not exact")
    second = _bounded_registry_read(path, maximum=MAX_PROJECT_REGISTRY_BYTES)
    if second != bounded:
        raise ValueError("registry changed during enumeration")
    return ProjectRegistrySnapshot(
        path=path, revision_sha256=hashlib.sha256(bounded.payload).hexdigest(),
        file_device=bounded.device, file_inode=bounded.inode,
        file_size=bounded.size, file_mtime_ns=bounded.mtime_ns,
        entries=tuple(entries),
    )


def maintenance_managed_fixture_read(config: Any, *, nonce: str) -> dict[str, Any]:
    """Replay a fixed package fixture in memory; never read selected-store asks."""
    if not isinstance(nonce, str) or re.fullmatch(r"[A-Za-z0-9_-]{24,128}", nonce) is None:
        raise ValueError("maintenance fixture nonce invalid")
    from agent_mesh.config import DecisionApprovalConfig
    from agent_mesh.core.human_action_maintenance_writer import maintenance_contract_manifest_sha256
    from agent_mesh.store.rebuild import PROJECTION_VERSION, apply_record
    from agent_mesh.store.sqlite import initialize_schema
    from agent_mesh.core.events import require_supported_mail_schema
    from agent_mesh.core.chain import verify_chain_bytes

    fixture_path = _FIXTURE_ROOT / "maintenance_role_reader_fixture.jsonl"
    data = _fixed_fixture_bytes(fixture_path, 32 * 1024)
    if (hashlib.sha256(data).hexdigest() != _FIXTURE_SHA256
            or not verify_chain_bytes(data).ok):
        raise ValueError("maintenance fixture identity changed")
    records = [json.loads(line) for line in data.splitlines() if line]
    if len(records) != 8:
        raise ValueError("maintenance fixture event set invalid")
    fixture_config = replace(
        config, project_root=_FIXTURE_ROOT, agent_dir=_FIXTURE_ROOT / ".agent-mesh",
        project_key="test-recipient-v2-grant-and-ma0", store_id=_FIXTURE_STORE,
        participants=["human", "agent"], default_sender="human", default_recipient="human",
        decision_approval=DecisionApprovalConfig(human_approvers=("human",)),
    )
    cases: dict[str, dict[str, Any]] = {}
    checkpoints = {3: "curator_config", 6: "maintain_revise",
                   7: "maintain_withdraw", 8: "curator_removed"}
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in records:
            require_supported_mail_schema(record)
            apply_record(record, fixture_config, conn=conn,
                         require_next=True, manage_transaction=False)
            name = checkpoints.get(int(record["event_seq"]))
            if name is None:
                continue
            configuration = conn.execute(
                "SELECT revision_sha256,enabled,curators_json FROM human_action_configuration WHERE singleton_id=1"
            ).fetchone()
            action = conn.execute(
                "SELECT state,revision_sha256,author_instance_id FROM human_actions LIMIT 1"
            ).fetchone()
            maintenance = conn.execute(
                "SELECT actor_instance_id FROM human_action_events WHERE event_kind IN "
                "('human_action_maintain_revised','human_action_maintain_withdrawn') "
                "ORDER BY event_seq DESC LIMIT 1"
            ).fetchone()
            cases[name] = {
                "last_event_seq": int(record["event_seq"]),
                "configuration_revision_sha256": str(configuration["revision_sha256"]),
                "curator_count": len(json.loads(str(configuration["curators_json"]))),
                "state": str(action["state"]) if action else None,
                "revision_sha256": str(action["revision_sha256"]) if action else None,
                "author_instance_id": str(action["author_instance_id"]) if action else None,
                "maintenance_actor_instance_id": str(maintenance["actor_instance_id"]) if maintenance else None,
            }
    finally:
        conn.close()
    if set(cases) != set(checkpoints.values()):
        raise ValueError("maintenance fixture replay incomplete")
    return {
        "schema": "agent-mesh.human-action-maintenance-fixture-read.v2", "nonce": nonce,
        "fixture_sha256": _FIXTURE_SHA256,
        "contract_manifest_sha256": maintenance_contract_manifest_sha256(),
        "projection_version": PROJECTION_VERSION, "cases": cases,
        "cases_sha256": hashlib.sha256(canonical_json(cases)).hexdigest(),
        "complete": True,
    }


class MaintenanceWriterProbeProducer:
    """Automatic installed-reader proofs; cached status never performs HTTP."""

    def __init__(self, *, governing_repo: Path | None = None) -> None:
        from agent_mesh.core.human_action_writer_probe import HumanActionWriterProbeProducer
        self.generation = secrets.token_urlsafe(24)
        self.governing_repo = governing_repo
        self._base = HumanActionWriterProbeProducer(governing_repo=governing_repo)
        self._inventory: dict[str, Any] | None = None
        self._managed: dict[str, Any] | None = None
        self._reader_summaries: list[dict[str, Any]] = []
        self._managed_installation: dict[str, Any] | None = None
        self._managed_installation_witness: dict[str, Any] | None = None
        self._accepted_contract: dict[str, str] | None = None
        self._governing_events_sha256: str | None = None
        self._governing_events_path: Path | None = None
        self._governing_config_sha256: str | None = None
        self._governing_root_witness: dict[str, Any] | None = None
        self._raw_inventory: dict[str, Any] | None = None
        self._cli_runtimes: dict[str, dict[str, str]] = {}
        self._cli_candidates: list[dict[str, str]] = []
        self._writer_installation: dict[str, str] | None = None
        self._ready_identity: dict[str, str] | None = None
        self._reader_parity: Any = None

    def writer_identity(self, config: Any) -> dict[str, Any] | None:
        return self._base.writer_identity(config)

    def capture_governing_acceptance(self, config: Any) -> dict[str, str] | None:
        """Resolve D047 from its exact human-accepted authority store."""
        from agent_mesh.config import load_config
        from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
        from agent_mesh.core.human_action_maintenance_writer import (
            D047_AUTHORITY_STORE_ID, D047_ROLE_REVISION_SHA256,
            maintenance_contract_manifest_sha256,
        )
        from agent_mesh.store.read_model import open_read_model
        self._accepted_contract = None
        self._governing_root_witness = None
        selected = self.governing_repo
        if selected is None:
            snapshot = _maintenance_registry_snapshot(selected_store_id=config.store_id)
            matches = [entry for entry in snapshot.entries
                       if entry.id == D047_AUTHORITY_STORE_ID]
            if len(matches) != 1:
                return None
            selected = matches[0].root
        if selected.is_symlink():
            return None
        try:
            root = selected.resolve(strict=True)
            if root != selected.absolute():
                return None
            config_path = root / ".agent-mesh" / "config.toml"
            config_before, _ = _local_file_witness(config_path, 1024 * 1024)
            if config_before is None:
                return None
            governing = load_config(root)
            if governing.store_id != D047_AUTHORITY_STORE_ID:
                return None
            config_loaded, _ = _local_file_witness(config_path, 1024 * 1024)
            if config_loaded != config_before:
                return None
            with open_read_model(governing) as snapshot:
                rows = snapshot.conn.execute(
                    "SELECT * FROM decisions WHERE human_id='D047'"
                ).fetchall()
                if len(rows) != 1 or str(rows[0]["status"]) != "in_force":
                    return None
                if decision_revision_sha_from_projection(snapshot.conn, rows[0]) != D047_ROLE_REVISION_SHA256:
                    return None
                matches = [record for record in snapshot.records
                           if record.get("kind") == "decision_accepted"
                           and record.get("entity_id") == rows[0]["dec_ulid"]
                           and record.get("payload", {}).get("approved_revision_sha") == D047_ROLE_REVISION_SHA256
                           and record.get("payload", {}).get("accepted_by") == record.get("actor")
                           and record.get("actor") in governing.decision_approval_identities]
                if len(matches) != 1:
                    return None
                contract = {
                    "authority_store_id": D047_AUTHORITY_STORE_ID,
                    "decision_id": "D047",
                    "decision_revision_sha256": D047_ROLE_REVISION_SHA256,
                    "acceptance_event_id": str(matches[0]["event_id"]),
                    "contract_manifest_sha256": maintenance_contract_manifest_sha256(),
                }
                from agent_mesh.core.human_action_writer_probe import _safe_bytes
                self._governing_events_path = governing.events_path
                observed_events_sha256 = hashlib.sha256(
                    _safe_bytes(governing.events_path, 64 * 1024 * 1024)
                ).hexdigest()
                if observed_events_sha256 != snapshot.source_log_sha256:
                    return None
                self._governing_events_sha256 = observed_events_sha256
                config_final, _ = _local_file_witness(config_path, 1024 * 1024)
                if config_final != config_before:
                    return None
                self._governing_config_sha256 = hashlib.sha256(config_before).hexdigest()
                descriptor, root_witness = _directory_witness(root)
                if descriptor is None:
                    return None
                os.close(descriptor)
                self._governing_root_witness = root_witness
                self._accepted_contract = contract
                self.governing_repo = root
                return dict(contract)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            return None

    def policy_current(self, config: Any) -> bool:
        """Cheap no-parser local policy witness; decision projection was pre-lock."""
        if (self._accepted_contract is None or self._governing_events_sha256 is None
                or self._governing_events_path is None or self._governing_config_sha256 is None
                or self._governing_root_witness is None):
            return False
        from agent_mesh.core.human_action_maintenance_writer import (
            D047_AUTHORITY_STORE_ID, D047_ROLE_REVISION_SHA256,
            maintenance_contract_manifest_sha256,
        )
        try:
            root = self.governing_repo
            if root is None or self._governing_events_path != root / ".agent-mesh" / "events.jsonl":
                return False
            descriptor, witness = _directory_witness(root)
            if descriptor is None:
                return False
            try:
                if witness != self._governing_root_witness:
                    return False
            finally:
                os.close(descriptor)
            if (self._accepted_contract["authority_store_id"] != D047_AUTHORITY_STORE_ID
                    or self._accepted_contract["decision_revision_sha256"] != D047_ROLE_REVISION_SHA256
                    or self._accepted_contract["contract_manifest_sha256"]
                    != maintenance_contract_manifest_sha256()):
                return False
            config_bytes, _ = _local_file_witness(root / ".agent-mesh" / "config.toml", 1024 * 1024)
            events_bytes, _ = _local_file_witness(self._governing_events_path, 64 * 1024 * 1024)
            return bool(config_bytes is not None and events_bytes is not None
                        and hashlib.sha256(config_bytes).hexdigest() == self._governing_config_sha256
                        and hashlib.sha256(events_bytes).hexdigest() == self._governing_events_sha256)
        except (OSError, RuntimeError, ValueError, KeyError):
            return False

    def capture_inventory(self, *, selected_store_id: str | None = None) -> dict[str, Any]:
        """Strict finite registry + all known client surfaces, never caller scope."""
        from agent_mesh.config import load_config
        from agent_mesh.core.human_action_writer_probe import (
            EXPECTED_GLOBAL_SURFACES, EXPECTED_PROJECT_SURFACES,
            MAX_CLIENT_BYTES, _parse_client_data, _mentions_mesh_reader,
        )
        from agent_mesh.project_registry import registry_path
        snapshot = _maintenance_registry_snapshot(selected_store_id=selected_store_id)
        registry_file, registry_witness = _local_file_witness(registry_path(), 2 * 1024 * 1024)
        if (registry_file is None
                or registry_witness["sha256"] != snapshot.revision_sha256):
            raise ValueError("registry changed during inventory capture")
        entries = snapshot.entries
        roots = [str(entry.root) for entry in entries]
        ids = [entry.id for entry in entries]
        keys = [entry.key for entry in entries]
        if (len(set(roots)) != len(roots) or len(set(ids)) != len(ids)
                or len(set(keys)) != len(keys)):
            raise ValueError("registry duplicate project identity")
        rows: list[dict[str, Any]] = []
        for entry in entries:
            root = entry.root
            descriptor, root_witness = _directory_witness(root)
            if descriptor is None:
                rows.append({"root": str(root), "store_id": entry.id,
                             "project_key": entry.key, "root_witness": root_witness})
                continue
            os.close(descriptor)
            selected = load_config(root)
            if selected.store_id != entry.id or selected.project_key != entry.key:
                raise ValueError("registered project identity conflict")
            config_path = selected.agent_dir / "config.toml"
            config_bytes, config_witness = _local_file_witness(config_path, 1024 * 1024)
            if config_bytes is None:
                raise ValueError("registered project config unavailable")
            rows.append({"root": str(root), "store_id": entry.id, "project_key": entry.key,
                         "root_witness": root_witness,
                         "config_path": str(config_path), "config_witness": config_witness})
        surfaces = {str(Path.home() / relative) for relative in EXPECTED_GLOBAL_SURFACES}
        surfaces.update(str(Path(root) / relative) for root in roots
                        for relative in EXPECTED_PROJECT_SURFACES)
        if not surfaces or len(surfaces) > 64:
            raise ValueError("client surface inventory overbound")
        clients: list[dict[str, Any]] = []
        for name in sorted(surfaces):
            path = Path(name)
            data, witness = _local_file_witness(path, MAX_CLIENT_BYTES)
            if data is None:
                clients.append({"path": name, "witness": witness})
                continue
            parsed = _parse_client_data(path, data)
            possible = (_mentions_mesh_reader(parsed) if parsed != {"validated": True}
                        else b"agent-mesh" in data or b"agent_mesh" in data)
            if possible:
                # Unknown configured MCP readers have no loaded fixture proof.
                raise ValueError("possible unverified Mesh client reader")
            clients.append({"path": name, "witness": witness})
        core = {"registry_path": str(snapshot.path), "registry_witness": registry_witness,
                "registry_sha256": snapshot.revision_sha256, "rows": rows,
                "clients": clients, "selected_store_ids": ids}
        core["inventory_revision_sha256"] = hashlib.sha256(canonical_json(core)).hexdigest()
        self._raw_inventory = core
        self._inventory = core
        return core

    def _local_inventory_current(self) -> bool:
        """No parser, subprocess, or network call while .mail-lock is held."""
        from agent_mesh.core.human_action_writer_probe import MAX_CLIENT_BYTES, registry_path
        captured = self._raw_inventory
        if not isinstance(captured, dict):
            return False
        try:
            registry_data, registry_witness = _local_file_witness(registry_path(), 2 * 1024 * 1024)
            if (registry_data is None or str(registry_path()) != captured["registry_path"]
                    or registry_witness != captured["registry_witness"]):
                return False
            for row in captured["rows"]:
                root = Path(row["root"])
                descriptor, witness = _directory_witness(root)
                if descriptor is not None:
                    os.close(descriptor)
                if witness != row["root_witness"]:
                    return False
                if descriptor is not None:
                    config_data, config_witness = _local_file_witness(Path(row["config_path"]), 1024 * 1024)
                    if config_data is None or config_witness != row["config_witness"]:
                        return False
            for item in captured["clients"]:
                _, witness = _local_file_witness(Path(item["path"]), MAX_CLIENT_BYTES)
                if witness != item["witness"]:
                    return False
            return True
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            return False

    @property
    def managed_load(self) -> dict[str, Any] | None:
        return self._managed

    def capture_managed_load(self, config: Any) -> dict[str, Any] | None:
        """Nonce-bound authenticated installed handler plus fixed projection read."""
        from agent_mesh.core.human_action_maintenance_writer import maintenance_contract_manifest_sha256
        from agent_mesh.core.human_action_writer_probe import _strict_json_pairs
        from agent_mesh.workbench_service import (
            WorkbenchServiceError, _managed_bookmark_target, managed_workbench_authority,
        )
        try:
            authority = managed_workbench_authority(include_health=True)
            target = _managed_bookmark_target(authority.bookmark_path)
            if (not authority.verified or authority.mode != "configured" or target is None
                    or target[0] != authority.api_base.rstrip("/")):
                raise ValueError("managed ownership unavailable")
            api_base, token = target
            nonce = secrets.token_urlsafe(24)

            def read(path: str) -> dict[str, Any]:
                query = urlencode({"repo": config.store_id, "nonce": nonce})
                request = Request(f"{api_base}{path}?{query}",
                                  headers={"X-Agent-Mesh-Token": token})
                with urlopen(request, timeout=2.0) as response:
                    raw = response.read(64 * 1024 + 1)
                if len(raw) > 64 * 1024:
                    raise ValueError("managed response too large")
                value = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
                if not isinstance(value, dict):
                    raise ValueError("managed response invalid")
                return value

            handshake = read("/api/human-action/maintenance-handshake")
            fixture = read("/api/human-action/maintenance-fixture-read")
            identity = self.writer_identity(config)
            expected_fixture = maintenance_managed_fixture_read(config, nonce=nonce)
            if (identity is None
                    or handshake.get("schema") != "agent-mesh.human-action-maintenance-handshake.v1"
                    or handshake.get("nonce") != nonce
                    or handshake.get("store_id") != config.store_id
                    or handshake.get("project_root") != str(config.project_root.resolve())
                    or handshake.get("surface_id") != "managed-workbench"
                    or handshake.get("surface_kind") != "managed_workbench"
                    or handshake.get("process_generation") != authority.generation
                    or handshake.get("service_owner_revision") != authority.ownership_revision
                    or handshake.get("contract_manifest_sha256") != maintenance_contract_manifest_sha256()
                    or handshake.get("implementation_sha256") != identity["writer_implementation_sha256"]
                    or handshake.get("completeness") is not True
                    or fixture != expected_fixture):
                raise ValueError("managed D047 reader identity or fixture mismatch")
            installation = handshake.get("installation_identity")
            installation_witness = _managed_installation_witness(
                installation, identity["writer_implementation_sha256"],
            )
            self._managed_installation = dict(handshake["installation_identity"])
            self._managed_installation_witness = installation_witness
            self._managed = {
                "service_owner_revision": authority.ownership_revision,
                "process_generation": authority.generation,
                "loaded_implementation_sha256": handshake["implementation_sha256"],
                "contract_manifest_sha256": handshake["contract_manifest_sha256"],
                "fixture_sha256": expected_fixture["fixture_sha256"],
                "cases_sha256": expected_fixture["cases_sha256"],
                "managed_installation_sha256": hashlib.sha256(canonical_json({
                    "identity": installation, "witness": installation_witness,
                })).hexdigest(),
            }
            self._base._managed_load_cache = self._managed
            return dict(self._managed)
        except (WorkbenchServiceError, OSError, RuntimeError, ValueError, TypeError, KeyError,
                UnicodeError, json.JSONDecodeError):
            self._managed = None
            self._managed_installation = None
            self._managed_installation_witness = None
            self._base._managed_load_cache = None
            return None

    def _capture_cli(self, cli: Path, config: Any) -> dict[str, Any] | None:
        """Probe actual installed CLI using only fixed packaged replay prefixes."""
        from agent_mesh.core.human_action_writer_probe import _strict_json_pairs
        from agent_mesh.core.human_action_maintenance_writer import maintenance_contract_manifest_sha256
        from agent_mesh.core.chain import verify_chain_bytes
        events = _fixed_fixture_bytes(_FIXTURE_ROOT / "maintenance_role_reader_fixture.jsonl", 32 * 1024)
        toml = _fixed_fixture_bytes(_FIXTURE_ROOT / "maintenance_role_reader_fixture.toml", 8 * 1024)
        if (hashlib.sha256(events).hexdigest() != _FIXTURE_SHA256
                or hashlib.sha256(toml).hexdigest() != _FIXTURE_CONFIG_SHA256
                or not verify_chain_bytes(events).ok or not cli.is_file() or cli.is_symlink()):
            return None
        records = [json.loads(line) for line in events.splitlines() if line]
        action_id = str(records[4]["entity_id"])
        env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "LC_ALL") if key in os.environ}
        results: dict[str, dict[str, Any]] = {}
        with tempfile.TemporaryDirectory(prefix="mesh-maintenance-reader-", dir=os.environ.get("TMPDIR")) as folder:
            root = Path(folder)
            agent_dir = root / ".agent-mesh"
            agent_dir.mkdir()
            (agent_dir / "config.toml").write_bytes(toml)
            for sequence, name, argv in (
                (3, "curator_config", ["human-actions", "config", "--json"]),
                (6, "maintain_revise", ["human-actions", "show", action_id, "--history", "--json"]),
                (7, "maintain_withdraw", ["human-actions", "show", action_id, "--history", "--json"]),
                (8, "curator_removed", ["human-actions", "config", "--json"]),
            ):
                prefix = b"".join(events.splitlines(keepends=True)[:sequence])
                (agent_dir / "events.jsonl").write_bytes(prefix)
                try:
                    result = subprocess.run([str(cli), *argv], cwd=root, env=env,
                                            capture_output=True, timeout=8.0, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    return None
                if (result.returncode != 0 or len(result.stdout) > 256 * 1024
                        or len(result.stderr) > 64 * 1024
                        or (agent_dir / "events.jsonl").read_bytes() != prefix):
                    return None
                try:
                    value = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
                except (UnicodeError, ValueError, json.JSONDecodeError):
                    return None
                if not isinstance(value, dict):
                    return None
                if name in {"curator_config", "curator_removed"}:
                    if (value.get("schema") != "agent-mesh.human-action-config-status.v1"
                            or value.get("repository", {}).get("store_id") != _FIXTURE_STORE
                            or len(value.get("curators", [])) != (1 if name == "curator_config" else 0)):
                        return None
                elif (value.get("id") != action_id or value.get("state") != (
                    "pending" if name == "maintain_revise" else "withdrawn")
                    or not any(item.get("event") == "human_action_maintain_" + (
                        "revised" if name == "maintain_revise" else "withdrawn")
                        for item in value.get("history", []))):
                    return None
                results[name] = {"exit_code": result.returncode,
                                 "output_sha256": hashlib.sha256(result.stdout).hexdigest()}
        # The launcher shebang, interpreter import root, and implementation are
        # observed by the existing installed-reader identity probe.
        runtime = self._base._installed_cli_runtime_identity(cli, env, config.project_root)
        if runtime is None:
            return None
        package_identity = self.writer_identity(config)
        if (package_identity is None
                or runtime["module_manifest_sha256"] != package_identity["writer_implementation_sha256"]):
            return None
        surface_id = "installed-cli:" + hashlib.sha256(str(cli).encode()).hexdigest()[:16]
        self._cli_runtimes[surface_id] = dict(runtime)
        return {
            "surface_id": surface_id,
            "receipt_sha256": hashlib.sha256(canonical_json({
                "runtime": runtime, "cases": results,
                "fixture_sha256": _FIXTURE_SHA256,
                "contract_manifest_sha256": maintenance_contract_manifest_sha256(),
            })).hexdigest(),
            "contract_manifest_sha256": maintenance_contract_manifest_sha256(),
        }

    def _capture_reader_parity(self, identity: dict[str, Any], cli: Path) -> Any:
        """Observe caller and mandatory installed CLI; never infer standalone parity."""
        from agent_mesh import __version__
        from agent_mesh.store.rebuild import PROJECTION_VERSION
        from agent_mesh.workbench_freshness import (
            WorkbenchCodeError, WorkbenchReaderParity, WorkbenchRuntimeIdentity,
            _probe_reader_runtime,
        )

        runtime = next((item for item in self._cli_runtimes.values()
                        if item.get("launcher_path") == str(cli)), None)
        writer = identity["writer_installation_identity"]
        caller_root = Path(__file__).resolve().parents[1]
        if (runtime is None or writer["import_root"] != str(caller_root)
                or writer["python_executable"] != str(Path(sys.executable).resolve())
                or writer["module_manifest_sha256"] != identity["writer_implementation_sha256"]):
            return None
        try:
            reader = _probe_reader_runtime(Path(runtime["python_executable"]))
        except (OSError, ValueError, WorkbenchCodeError):
            return None
        caller = WorkbenchRuntimeIdentity(
            package_version=str(__version__), projection_version=str(PROJECTION_VERSION),
            code_fingerprint=identity["writer_implementation_sha256"],
            package_root=str(caller_root), python_executable=sys.executable,
        )
        if (reader.package_root != runtime["import_root"]
                or reader.python_executable != runtime["python_executable"]
                or reader.code_fingerprint != runtime["module_manifest_sha256"]
                or caller.package_version != reader.package_version
                or caller.projection_version != reader.projection_version
                or caller.code_fingerprint != reader.code_fingerprint):
            return None
        return WorkbenchReaderParity(
            status="aligned", source=caller, reader=reader,
            diagnostic="observed caller and installed reader identities match",
        )

    def refresh_readiness(self, config: Any) -> dict[str, Any]:
        """Capture actual finite readers outside the project lock, without caller flags."""
        contract = self.capture_governing_acceptance(config)
        self._reader_summaries = []
        self._cli_runtimes = {}
        self._cli_candidates = []
        self._managed = None
        self._managed_installation = None
        self._managed_installation_witness = None
        self._ready_identity = None
        self._reader_parity = None
        try:
            inventory = self.capture_inventory(selected_store_id=config.store_id)
            selected = [row for row in inventory["rows"]
                        if row["root"] == str(config.project_root.resolve())
                        and row["store_id"] == config.store_id
                        and row["project_key"] == config.project_key
                        and row["root_witness"]["status"] == "present"]
            if len(selected) != 1:
                raise ValueError("selected project not uniquely registered")
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            self._inventory = None
            self._raw_inventory = None
            return {"complete": False, "reason_codes": ["maintenance_reader_inventory_incomplete"]}
        identity = self.writer_identity(config)
        self._writer_installation = (
            dict(identity["writer_installation_identity"]) if identity else None
        )
        managed = self.capture_managed_load(config) if contract and identity else None
        if contract and managed and identity:
            installed = self._managed_installation or {}
            python = Path(str(installed.get("python_executable") or ""))
            governing = self.governing_repo
            if python.is_absolute() and governing is not None:
                cli_paths = (python.parent / "agent-q", governing / ".venv" / "bin" / "agent-q")
                seen: set[Path] = set()
                for index, cli in enumerate(cli_paths):
                    present = cli.exists() or cli.is_symlink()
                    self._cli_candidates.append({"path": str(cli), "status": "present" if present else "absent"})
                    if not present:
                        if index == 0:  # The installed launcher is mandatory.
                            self._reader_summaries = []
                            break
                        continue
                    resolved = cli.resolve()
                    if resolved in seen:
                        continue
                    seen.add(resolved)
                    summary = self._capture_cli(cli, config)
                    if summary is None:
                        self._reader_summaries = []
                        break
                    self._reader_summaries.append(summary)
                if self._reader_summaries:
                    self._reader_parity = self._capture_reader_parity(identity, cli_paths[0])
        if (contract and managed and identity and self._reader_summaries
                and self._reader_parity is not None and self._local_inventory_current()):
            self._ready_identity = {
                "store_id": config.store_id,
                "project_root": str(config.project_root.resolve()),
                "project_key": config.project_key,
                "inventory_revision_sha256": inventory["inventory_revision_sha256"],
                "writer_implementation_sha256": identity["writer_implementation_sha256"],
                "managed_load_sha256": hashlib.sha256(canonical_json(managed)).hexdigest(),
                "contract_manifest_sha256": contract["contract_manifest_sha256"],
                "reader_parity_sha256": hashlib.sha256(canonical_json(
                    self._reader_parity.as_invocation_dict(),
                )).hexdigest(),
            }
        return {"complete": self._ready_identity is not None,
                "reason_codes": [] if self._ready_identity else ["maintenance_reader_compatibility_unverified"]}

    def cached_readiness(self, config: Any) -> dict[str, Any]:
        """Fresh bounded local bytes only; no parser, subprocess or network."""
        reasons: list[str] = []
        identity = self._ready_identity
        if identity is None:
            reasons.append("maintenance_reader_compatibility_unverified")
        else:
            if (identity["store_id"] != config.store_id
                    or identity["project_root"] != str(config.project_root.resolve())
                    or identity["project_key"] != config.project_key):
                reasons.append("maintenance_project_identity_changed")
            if (self._inventory is None or not self._local_inventory_current()
                    or identity["inventory_revision_sha256"] != self._inventory["inventory_revision_sha256"]):
                reasons.append("maintenance_reader_inventory_changed")
            if (self._managed is None or identity["managed_load_sha256"]
                    != hashlib.sha256(canonical_json(self._managed)).hexdigest()
                    or self._managed_installation is None
                    or self._managed_installation_witness is None):
                reasons.append("maintenance_managed_load_changed")
            else:
                try:
                    observed_managed = _managed_installation_witness(
                        self._managed_installation,
                        identity["writer_implementation_sha256"],
                    )
                    if (observed_managed != self._managed_installation_witness
                            or self._managed["managed_installation_sha256"]
                            != hashlib.sha256(canonical_json({
                                "identity": self._managed_installation,
                                "witness": observed_managed,
                            })).hexdigest()):
                        reasons.append("maintenance_managed_load_changed")
                except (OSError, RuntimeError, ValueError, TypeError, KeyError):
                    reasons.append("maintenance_managed_load_changed")
            current_writer = self.writer_identity(config)
            if (current_writer is None
                    or identity["writer_implementation_sha256"] != current_writer["writer_implementation_sha256"]
                    or current_writer["writer_installation_identity"] != self._writer_installation):
                reasons.append("maintenance_implementation_changed")
            from agent_mesh.core.human_action_writer_probe import _safe_bytes
            from agent_mesh.workbench_freshness import workbench_code_fingerprint
            if not self._reader_summaries or len(self._cli_runtimes) != len(self._reader_summaries):
                reasons.append("maintenance_reader_identity_changed")
            if (self._reader_parity is None
                    or identity["reader_parity_sha256"] != hashlib.sha256(canonical_json(
                        self._reader_parity.as_invocation_dict(),
                    )).hexdigest()):
                reasons.append("maintenance_reader_identity_changed")
            for candidate in self._cli_candidates:
                candidate_path = Path(candidate["path"])
                is_present = candidate_path.exists() or candidate_path.is_symlink()
                if is_present != (candidate["status"] == "present"):
                    reasons.append("maintenance_reader_identity_changed")
            for runtime in self._cli_runtimes.values():
                try:
                    launcher = Path(runtime["launcher_path"])
                    import_root = Path(runtime["import_root"])
                    interpreter = Path(runtime["python_executable"])
                    launcher_bytes = _safe_bytes(launcher, 1024 * 1024)
                    shebang = launcher_bytes.splitlines()[0]
                    if (not shebang.startswith(b"#!/") or b" " in shebang
                            or b"\t" in shebang):
                        raise ValueError("reader launcher shebang changed")
                    shebang_interpreter = Path(shebang[2:].decode("utf-8"))
                    if (launcher.is_symlink() or import_root.is_symlink()
                            or not import_root.is_dir() or not interpreter.is_file()
                            or not shebang_interpreter.is_absolute()
                            or not shebang_interpreter.is_file()
                            or hashlib.sha256(launcher_bytes).hexdigest() != runtime["launcher_sha256"]
                            or shebang_interpreter.resolve() != interpreter.resolve()
                            or workbench_code_fingerprint(import_root)
                            != runtime["module_manifest_sha256"]):
                        raise ValueError("reader identity changed")
                except (OSError, RuntimeError, ValueError, UnicodeError, KeyError, TypeError, IndexError):
                    reasons.append("maintenance_reader_identity_changed")
        return {"ready": not reasons, "reason_codes": list(dict.fromkeys(reasons)),
                "managed_load": self._managed, "inventory": self._inventory}

    @contextmanager
    def current_managed_lease(self, config: Any, expected_load: Any) -> Iterator[Any]:
        if expected_load is None or expected_load != self._managed:
            raise ValueError("maintenance managed load unavailable")
        parity = self._reader_parity
        if parity is None or not parity.aligned:
            raise ValueError("maintenance installed reader parity unavailable")
        from agent_mesh.core.human_action_writer_probe import (
            HumanActionManagedLeaseWitness, _digest,
        )
        from agent_mesh.workbench_service import (
            WorkbenchOwnershipBinding, acquire_workbench_request_lease,
            managed_workbench_authority,
        )

        authority = managed_workbench_authority(include_health=False)
        if (authority.mode != "configured"
                or authority.generation != expected_load.get("process_generation")
                or authority.ownership_revision != expected_load.get("service_owner_revision")):
            raise ValueError("maintenance managed owner changed")
        binding = WorkbenchOwnershipBinding(
            server_mode="managed", generation=authority.generation,
            ownership_revision=authority.ownership_revision,
        )
        # The explicit observation came from the verified mandatory CLI reader,
        # not ambient process state. Admission re-probes both runtimes before
        # taking D015 ownership, while cached_readiness remains local-only.
        lease = acquire_workbench_request_lease(
            binding, operation="human-action-writer-append",
            require_reader_parity=True, _reader_parity=parity,
        )
        witness = HumanActionManagedLeaseWitness(
            store_id=config.store_id, load_digest=_digest(expected_load),
        )
        try:
            yield witness
        finally:
            witness._release()
            lease.release()


_DEFAULT_PRODUCER = MaintenanceWriterProbeProducer()


def default_maintenance_probe_producer() -> MaintenanceWriterProbeProducer:
    return _DEFAULT_PRODUCER
