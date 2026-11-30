"""Bounded, read-only evidence capture for the project human-action writer.

The manifest chooses a finite scope; it is not an activation grant.  Returned
JSON is diagnostic.  Only receipts retained by this process's producer can
authorize a later preparation, and a lost producer must capture again.
"""

from __future__ import annotations

from contextlib import contextmanager
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Iterator, Mapping
from urllib.parse import urlencode
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from agent_mesh.config import ConfigError, load_config
from agent_mesh.project_registry import (
    ProjectRegistryError,
    read_project_registry_snapshot,
    registry_path,
)


SCOPE_SCHEMA = "agent-mesh.human-action-reader-scope.v1"
INVENTORY_SCHEMA = "agent-mesh.human-action-reader-inventory.v1"
MAX_REGISTRY_BYTES = 2 * 1024 * 1024
MAX_CLIENT_BYTES = 2 * 1024 * 1024
MAX_SCOPE_PROJECTS = 16
MAX_SCOPE_SURFACES = 64
MAX_SCOPE_FILE_BYTES = 64 * 1024
MAX_FIXTURE_BYTES = 8 * 1024 * 1024
EXPECTED_GLOBAL_SURFACES = (
    ".codex/config.toml", ".claude.json", ".claude/settings.json",
    ".hermes/config.yaml", ".cursor/mcp.json",
    "Library/Application Support/Code/User/settings.json",
    "Library/Application Support/Code/User/mcp.json",
)
EXPECTED_PROJECT_SURFACES = (
    ".mcp.json", ".codex/config.toml", ".claude/settings.json",
    ".claude/settings.local.json",
)
EXPERIENCE_SESSION_SCHEMA = "agent-mesh.human-action-experience-session.v1"
_SAFARI_SNAPSHOT_JS = r"""JSON.stringify((() => {
  const action = typeof activeHumanAction === 'undefined' ? null : activeHumanAction;
  const status = typeof latestWorkbenchStatus === 'undefined' ? null : latestWorkbenchStatus;
  let authenticated = null;
  try {
    const request = new XMLHttpRequest();
    request.open('GET', API_BASE + '/api/status?include_monitor=false', false);
    request.setRequestHeader('X-Agent-Mesh-Token', API_TOKEN);
    request.send();
    authenticated = request.status === 200 ? JSON.parse(request.responseText) : null;
  } catch (_) { authenticated = null; }
  let actionReadback = null;
  const actionId = action?.id || window.__agentMeshWriterExperienceTrace?.action_id;
  if (actionId) {
    try {
      const request = new XMLHttpRequest();
      request.open('GET', API_BASE + '/api/human-action?id=' + encodeURIComponent(actionId), false);
      request.setRequestHeader('X-Agent-Mesh-Token', API_TOKEN);
      request.send();
      actionReadback = request.status === 200 ? JSON.parse(request.responseText)?.action : null;
    } catch (_) { actionReadback = null; }
  }
  const exactAction = actionReadback || action;
  return {
    url: location.href, origin: location.origin,
    code_fingerprint: typeof EMBEDDED_CODE_FINGERPRINT === 'undefined' ? null : EMBEDDED_CODE_FINGERPRINT,
    project: status?.project || null,
    authenticated_project: authenticated?.project || null,
    harness: authenticated?.disposable_experience_harness || null,
    action: exactAction ? {id: exactAction.id, schema: exactAction.schema, state: exactAction.state,
      revision_sha256: exactAction.revision_sha256,
      resolution_event_id: exactAction.resolution_ref?.event_id || null} : null,
    grouped_visible: !!document.getElementById('human-action-grouped-questions')
      && !document.getElementById('human-action-detail')?.hidden,
    submit_disabled: !!document.getElementById('human-action-grouped-submit')?.disabled,
    selected_radio_count: document.querySelectorAll('#human-action-grouped-questions input[type="radio"]:checked').length,
    viewport_width: window.innerWidth, viewport_height: window.innerHeight,
    trace: window.__agentMeshWriterExperienceTrace || null,
  };
})())"""
_SAFARI_BEGIN_JS = r"""JSON.stringify((() => {
  if (window.__agentMeshWriterExperienceTrace) return {installed: false};
  const trace = {schema: 'agent-mesh.human-action-native-observation.v1',
    action_id: typeof activeHumanAction === 'undefined' ? null : activeHumanAction?.id,
    events: []};
  window.__agentMeshWriterExperienceTrace = trace;
  for (const kind of ['change', 'click', 'keydown']) {
    document.addEventListener(kind, event => {
      if (!event.isTrusted || !event.target?.closest?.('#human-action-detail')) return;
      const target = event.target.closest('[data-grouped-question-id], #human-action-grouped-submit, [data-human-action-command]');
      const role = target?.id === 'human-action-grouped-submit' ? 'submit'
        : target?.hasAttribute('data-grouped-question-id') ? 'answer'
        : target?.hasAttribute('data-human-action-command') ? 'copy' : 'detail';
      trace.events.push({kind, role, trusted: event.isTrusted,
        question_id: target?.dataset?.groupedQuestionId || null,
        choice_id: target?.dataset?.groupedOptionId || null,
        command: role === 'copy' ? target?.getAttribute('data-human-action-command') : null,
        revision_sha256: typeof activeHumanAction === 'undefined' ? null : activeHumanAction?.revision_sha256,
        key: kind === 'keydown' ? event.key : null,
        width: window.innerWidth, height: window.innerHeight});
      if (trace.events.length > 64) trace.events.shift();
    }, true);
  }
  return {installed: true};
})())"""


def _digest(value: Any) -> str:
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_bytes(path: Path, limit: int) -> bytes:
    if path.is_symlink():
        raise ValueError("symlink is not a supported evidence source")
    if not path.is_file():
        raise ValueError("not a regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence exceeds byte limit")
    return data


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _mentions_mesh_reader(value: Any, *, in_mcp: bool = False) -> bool:
    """Inspect MCP configuration, not unrelated project paths or comments."""

    if isinstance(value, str):
        lowered = value.casefold()
        return in_mcp and ("agent-mesh" in lowered or "agent_mesh" in lowered)
    if isinstance(value, Mapping):
        return any(
            _mentions_mesh_reader(key, in_mcp=in_mcp or str(key).casefold() in {"mcpservers", "mcp_servers"})
            or _mentions_mesh_reader(item, in_mcp=in_mcp or str(key).casefold() in {"mcpservers", "mcp_servers"})
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_mentions_mesh_reader(item, in_mcp=in_mcp) for item in value)
    return False


def _parse_client_data(path: Path, data: bytes) -> Any:
    suffix = path.suffix.casefold()
    value = data.decode("utf-8")
    if suffix == ".toml":
        return tomllib.loads(value)
    if suffix == ".json":
        return json.loads(value, object_pairs_hook=_strict_json_pairs)
    if suffix in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError:
            base = Path(getattr(sys, "_base_executable", "") or "")
            if not base.is_file():
                raise ValueError("safe YAML parser unavailable") from None
            # The interpreter backing this venv may have PyYAML even when the
            # venv does not.  Fixed isolated program validates only; it emits
            # no parsed configuration or secret-bearing content.
            program = (
                "import sys,yaml\n"
                "class L(yaml.SafeLoader): pass\n"
                "def m(loader,node):\n"
                " seen=set()\n"
                " for k,_ in node.value:\n"
                "  v=loader.construct_object(k,deep=True)\n"
                "  if v in seen: raise ValueError('duplicate YAML key')\n"
                "  seen.add(v)\n"
                " return yaml.SafeLoader.construct_mapping(loader,node,deep=True)\n"
                "L.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,m)\n"
                "yaml.load(sys.stdin.buffer.read().decode('utf-8'),Loader=L)\n"
            )
            try:
                result = subprocess.run(
                    [str(base), "-I", "-c", program], input=data,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=3.0, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ValueError("safe YAML parser unavailable") from exc
            if result.returncode:
                raise ValueError("YAML configuration invalid")
            return {"validated": True}

        class UniqueKeyLoader(yaml.SafeLoader):
            pass

        def construct_mapping(loader: Any, node: Any) -> dict[str, Any]:
            keys: set[Any] = set()
            for key_node, _value_node in node.value:
                key = loader.construct_object(key_node, deep=True)
                if key in keys:
                    raise ValueError("duplicate YAML key")
                keys.add(key)
            return yaml.SafeLoader.construct_mapping(loader, node, deep=True)

        UniqueKeyLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping,
        )
        return yaml.load(value, Loader=UniqueKeyLoader)
    raise ValueError("unsupported client configuration format")


def _root_text(value: Any) -> str | None:
    if not isinstance(value, str) or not value.startswith("/"):
        return None
    return str(Path(value).expanduser().absolute())


def _scope_inputs(scope_manifest: Mapping[str, Any] | None) -> tuple[list[dict[str, str]], list[str], list[str]]:
    problems: list[str] = []
    if not isinstance(scope_manifest, Mapping):
        return [], [], ["approved_scope_manifest_unavailable"]
    if set(scope_manifest) != {"schema", "scope_kind", "scope_provenance", "projects", "client_surface_paths"}:
        problems.append("scope_manifest_fields_invalid")
    if scope_manifest.get("schema") != SCOPE_SCHEMA or scope_manifest.get("scope_kind") != "explicit_roots":
        problems.append("scope_manifest_schema_invalid")
    if not isinstance(scope_manifest.get("scope_provenance"), str) or not scope_manifest.get("scope_provenance"):
        problems.append("scope_provenance_missing")
    projects_raw = scope_manifest.get("projects")
    surfaces_raw = scope_manifest.get("client_surface_paths")
    if not isinstance(projects_raw, list) or not 1 <= len(projects_raw) <= MAX_SCOPE_PROJECTS:
        projects_raw = []
        problems.append("scope_projects_invalid")
    if not isinstance(surfaces_raw, list) or not 1 <= len(surfaces_raw) <= MAX_SCOPE_SURFACES:
        surfaces_raw = []
        problems.append("scope_surfaces_invalid")
    projects: list[dict[str, str]] = []
    for item in projects_raw:
        if not isinstance(item, dict) or set(item) != {"root", "expected_store_id"}:
            problems.append("scope_project_invalid")
            continue
        root = _root_text(item["root"])
        store = item["expected_store_id"]
        if root is None or not isinstance(store, str) or not store.startswith("store_"):
            problems.append("scope_project_invalid")
            continue
        projects.append({"root": root, "expected_store_id": store})
    surfaces: list[str] = []
    for item in surfaces_raw:
        path = _root_text(item)
        if path is None:
            problems.append("scope_surface_invalid")
        else:
            surfaces.append(path)
    if len({p["root"] for p in projects}) != len(projects) or len({p["expected_store_id"] for p in projects}) != len(projects):
        problems.append("scope_project_duplicate")
    if len(set(surfaces)) != len(surfaces):
        problems.append("scope_surface_duplicate")
    # This initial approved deployment shape is finite: four selected roots,
    # seven user paths and four relative client paths per root.  A manifest
    # cannot omit a reader location and still claim complete scope.
    if len(projects) != 4:
        problems.append("scope_project_coverage_incomplete")
    expected_surfaces = {
        str(Path.home() / relative) for relative in EXPECTED_GLOBAL_SURFACES
    }
    expected_surfaces.update(
        str(Path(project["root"]) / relative)
        for project in projects for relative in EXPECTED_PROJECT_SURFACES
    )
    if set(surfaces) != expected_surfaces:
        problems.append("scope_surface_coverage_incomplete")
    return projects, surfaces, problems


def read_scope_manifest_file(path: Path) -> dict[str, Any]:
    """Read selection data only; caller must freshly inventory every named input."""

    value = json.loads(_safe_bytes(path, MAX_SCOPE_FILE_BYTES).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("scope manifest must be an object")
    _projects, _surfaces, problems = _scope_inputs(value)
    if problems:
        raise ValueError("invalid scope manifest: " + ", ".join(problems))
    return value


def _selected_scope_manifest(explicit: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if explicit is not None:
        return explicit
    selected = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_SCOPE_FILE", "").strip()
    if not selected:
        return None
    try:
        return read_scope_manifest_file(Path(selected).expanduser())
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
        return None


def capture_explicit_root_inventory(scope_manifest: Mapping[str, Any] | None) -> dict[str, Any]:
    """Account for every raw registry row and every named client path, without repair."""

    projects, surfaces, diagnostics = _scope_inputs(scope_manifest)
    selected = {p["root"]: p["expected_store_id"] for p in projects}
    registry = registry_path()
    registry_sha: str | None = None
    rows: list[Any] = []
    parse_status = "unavailable"
    strict_valid = False
    try:
        raw = _safe_bytes(registry, MAX_REGISTRY_BYTES)
        registry_sha = sha256(raw).hexdigest()
        parsed = tomllib.loads(raw.decode("utf-8"))
        if parsed.get("schema_version") != 1 or not isinstance(parsed.get("projects"), list):
            raise ValueError("unsupported registry schema")
        rows = parsed["projects"]
        parse_status = "ok"
        try:
            read_project_registry_snapshot(max_entries=max(64, len(rows)), deadline=__import__("time").monotonic() + 5)
            strict_valid = True
        except ProjectRegistryError as exc:
            diagnostics.append(f"registry_strict_invalid:{exc}")
    except (OSError, UnicodeError, tomllib.TOMLDecodeError, ValueError) as exc:
        diagnostics.append(f"registry_unavailable:{type(exc).__name__}")

    row_results: list[dict[str, Any]] = []
    selected_counts = {root: 0 for root in selected}
    for index, row in enumerate(rows):
        raw_row_sha = _digest(row)
        root = _root_text(row.get("root")) if isinstance(row, dict) else None
        reported_id = row.get("id") if isinstance(row, dict) and isinstance(row.get("id"), str) else None
        row_diagnostics: list[str] = []
        if not isinstance(row, dict) or not all(isinstance(row.get(k), str) and row.get(k) for k in ("id", "key", "name", "root")):
            row_diagnostics.append("strict_row_invalid")
        observed_id: str | None = None
        root_identity: dict[str, Any] | None = None
        if root is None:
            classification = "invalid_unclassified"
        elif root in selected:
            selected_counts[root] += 1
            try:
                config = load_config(Path(root))
                observed_id = config.store_id
                root_stat = os.stat(config.project_root, follow_symlinks=False)
                root_identity = {"resolved_root": str(config.project_root.resolve()),
                                 "project_key": config.project_key,
                                 "device": root_stat.st_dev, "inode": root_stat.st_ino}
                classification = (
                    "selected_verified"
                    if observed_id == selected[root] == reported_id and root_identity["resolved_root"] == root
                    else "conflict"
                )
            except (ConfigError, OSError, ValueError) as exc:
                classification = "unavailable"
                row_diagnostics.append(f"root_read_unavailable:{type(exc).__name__}")
        else:
            try:
                classification = "additional_live" if Path(root).exists() else "out_of_scope_absent"
            except OSError:
                classification = "unavailable"
        row_results.append({
            "row_index": index,
            "raw_row_sha256": raw_row_sha,
            "root": root,
            "reported_store_id": reported_id,
            "classification": classification,
            "root_identity": root_identity,
            "observed_store_id": observed_id,
            "diagnostics": row_diagnostics,
        })
    for root, count in selected_counts.items():
        if count != 1:
            diagnostics.append(f"selected_root_row_count:{root}:{count}")

    client_results: list[dict[str, Any]] = []
    for path_text in surfaces:
        path = Path(path_text)
        status = "absent"
        digest: str | None = None
        mesh_reader = "unknown"
        try:
            if path.exists() or path.is_symlink():
                data = _safe_bytes(path, MAX_CLIENT_BYTES)
                digest = sha256(data).hexdigest()
                parsed = _parse_client_data(path, data)
                status = "present"
                # The isolated YAML fallback validates without exposing a
                # parsed tree, so it cannot establish absence if raw bytes
                # mention Mesh.  A structured mention is discovery only.
                if parsed == {"validated": True}:
                    mesh_reader = "possible" if (b"agent-mesh" in data or b"agent_mesh" in data) else "not_detected"
                else:
                    mesh_reader = "possible" if _mentions_mesh_reader(parsed) else "not_detected"
        except (UnicodeError, tomllib.TOMLDecodeError, json.JSONDecodeError, ValueError):
            status = "invalid"
        except OSError:
            status = "unavailable"
        client_results.append({"path": path_text, "status": status, "sha256": digest, "mesh_reader": mesh_reader})
    client_complete = len(client_results) == len(surfaces) and all(
        item["status"] in {"present", "absent"} for item in client_results
    )
    incomplete_rows = {"additional_live", "unavailable", "invalid_unclassified", "conflict"}
    scope_complete = (
        not diagnostics or all(d.startswith("registry_strict_invalid:") for d in diagnostics)
    ) and parse_status == "ok" and len(row_results) == len(rows) and all(
        item["classification"] not in incomplete_rows for item in row_results
    ) and all(count == 1 for count in selected_counts.values()) and client_complete
    reader_set: list[dict[str, str]] = []
    # Presence/absence is inventory, not authenticated compatibility.  Reader
    # identities are populated by installed-surface capture, never guessed here.
    core = {
        "schema": INVENTORY_SCHEMA,
        "scope_kind": "explicit_roots",
        "scope_manifest_sha256": _digest(scope_manifest),
        "scope_complete": scope_complete,
        "registry_sha256": registry_sha,
        "registry_parse_status": parse_status,
        "registry_row_count": len(rows) if parse_status == "ok" else None,
        "registry_strict_valid": strict_valid,
        "registry_diagnostics": diagnostics,
        "rows_accounted_for": len(row_results),
        "row_results": row_results,
        "client_surfaces_complete": client_complete,
        "client_surface_results": client_results,
        "supported_reader_set": reader_set,
        "supported_reader_set_sha256": _digest(reader_set),
    }
    core["input_manifest_sha256"] = _digest({"scope": scope_manifest, "registry_sha256": registry_sha, "client_surfaces": client_results})
    core["inventory_revision_sha256"] = _digest(core)
    core["observed_utc"] = _utc_now()
    return core


@dataclass(frozen=True, eq=False)
class HumanActionReaderProbeReceipt:
    receipt_id: str
    producer_generation: str
    runner_implementation_sha256: str
    surface_id: str
    installation_identity: str
    implementation_sha256: str
    contract_manifest_sha256: str
    fixture_manifest_sha256: str
    case_set_sha256: str
    captured_result_sha256: str
    canonical_before_sha256: str
    canonical_after_sha256: str
    observed_utc: str


@dataclass(frozen=True, eq=False)
class HumanActionWriterPreparationReceipt:
    token: str
    subject_sha256: str
    producer_generation: str


class HumanActionExperienceReviewReceipt(MappingABC[str, Any]):
    """Opaque producer object whose public view is a closed audit summary."""

    def __init__(self, token: str, summary: dict[str, Any]) -> None:
        self._token = token
        self._summary = dict(summary)

    def __getitem__(self, key: str) -> Any:
        return self._summary[key]

    def __iter__(self):
        return iter(self._summary)

    def __len__(self) -> int:
        return len(self._summary)


class HumanActionManagedLeaseWitness:
    """In-process proof that the managed owner lease remains held during append."""

    def __init__(self, *, store_id: str, load_digest: str) -> None:
        self._store_id = store_id
        self._load_digest = load_digest
        self._active = True

    def assert_held(self, config: Any, expected_load: Mapping[str, Any]) -> None:
        # Deliberately no owner lock or HTTP here: the caller holds mail-lock.
        if (not self._active or config.store_id != self._store_id
                or _digest(expected_load) != self._load_digest):
            raise ValueError("managed writer ownership lease is not held for this subject")

    def _release(self) -> None:
        self._active = False


class HumanActionWriterProbeProducer:
    """Process-bound evidence registry; serialized lookalikes cannot confer pass."""

    def __init__(self, *, governing_repo: Path | None = None, fixture_file: Path | None = None,
                 experience_session: Path | None = None, experience_reviewer: str | None = None) -> None:
        self.generation = secrets.token_urlsafe(24)
        self.governing_repo = governing_repo
        self.fixture_file = fixture_file
        self.experience_session = experience_session
        self.experience_reviewer = experience_reviewer
        self._reader_receipts: dict[str, HumanActionReaderProbeReceipt] = {}
        self._experience_receipts: dict[str, HumanActionExperienceReviewReceipt] = {}
        self._preparations: dict[str, tuple[HumanActionWriterPreparationReceipt, dict[str, Any]]] = {}
        self._inventory_cache: dict[str, Any] | None = None
        self._managed_load_cache: dict[str, Any] | None = None

    def capture_inventory(self, scope_manifest: Mapping[str, Any] | None = None) -> dict[str, Any]:
        result = capture_explicit_root_inventory(_selected_scope_manifest(scope_manifest))
        self._inventory_cache = result if result["scope_complete"] else None
        return result

    def refresh_readiness(
        self, config: Any, *, scope_manifest: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Explicit read-only evidence refresh after a process/managed restart."""

        inventory = self.capture_inventory(scope_manifest)
        readers = self.capture_readers(config, inventory=inventory) if inventory["scope_complete"] else []
        managed = self.capture_managed_load(config)
        return {
            "inventory": inventory,
            "reader_receipts": readers,
            "managed_load": managed,
            "complete": bool(inventory["scope_complete"] and readers and managed),
            "diagnostics": list(getattr(self, "last_reader_diagnostics", [])),
        }

    def capture_readers(
        self, config: Any, *, inventory: Mapping[str, Any], fixture_manifest: Mapping[str, Any] | None = None
    ) -> list[HumanActionReaderProbeReceipt]:
        """Run fixed installed CLI and authenticated managed fixture reads."""

        self.last_reader_diagnostics: list[str] = []
        self._installed_cli_identities = {}
        self._verified_native_authoring_cli = None
        if not inventory.get("scope_complete"):
            self.last_reader_diagnostics.append("reader_inventory_incomplete")
            return []
        if any(item.get("mesh_reader") == "possible"
               for item in inventory.get("client_surface_results", [])):
            # A configured client needs its own authenticated installed probe.
            # No such client may be inferred compatible from a config file.
            self.last_reader_diagnostics.append("configured_mcp_reader_unverified")
            return []
        fixture = self._read_fixture_manifest(fixture_manifest, inventory, config)
        if fixture is None:
            return []
        governing_root = self._governing_reader_root(config, inventory)
        if governing_root is None:
            self.last_reader_diagnostics.append("governing_checkout_reader_unavailable")
            return []
        # The second supported CLI is the bound governing checkout, never
        # a caller-supplied argv or a PATH/basename search.  The native CLI is
        # selected from the authenticated managed installation's interpreter.
        managed_load = self.capture_managed_load(config)
        installed = self._managed_observed_installation_identity
        if (not isinstance(installed, Mapping)
                or (managed_load is None and self._managed_load_failure_reason != "writer_installation_mismatch")):
            self.last_reader_diagnostics.append(self._managed_load_failure_reason)
            return []
        python = Path(str(installed.get("python_executable") or ""))
        candidate_paths = (python.parent / "agent-q", governing_root / ".venv" / "bin" / "agent-q")
        if (not python.is_absolute() or not python.is_file()
                or any(path.is_symlink() or not path.is_file() for path in candidate_paths)
                or candidate_paths[0].resolve() == candidate_paths[1].resolve()):
            self.last_reader_diagnostics.append("two_installed_cli_entrypoints_unavailable")
            return []
        paths = list(candidate_paths)
        receipts: list[HumanActionReaderProbeReceipt] = []
        incomplete = False
        for path in paths:
            receipt = self._capture_one_cli(path, fixture)
            if receipt is None:
                incomplete = True
            else:
                receipts.append(receipt)
                runtime = self._installed_cli_identities.get(receipt.surface_id)
                if path == paths[0] and runtime is not None and all(
                    runtime.get(key) == installed.get(key)
                    for key in ("python_executable", "import_root", "module_manifest_sha256")
                ):
                    self._verified_native_authoring_cli = str(path)
        managed = self._capture_managed_reader(config, fixture)
        if managed is None:
            incomplete = True
        else:
            receipts.append(managed)
        if incomplete:
            return []
        if isinstance(inventory, dict):
            reader_set = sorted(({
                "surface_id": item.surface_id,
                "installation_identity": item.installation_identity,
                "implementation_sha256": item.implementation_sha256,
                "contract_manifest_sha256": item.contract_manifest_sha256,
            } for item in receipts), key=lambda item: item["surface_id"])
            inventory["supported_reader_set"] = reader_set
            inventory["supported_reader_set_sha256"] = _digest(reader_set)
            inventory["inventory_revision_sha256"] = _digest({
                key: value for key, value in inventory.items()
                if key not in {"inventory_revision_sha256", "observed_utc"}
            })
            self._inventory_cache = inventory
        return receipts

    def _governing_reader_root(
        self, config: Any, inventory: Mapping[str, Any],
    ) -> Path | None:
        """Select the exact approved checkout without reauthorizing D045.

        A durable enabled grant carries the accepted authority store.  A new
        enable instead uses the fresh acceptance already captured by its
        preparation call; direct reader refresh cannot mint that acceptance.
        """

        from agent_mesh.core.human_action_writer import writer_capability_grant
        from agent_mesh.store.read_model import open_read_model

        try:
            with open_read_model(config) as snapshot:
                grant = writer_capability_grant(snapshot.conn)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            return None
        if grant is not None and grant.get("state") == "enabled":
            if grant.get("store_id") != config.store_id:
                return None
            contract = grant.get("contract")
            authority_store = contract.get("authority_store_id") if isinstance(contract, Mapping) else None
        else:
            accepted = getattr(self, "_accepted_governing_contract", None)
            subject = getattr(self, "_accepted_governing_subject", None)
            if subject != (str(config.project_root.resolve()), config.store_id):
                return None
            authority_store = accepted.get("authority_store_id") if isinstance(accepted, Mapping) else None
        if not isinstance(authority_store, str) or not authority_store.startswith("store_"):
            return None
        rows = [row for row in inventory.get("row_results", [])
                if row.get("classification") == "selected_verified"
                and row.get("observed_store_id") == authority_store]
        if len(rows) != 1:
            return None
        root = Path(str(rows[0]["root"]))
        selected = self.governing_repo
        if selected is None:
            text = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_GOVERNING_REPO", "").strip()
            selected = Path(text).expanduser() if text else None
        try:
            if (not root.is_absolute() or root.is_symlink()
                    or root.resolve(strict=True) != root.absolute()):
                return None
            if selected is not None and (
                selected.is_symlink()
                or selected.resolve(strict=True) != selected.absolute()
                or selected.absolute() != root
            ):
                return None
            if grant is None or grant.get("state") != "enabled":
                if root != getattr(self, "_accepted_governing_root", None):
                    return None
            return root
        except (OSError, RuntimeError, ValueError, TypeError):
            return None

    def _capture_managed_reader(
        self, config: Any, fixture: Mapping[str, Any],
    ) -> HumanActionReaderProbeReceipt | None:
        """Read fixed fixture projections from the actual authenticated handler."""

        from agent_mesh.workbench_service import (
            WorkbenchServiceError, _managed_bookmark_target, managed_workbench_authority,
        )

        load = self.capture_managed_load(config)
        try:
            authority = managed_workbench_authority(include_health=True)
            target = _managed_bookmark_target(authority.bookmark_path)
        except (WorkbenchServiceError, OSError, ValueError, TypeError, AttributeError):
            self.last_reader_diagnostics.append("managed_reader_unavailable")
            return None
        if load is None or not authority.verified or authority.mode != "configured":
            self.last_reader_diagnostics.append(
                getattr(self, "_managed_load_failure_reason", "managed_reader_unavailable")
            )
            return None
        if target is None or target[0] != authority.api_base.rstrip("/"):
            self.last_reader_diagnostics.append("managed_reader_bookmark_mismatch")
            return None
        api_base, token = target
        nonce = secrets.token_urlsafe(24)
        request = Request(
            f"{api_base}/api/human-action/writer-fixture-read?"
            + urlencode({"repo": config.store_id, "nonce": nonce}),
            headers={"X-Agent-Mesh-Token": token},
        )
        try:
            with urlopen(request, timeout=4.0) as response:
                raw = response.read(256 * 1024 + 1)
            if len(raw) > 256 * 1024:
                raise ValueError("managed fixture result exceeds bound")
            observed = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
            manifest = fixture["manifest"]
            if (not isinstance(observed, dict)
                    or observed.get("schema") != "agent-mesh.human-action-managed-fixture-read.v1"
                    or observed.get("nonce") != nonce
                    or observed.get("store_id") != manifest["store_id"]
                    or observed.get("fixture_manifest_sha256") != fixture["manifest_sha256"]
                    or observed.get("canonical_sha256") != fixture["events_sha256"]):
                raise ValueError("managed fixture subject mismatch")
            enabled = observed["enabled_prefix"]
            disabled = observed["disabled_full"]
            enabled_cap = enabled["capability"]
            disabled_cap = disabled["capability"]
            if (enabled_cap["state"] != "enabled" or enabled_cap["generation"] != 1
                    or enabled_cap["revision_sha256"] != fixture["enable"]["payload"]["revision_sha256"]
                    or disabled_cap["state"] != "disabled" or disabled_cap["generation"] != 2
                    or disabled_cap["revision_sha256"] != fixture["disable"]["payload"]["revision_sha256"]):
                raise ValueError("managed fixture capability semantics mismatch")
            v1 = disabled["v1"]["action"]
            v2 = disabled["v2"]["action"]
            selected_answers = v2["selected_answers"]
            if not isinstance(selected_answers, list) or not all(
                isinstance(item, dict) for item in selected_answers
            ):
                raise ValueError("managed fixture response shape mismatch")
            if (v1["schema"] != "agent-mesh.human-action.v1"
                    or any(v1.get(key) != fixture["v1"]["payload"].get(key)
                           for key in ("ask", "recommendation", "consequence"))
                    or v2["schema"] != "agent-mesh.human-action.v2"
                    or any(v2.get(key) != fixture["v2_revise"]["payload"].get(key)
                           for key in ("ask", "recommendation", "consequence", "questions"))
                    or v2["revision_sha256"] != manifest["v2_revised_revision_sha256"]
                    or v2["revision_number"] != 2
                    or v2["state"] != "resolved"
                    or selected_answers != fixture["response"]["payload"]["selected_answers"]
                    or v2["resolution_ref"]["event_id"] != manifest["v3_response_event_id"]):
                raise ValueError("managed fixture action/response semantics mismatch")
            semantic = {
                "enabled": enabled_cap,
                "disabled": disabled_cap,
                "v1": {key: v1[key] for key in ("id", "schema", "ask", "recommendation", "consequence")},
                "v2": {**{key: v2[key] for key in ("id", "schema", "ask", "recommendation", "consequence", "questions", "revision_sha256", "revision_number", "state", "resolution_ref")}, "selected_answers": selected_answers},
            }
            local = self.writer_identity(config)
            if local is None:
                raise ValueError("managed implementation unavailable")
            receipt = HumanActionReaderProbeReceipt(
                receipt_id=secrets.token_urlsafe(24), producer_generation=self.generation,
                runner_implementation_sha256=sha256(_safe_bytes(Path(__file__), 4 * 1024 * 1024)).hexdigest(),
                surface_id="managed-workbench", installation_identity=authority.api_base,
                implementation_sha256=load["loaded_implementation_sha256"],
                contract_manifest_sha256=load["contract_manifest_sha256"],
                fixture_manifest_sha256=fixture["manifest_sha256"],
                case_set_sha256=_digest(["capability_enabled_prefix", "capability_disabled_full", "action_v1_exact", "action_v2_revised_exact", "response_v3_atomic"]),
                captured_result_sha256=_digest(semantic),
                canonical_before_sha256=fixture["events_sha256"],
                canonical_after_sha256=sha256(_safe_bytes(fixture["config"].events_path, MAX_FIXTURE_BYTES)).hexdigest(),
                observed_utc=_utc_now(),
            )
            if receipt.canonical_before_sha256 != receipt.canonical_after_sha256:
                raise ValueError("fixture changed during managed read")
            self._reader_receipts[receipt.receipt_id] = receipt
            return receipt
        except (OSError, ValueError, UnicodeError, KeyError, TypeError, json.JSONDecodeError) as exc:
            self.last_reader_diagnostics.append(f"managed_fixture_read_unavailable:{type(exc).__name__}")
            return None

    def _read_fixture_manifest(
        self, supplied: Mapping[str, Any] | None, inventory: Mapping[str, Any],
        config: Any,
    ) -> dict[str, Any] | None:
        selected = self.fixture_file
        if selected is None:
            value = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_FIXTURE_FILE", "").strip()
            selected = Path(value).expanduser() if value else None
        if selected is None or supplied is not None:
            self.last_reader_diagnostics.append("fixed_fixture_manifest_unavailable")
            return None
        try:
            raw_manifest = _safe_bytes(selected, MAX_SCOPE_FILE_BYTES)
            manifest = json.loads(raw_manifest.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
            required = {
                "schema", "store_id", "v1_action_id", "v2_action_id",
                "v2_created_revision_sha256", "v2_revised_revision_sha256",
                "v3_response_event_id", "capability_enable_event_id",
                "capability_disable_event_id", "events_sha256",
            }
            if not isinstance(manifest, dict) or set(manifest) != required or manifest["schema"] != "agent-mesh.human-action-writer-fixture.v1":
                raise ValueError("fixture schema/fields invalid")
            root = selected.parent.resolve(strict=True)
            if root == config.project_root.resolve() or any(
                item.get("root") == str(root) for item in inventory.get("row_results", [])
            ):
                raise ValueError("fixture is a selected or registered project")
            fixture_config = load_config(root)
            if fixture_config.store_id != manifest["store_id"]:
                raise ValueError("fixture store mismatch")
            event_bytes = _safe_bytes(fixture_config.events_path, MAX_FIXTURE_BYTES)
            if sha256(event_bytes).hexdigest() != manifest["events_sha256"]:
                raise ValueError("fixture canonical bytes changed")
            from agent_mesh.core.chain import verify_chain_bytes
            if not verify_chain_bytes(event_bytes).ok:
                raise ValueError("fixture canonical chain invalid")
            records = [json.loads(line, object_pairs_hook=_strict_json_pairs)
                       for line in event_bytes.splitlines() if line.strip()]
            if len(records) != 9 or [record["event_seq"] for record in records] != list(range(1, 10)):
                raise ValueError("fixture event set incomplete")
            by_id = {record["event_id"]: record for record in records}
            enable = by_id[manifest["capability_enable_event_id"]]
            disable = by_id[manifest["capability_disable_event_id"]]
            response = by_id[manifest["v3_response_event_id"]]
            if (enable["kind"] != "human_action_writer_capability_changed"
                    or enable["payload"]["state"] != "enabled"
                    or enable["payload"]["generation"] != 1
                    or disable["kind"] != "human_action_writer_capability_changed"
                    or disable["payload"]["state"] != "disabled"
                    or disable["payload"]["generation"] != 2
                    or response["kind"] != "human_action_responded"
                    or response["payload"]["schema"] != "agent-mesh.human-action-response.v3"
                    or response["entity_id"] != manifest["v2_action_id"]):
                raise ValueError("fixture capability or response sequence invalid")
            v1 = next(r for r in records if r["kind"] == "human_action_created"
                      and r["entity_id"] == manifest["v1_action_id"])
            v2_create = next(r for r in records if r["kind"] == "human_action_created"
                             and r["entity_id"] == manifest["v2_action_id"])
            v2_revise = next(r for r in records if r["kind"] == "human_action_revised"
                             and r["entity_id"] == manifest["v2_action_id"])
            if (v1["payload"]["schema"] != "agent-mesh.human-action.v1"
                    or v2_create["payload"]["schema"] != "agent-mesh.human-action.v2"
                    or v2_revise["payload"]["schema"] != "agent-mesh.human-action.v2"
                    or v2_create["payload"]["revision_sha256"] != manifest["v2_created_revision_sha256"]
                    or v2_revise["payload"]["revision_sha256"] != manifest["v2_revised_revision_sha256"]):
                raise ValueError("fixture authored revision sequence invalid")
            questions = v2_revise["payload"].get("questions")
            selected_answers = response["payload"].get("selected_answers")
            if (not isinstance(questions, list) or not 2 <= len(questions) <= 6
                    or not isinstance(selected_answers, list)
                    or len(selected_answers) != len(questions)
                    or [item.get("question_id") for item in selected_answers]
                       != [item.get("id") for item in questions]
                    or any(
                        item.get("selected_choice_id") not in {
                            option.get("id") for option in question.get("options", [])
                        }
                        for item, question in zip(selected_answers, questions)
                    )
                    or not (v2_create["event_seq"] < v2_revise["event_seq"]
                            < response["event_seq"] < disable["event_seq"])):
                raise ValueError("fixture grouped-answer case set invalid")
            command_units = re.findall(r"(?m)^```sh\n([^`]*\n)```$", v2_revise["payload"]["ask"])
            if len(command_units) != 1 or not command_units[0].strip():
                raise ValueError("fixture exact command unit unavailable")
            return {
                "root": root, "config": fixture_config, "manifest": manifest,
                "manifest_sha256": sha256(raw_manifest).hexdigest(),
                "events_sha256": manifest["events_sha256"], "records": records,
                "v1": v1, "v2_create": v2_create, "v2_revise": v2_revise,
                "response": response, "enable": enable, "disable": disable,
                "command_unit": command_units[0],
            }
        except (OSError, ValueError, KeyError, TypeError, StopIteration, ConfigError) as exc:
            self.last_reader_diagnostics.append(
                f"fixed_fixture_invalid:{type(exc).__name__}:{str(exc)[:120]}"
            )
            return None

    def _capture_one_cli(self, cli_path: Path, fixture: Mapping[str, Any]) -> HumanActionReaderProbeReceipt | None:
        root: Path = fixture["root"]
        events = root / ".agent-mesh" / "events.jsonl"
        before = sha256(_safe_bytes(events, MAX_FIXTURE_BYTES)).hexdigest()
        if before != fixture["events_sha256"]:
            self.last_reader_diagnostics.append("fixture_changed_before_cli_capture")
            return None
        env = {key: os.environ[key] for key in ("HOME", "PATH", "LANG", "LC_ALL") if key in os.environ}
        env["AGENT_MESH_CONFIG_HOME"] = str(root / ".writer-probe-empty-registry")
        # Never inherit PYTHONPATH, an AI instance binding, or client tokens.
        cases: list[dict[str, Any]] = []

        def run(case_id: str, argv: list[str], cwd: Path = root) -> dict[str, Any] | None:
            try:
                result = subprocess.run(
                    [str(cli_path), *argv], cwd=cwd, env=env, capture_output=True,
                    timeout=8.0, check=False,
                )
                if len(result.stdout) > 256 * 1024 or len(result.stderr) > 64 * 1024:
                    raise ValueError("CLI output over bound")
                value = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_strict_json_pairs) if result.returncode == 0 else None
                cases.append({"case_id": case_id, "outcome": "pass" if value is not None else "fail",
                              "exit_code": result.returncode,
                              "output_sha256": sha256(result.stdout).hexdigest(), "complete": value is not None})
                return value if isinstance(value, dict) else None
            except (OSError, UnicodeError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired):
                cases.append({"case_id": case_id, "outcome": "unavailable", "exit_code": None,
                              "output_sha256": None, "complete": False})
                return None

        status = run("capability_disabled", ["human-actions", "writer-status", "--json"])
        if status is None or status.get("canonical_state") != "disabled" or status.get("generation") != 2 or status.get("capability_revision_sha256") != fixture["disable"]["payload"]["revision_sha256"]:
            self.last_reader_diagnostics.append(f"installed_cli_capability_miss:{cli_path}")
            return None
        config_status = run("config_v1", ["human-actions", "config", "--json"])
        if config_status is None or config_status.get("repository", {}).get("store_id") != fixture["manifest"]["store_id"]:
            return None
        v1 = run("action_v1_exact", ["human-actions", "show", fixture["manifest"]["v1_action_id"], "--json"])
        if v1 is None or any(v1.get(key) != fixture["v1"]["payload"].get(key) for key in ("ask", "recommendation", "consequence")) or v1.get("schema") != "agent-mesh.human-action.v1":
            return None
        v2 = run("action_v2_revised_exact", ["human-actions", "show", fixture["manifest"]["v2_action_id"], "--history", "--json", "--max-bytes", "32768"])
        if v2 is None or any(v2.get(key) != fixture["v2_revise"]["payload"].get(key) for key in ("ask", "recommendation", "consequence", "questions")) or v2.get("revision_sha256") != fixture["manifest"]["v2_revised_revision_sha256"] or v2.get("revision_number") != 2:
            return None
        selected = v2.get("selected_answers")
        if selected != fixture["response"]["payload"]["selected_answers"] or v2.get("state") != "resolved" or v2.get("resolution_ref", {}).get("event_id") != fixture["manifest"]["v3_response_event_id"]:
            return None
        case_set = ["capability_disabled", "config_v1", "action_v1_exact", "action_v2_revised_exact", "capability_enabled_prefix", "installed_import_identity", "v2_reason_boundary"]
        with tempfile.TemporaryDirectory(prefix="mesh-writer-readonly-", dir=os.environ.get("TMPDIR")) as directory:
            prefix = Path(directory)
            agent_dir = prefix / ".agent-mesh"
            agent_dir.mkdir()
            shutil.copy2(root / ".agent-mesh" / "config.toml", agent_dir / "config.toml")
            prefix_bytes = b"".join(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                for record in fixture["records"][:-1]
            )
            (agent_dir / "events.jsonl").write_bytes(prefix_bytes)
            enabled = run("capability_enabled_prefix", ["human-actions", "writer-status", "--json"], cwd=prefix)
            if (enabled is None or enabled.get("canonical_state") != "enabled"
                    or enabled.get("generation") != 1
                    or enabled.get("capability_revision_sha256") != fixture["enable"]["payload"]["revision_sha256"]
                    or enabled.get("effective_enabled") is not False
                    or "contract_revision_mismatch" not in enabled.get("reason_codes", [])):
                self.last_reader_diagnostics.append(f"installed_cli_enable_read_miss:{cli_path}")
                return None
        after = sha256(_safe_bytes(events, MAX_FIXTURE_BYTES)).hexdigest()
        if after != before or [case["case_id"] for case in cases] != case_set[:-2] or any(case["outcome"] != "pass" for case in cases):
            return None
        # Installed import identity is observed by the installed interpreter,
        # never supplied as a manifest pass bit.
        runtime = self._installed_cli_runtime_identity(cli_path, env, root)
        cases.append({"case_id": "installed_import_identity", "outcome": "pass" if runtime else "fail",
                      "exit_code": 0 if runtime else None,
                      "output_sha256": _digest(runtime) if runtime else None,
                      "complete": runtime is not None})
        boundary = runtime.get("reason_boundary") if runtime else None
        cases.append({"case_id": "v2_reason_boundary",
                      "outcome": "pass" if boundary == {"accepted_4096": True, "refused_4097": True} else "fail",
                      "exit_code": 0 if runtime else None,
                      "output_sha256": _digest(boundary) if boundary else None,
                      "complete": boundary == {"accepted_4096": True, "refused_4097": True}})
        from agent_mesh.core.human_action_writer import writer_contract_manifest_sha256
        if (runtime is None or runtime["contract_manifest_sha256"]
                != writer_contract_manifest_sha256()):
            return None
        if [case["case_id"] for case in cases] != case_set or any(case["outcome"] != "pass" for case in cases):
            return None
        # Semantic digest deliberately excludes observed_utc and raw status
        # output bytes; the full per-case hashes remain diagnostic evidence.
        semantic = {
            "disabled": (status["canonical_state"], status["generation"], status["capability_revision_sha256"]),
            "enabled": (enabled["canonical_state"], enabled["generation"], enabled["capability_revision_sha256"]),
            "v1": (v1["id"], v1["ask"], v1["schema"]),
            "v2": (v2["id"], v2["revision_sha256"], v2["questions"], selected),
            "v2_reason_boundary": boundary,
        }
        module_bytes = _safe_bytes(Path(__file__), 4 * 1024 * 1024)
        receipt = HumanActionReaderProbeReceipt(
            receipt_id=secrets.token_urlsafe(24), producer_generation=self.generation,
            runner_implementation_sha256=sha256(module_bytes).hexdigest(),
            surface_id=f"installed-cli:{cli_path.name}:{sha256(str(cli_path).encode()).hexdigest()[:12]}",
            installation_identity=str(cli_path),
            implementation_sha256=_digest({"launcher_sha256": runtime["launcher_sha256"],
                                           "module_manifest_sha256": runtime["module_manifest_sha256"]}),
            contract_manifest_sha256=runtime["contract_manifest_sha256"],
            fixture_manifest_sha256=fixture["manifest_sha256"],
            case_set_sha256=_digest(case_set), captured_result_sha256=_digest(semantic),
            canonical_before_sha256=before, canonical_after_sha256=after,
            observed_utc=_utc_now(),
        )
        self._reader_receipts[receipt.receipt_id] = receipt
        self._installed_cli_identities[receipt.surface_id] = runtime
        return receipt

    def _installed_cli_runtime_identity(
        self, cli_path: Path, env: Mapping[str, str], cwd: Path,
    ) -> dict[str, str] | None:
        """Bind a fixed installed import probe to the CLI's actual shebang."""

        try:
            launcher = _safe_bytes(cli_path, 1024 * 1024)
            shebang = launcher.splitlines()[0]
            if not shebang.startswith(b"#!/") or b" " in shebang or b"\t" in shebang:
                return None
            interpreter = Path(shebang[2:].decode("utf-8"))
            if not interpreter.is_absolute() or not interpreter.is_file():
                return None
            program = """import json, sys
from pathlib import Path
import agent_mesh
from agent_mesh.workbench_freshness import workbench_code_fingerprint
from agent_mesh.core.human_action_writer import writer_contract_manifest_sha256
from agent_mesh.core.human_actions import normalize_human_action_payload, HumanActionSchemaError
p = Path(agent_mesh.__file__).resolve().parent
action_id = 'HAC-01J9Z3KQ8VN7XME4WB0CF2RTAH'
payload = {'schema':'agent-mesh.human-action.v2', 'recipient':'human',
           'kind':'information', 'reason':'r'*4096, 'ask':'Ask',
           'recommendation':'Recommend', 'consequence':'Consequence',
           'source_ref':{'kind':'canonical_reference', 'domain':'request',
                         'public_id':'REQ-1', 'revision_sha256':'b'*64},
           'configuration_revision_sha256':'c'*64, 'operation_key':'probe:d046'}
try:
    accepted = normalize_human_action_payload(payload, action_id=action_id)
    accepted_4096 = accepted['reason'] == payload['reason']
except HumanActionSchemaError:
    accepted_4096 = False
payload['reason'] += 'r'
try:
    normalize_human_action_payload(payload, action_id=action_id)
    refused_4097 = False
except HumanActionSchemaError as exc:
    refused_4097 = exc.code == 'HUMAN_ACTION_TEXT_INVALID' and '4097' in exc.detail and '4096' in exc.detail
print(json.dumps({'python_executable':str(Path(sys.executable).resolve()),
                  'import_root':str(p),'module_manifest_sha256':workbench_code_fingerprint(p),
                  'contract_manifest_sha256':writer_contract_manifest_sha256(),
                  'reason_boundary':{'accepted_4096':accepted_4096,'refused_4097':refused_4097}}))
"""
            result = subprocess.run(
                [str(interpreter), "-I", "-c", program], cwd=cwd, env=dict(env),
                capture_output=True, timeout=8.0, check=False,
            )
            if result.returncode != 0 or len(result.stdout) > 4096 or result.stderr:
                return None
            observed = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
            if (type(observed) is not dict or set(observed) != {
                    "python_executable", "import_root", "module_manifest_sha256",
                    "contract_manifest_sha256", "reason_boundary"}
                    or observed["python_executable"] != str(interpreter.resolve())
                    or not Path(observed["import_root"]).is_absolute()
                    or any(type(observed[key]) is not str or not re.fullmatch(r"[0-9a-f]{64}", observed[key])
                           for key in ("module_manifest_sha256", "contract_manifest_sha256"))
                    or observed["reason_boundary"] != {"accepted_4096": True, "refused_4097": True}):
                return None
            return {**observed, "launcher_path": str(cli_path),
                    "launcher_sha256": sha256(launcher).hexdigest()}
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError,
                subprocess.TimeoutExpired, IndexError, TypeError):
            return None

    def semantic_reader_summary(self, receipt: HumanActionReaderProbeReceipt) -> dict[str, Any]:
        if self._reader_receipts.get(getattr(receipt, "receipt_id", "")) is not receipt:
            raise ValueError("reader receipt is not producer-issued")
        return {
            key: getattr(receipt, key) for key in (
                "runner_implementation_sha256", "surface_id", "installation_identity",
                "implementation_sha256", "contract_manifest_sha256",
                "fixture_manifest_sha256", "case_set_sha256", "captured_result_sha256",
                "canonical_before_sha256", "canonical_after_sha256",
            )
        }

    def capture_managed_load(self, config: Any) -> dict[str, Any] | None:
        """Read a nonce-bound installed Workbench handler via its private bookmark."""

        self._managed_load_failure_reason = "managed_handshake_unavailable"
        self._managed_observed_installation_identity = None

        from agent_mesh.core.human_action_writer import writer_contract_manifest_sha256
        from agent_mesh.workbench_service import (
            WorkbenchServiceError, _managed_bookmark_target, managed_workbench_authority,
        )

        try:
            authority = managed_workbench_authority(include_health=True)
            target = _managed_bookmark_target(authority.bookmark_path)
        except (WorkbenchServiceError, OSError, ValueError, TypeError, AttributeError):
            self._managed_load_cache = None
            return None
        if not authority.verified or authority.mode != "configured":
            self._managed_load_cache = None
            return None
        if target is None or target[0] != authority.api_base.rstrip("/"):
            self._managed_load_cache = None
            return None
        api_base, token = target
        nonce = secrets.token_urlsafe(24)
        query = urlencode({"repo": config.store_id, "nonce": nonce})
        request = Request(
            f"{api_base}/api/human-action/writer-handshake?{query}",
            headers={"X-Agent-Mesh-Token": token},
        )
        try:
            with urlopen(request, timeout=2.0) as response:
                raw = response.read(64 * 1024 + 1)
            if len(raw) > 64 * 1024:
                raise ValueError("managed handshake exceeds byte bound")
            observed = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
            local = self.writer_identity(config)
            expected = {
                "schema": "agent-mesh.human-action-contract-handshake.v1",
                "nonce": nonce,
                "store_id": config.store_id,
                "project_root": str(config.project_root.resolve()),
                "surface_id": "managed-workbench",
                "surface_kind": "managed_workbench",
                "process_generation": authority.generation,
                "service_owner_revision": authority.ownership_revision,
                "contract_manifest_sha256": writer_contract_manifest_sha256(),
                "completeness": True,
            }
            if (not isinstance(observed, dict) or local is None
                    or any(observed.get(key) != value for key, value in expected.items())
                    or observed.get("implementation_sha256") != local["writer_implementation_sha256"]
                    or authority.identity.get("code_fingerprint") is None):
                self._managed_load_cache = None
                return None
            self._managed_observed_installation_identity = observed.get("installation_identity")
            if observed.get("installation_identity") != local["writer_installation_identity"]:
                self._managed_load_failure_reason = "writer_installation_mismatch"
                self._managed_load_cache = None
                return None
            load = {
                "service_owner_revision": authority.ownership_revision,
                "process_generation": authority.generation,
                "loaded_implementation_sha256": observed["implementation_sha256"],
                "contract_manifest_sha256": observed["contract_manifest_sha256"],
                # A fresh nonce/time is transport evidence, not semantic
                # preview drift across a q-preview -> mail-enable process.
                "handshake_sha256": _digest({
                    key: observed[key] for key in (
                        "store_id", "project_root", "surface_id", "surface_kind",
                        "process_generation", "service_owner_revision",
                        "implementation_sha256", "installation_identity",
                        "contract_manifest_sha256", "projection_version",
                        "read_schemas", "supported_write_schemas",
                    )
                }),
            }
            self._managed_load_cache = load
            return load
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError, KeyError, TypeError):
            self._managed_load_cache = None
            return None

    def capture_experience(
        self, config: Any, *, inventory: Mapping[str, Any],
        reader_receipts: list[HumanActionReaderProbeReceipt],
        managed_load: Mapping[str, Any] | None,
    ) -> HumanActionExperienceReviewReceipt | None:
        """Observe an explicitly selected, already running disposable Safari tab.

        This never starts a browser, navigates, clicks, types, changes an OS
        permission, or writes a canonical event.  The operator performs the
        grouped interaction; the adapter inspects trusted DOM events and exact
        disposable canonical readback.  No selector means no native operation.
        """

        if self.experience_session is None or self.experience_reviewer is None:
            return None
        from agent_mesh.core.agent_instances import selected_agent_instance
        if selected_agent_instance(""):
            return None
        if (sys.platform != "darwin" or not sys.stdin.isatty() or not sys.stdout.isatty()
                or self.experience_reviewer not in config.decision_approval_identities
                or not inventory.get("scope_complete") or not managed_load
                or managed_load != self._managed_load_cache
                or not reader_receipts
                or any(self._reader_receipts.get(item.receipt_id) is not item
                       for item in reader_receipts)):
            return None
        fixture = self._read_fixture_manifest(None, inventory, config)
        if fixture is None:
            return None
        try:
            selector, session_config, prefix = self._experience_selector(config, inventory, fixture)
            before = _safe_bytes(session_config.events_path, MAX_FIXTURE_BYTES)
            if before != prefix and not before.startswith(prefix):
                return None
            initial = self._safari_snapshot(selector)
            if not self._experience_browser_subject(initial, selector, session_config, fixture, managed_load):
                return None
            if before == prefix:
                action = initial.get("action") or {}
                if (action.get("state") != "pending" or not initial.get("grouped_visible")
                        or initial.get("submit_disabled") is not True
                        or initial.get("selected_radio_count") != 0):
                    return None
                self._safari_javascript(selector, _SAFARI_BEGIN_JS)
                print(
                    "Use only the selected disposable Safari fixture: choose every grouped answer, "
                    "use Copy command within the ask (including its trailing newline), exercise keyboard navigation and a narrow viewport, "
                    "submit once, then press Enter here after the canonical receipt appears.",
                    file=sys.stderr,
                )
                input()
            final = self._safari_snapshot(selector)
            after = _safe_bytes(session_config.events_path, MAX_FIXTURE_BYTES)
            if not self._experience_browser_subject(final, selector, session_config, fixture, managed_load):
                return None
            if not after.startswith(prefix) or after == prefix:
                return None
            suffix = after[len(prefix):]
            if not suffix.endswith(b"\n") or suffix.count(b"\n") != 1:
                return None
            response = json.loads(suffix, object_pairs_hook=_strict_json_pairs)
            expected = fixture["response"]["payload"]
            if (response.get("kind") != "human_action_responded"
                    or response.get("entity_id") != fixture["manifest"]["v2_action_id"]
                    or response.get("event_seq") != fixture["response"]["event_seq"]
                    or response.get("actor") != fixture["response"]["actor"]
                    or response.get("payload", {}).get("schema") != "agent-mesh.human-action-response.v3"
                    or response["payload"].get("expected_revision_sha256") != fixture["manifest"]["v2_revised_revision_sha256"]
                    or response["payload"].get("selected_answers") != expected["selected_answers"]):
                return None
            action = final.get("action") or {}
            if (action.get("state") != "resolved"
                    or action.get("resolution_event_id") != response.get("event_id")):
                return None
            trace = final.get("trace") or {}
            events = trace.get("events") if trace.get("schema") == "agent-mesh.human-action-native-observation.v1" else None
            if not isinstance(events, list) or not 1 <= len(events) <= 64:
                return None
            if any(type(event) is not dict or event.get("trusted") is not True for event in events):
                return None
            answers = {
                (event.get("question_id"), event.get("choice_id"))
                for event in events if event.get("kind") == "change" and event.get("role") == "answer"
            }
            expected_answers = {
                (item["question_id"], item["selected_choice_id"])
                for item in expected["selected_answers"]
            }
            if (not expected_answers.issubset(answers)
                    or sum(event.get("kind") == "click" and event.get("role") == "submit"
                           for event in events) != 1
                    or not any(event.get("kind") == "click" and event.get("role") == "copy"
                               and event.get("command") == fixture["command_unit"]
                               and event.get("revision_sha256") == fixture["manifest"]["v2_revised_revision_sha256"]
                               for event in events)
                    or not any(event.get("kind") == "keydown" and event.get("key") in {"Tab", "Enter"}
                               for event in events)
                    or not any(type(event.get("width")) is int and 320 <= event["width"] <= 768
                               for event in events)):
                return None
            copied = subprocess.run(
                ["/usr/bin/pbpaste"], capture_output=True, timeout=3.0, check=False,
            )
            expected_copy = fixture["command_unit"].encode("utf-8")
            if copied.returncode != 0 or copied.stdout != expected_copy:
                return None
            subject = _digest({
                "selected_store_id": config.store_id,
                "session_root": str(session_config.project_root.resolve()),
                "harness_session_nonce": selector["harness_session_nonce"],
                "fixture_manifest_sha256": fixture["manifest_sha256"],
                "action_id": fixture["manifest"]["v2_action_id"],
                "action_revision_sha256": fixture["manifest"]["v2_revised_revision_sha256"],
                "writer_implementation_sha256": managed_load["loaded_implementation_sha256"],
                "inventory_revision_sha256": inventory["inventory_revision_sha256"],
                "readers": [self.semantic_reader_summary(item) for item in reader_receipts],
            })
            observation_ids = [
                _digest({"case": "grouped_submit", "event_id": response["event_id"], "trace": events}),
                _digest({"case": "clipboard_exact", "command_sha256": sha256(copied.stdout).hexdigest()}),
                _digest({"case": "narrow_keyboard", "viewport": [final["viewport_width"], final["viewport_height"]],
                         "events": [event for event in events if event.get("kind") == "keydown"]}),
            ]
            phrase = f"REVIEW {subject}"
            print(f"Review these observed disposable cases. Type {phrase} to record your review:", file=sys.stderr)
            if input().strip() != phrase:
                return None
            review = {
                "review_subject_sha256": subject,
                "reviewer_identity": self.experience_reviewer,
                "review_record_sha256": _digest({"subject": subject,
                                                  "reviewer": self.experience_reviewer,
                                                  "observations": observation_ids,
                                                  "outcome": "pass"}),
                "outcome": "pass",
                "observation_receipt_ids": observation_ids,
                "completeness": True,
            }
            receipt = HumanActionExperienceReviewReceipt(secrets.token_urlsafe(24), review)
            self._experience_receipts[receipt._token] = receipt
            return receipt
        except (OSError, ValueError, KeyError, TypeError, UnicodeError,
                json.JSONDecodeError, subprocess.TimeoutExpired, EOFError):
            return None

    def _experience_selector(
        self, config: Any, inventory: Mapping[str, Any], fixture: Mapping[str, Any],
    ) -> tuple[dict[str, Any], Any, bytes]:
        raw = _safe_bytes(self.experience_session, MAX_SCOPE_FILE_BYTES)
        selector = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_json_pairs)
        if (type(selector) is not dict or set(selector) != {"schema", "browser", "window", "tab", "fixture_root", "harness_session_nonce"}
                or selector["schema"] != EXPERIENCE_SESSION_SCHEMA or selector["browser"] != "Safari"
                or type(selector["window"]) is not int or not 1 <= selector["window"] <= 16
                or type(selector["tab"]) is not int or not 1 <= selector["tab"] <= 32
                or type(selector["harness_session_nonce"]) is not str
                or re.fullmatch(r"[A-Za-z0-9_-]{24,128}", selector["harness_session_nonce"]) is None):
            raise ValueError("experience session selector invalid")
        root_text = _root_text(selector["fixture_root"])
        if root_text is None:
            raise ValueError("experience fixture root invalid")
        root = Path(root_text).resolve(strict=True)
        scratch = Path(os.environ.get("TMPDIR", "")).resolve(strict=True)
        if not root.is_relative_to(scratch) or root == scratch:
            raise ValueError("experience fixture is outside disposable scratch")
        protected = [config.project_root.resolve(), fixture["root"]]
        protected.extend(Path(item["root"]).resolve() for item in inventory["row_results"]
                         if item.get("classification") == "selected_verified")
        if any(root.is_relative_to(other) or other.is_relative_to(root) for other in protected):
            raise ValueError("experience fixture overlaps a protected root")
        session_config = load_config(root)
        if session_config.store_id != fixture["manifest"]["store_id"]:
            raise ValueError("experience fixture store mismatch")
        original = _safe_bytes(fixture["config"].events_path, MAX_FIXTURE_BYTES)
        prefix_lines = original.splitlines(keepends=True)[:fixture["response"]["event_seq"] - 1]
        prefix = b"".join(prefix_lines)
        if not prefix or not prefix.endswith(b"\n"):
            raise ValueError("experience prefix unavailable")
        return selector, session_config, prefix

    def _safari_javascript(self, selector: Mapping[str, Any], javascript: str) -> Any:
        escaped = javascript.replace("\n", " ").replace("\r", " ")
        escaped = escaped.replace("\\", "\\\\").replace('"', '\\"')
        script = (f'tell application "Safari" to do JavaScript "{escaped}" '
                  f'in tab {selector["tab"]} of window {selector["window"]}')
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script], capture_output=True,
            timeout=5.0, check=False,
        )
        if result.returncode != 0 or len(result.stdout) > 64 * 1024:
            raise ValueError("Safari observation unavailable")
        return json.loads(result.stdout.decode("utf-8"), object_pairs_hook=_strict_json_pairs)

    def _safari_snapshot(self, selector: Mapping[str, Any]) -> dict[str, Any]:
        observed = self._safari_javascript(selector, _SAFARI_SNAPSHOT_JS)
        if not isinstance(observed, dict):
            raise ValueError("Safari observation invalid")
        return observed

    def _experience_browser_subject(
        self, observed: Mapping[str, Any], selector: Mapping[str, Any], session_config: Any,
        fixture: Mapping[str, Any], managed_load: Mapping[str, Any],
    ) -> bool:
        location = urlparse(str(observed.get("url") or ""))
        project = observed.get("project") or {}
        authenticated = observed.get("authenticated_project") or {}
        action = observed.get("action") or {}
        harness = observed.get("harness") or {}
        return bool(
            location.scheme == "http" and location.hostname in {"localhost", "127.0.0.1"}
            and observed.get("origin") == f"{location.scheme}://{location.netloc}"
            and observed.get("code_fingerprint") == managed_load["loaded_implementation_sha256"]
            and project.get("store_id") == session_config.store_id
            and authenticated.get("store_id") == session_config.store_id
            and project.get("root") == str(session_config.project_root.resolve())
            and authenticated.get("root") == str(session_config.project_root.resolve())
            and harness.get("kind") == "disposable_harness"
            and harness.get("session_nonce") == selector["harness_session_nonce"]
            and harness.get("store_id") == session_config.store_id
            and harness.get("action_id") == fixture["manifest"]["v2_action_id"]
            and harness.get("revision_sha256") == fixture["manifest"]["v2_revised_revision_sha256"]
            and action.get("id") == fixture["manifest"]["v2_action_id"]
            and action.get("schema") == "agent-mesh.human-action.v2"
            and action.get("revision_sha256") == fixture["manifest"]["v2_revised_revision_sha256"]
            and type(observed.get("viewport_width")) is int
            and type(observed.get("viewport_height")) is int
            and 320 <= observed["viewport_width"] <= 3840
            and 320 <= observed["viewport_height"] <= 2160
        )

    def summary_for_experience(self, receipt: Any) -> dict[str, Any]:
        if not isinstance(receipt, HumanActionExperienceReviewReceipt):
            raise ValueError("experience review receipt is not producer-issued")
        if self._experience_receipts.get(receipt._token) is not receipt:
            raise ValueError("experience review receipt is foreign or stale")
        summary = dict(receipt)
        required = {
            "review_subject_sha256", "reviewer_identity", "review_record_sha256",
            "outcome", "observation_receipt_ids", "completeness",
        }
        if (set(summary) != required or summary["outcome"] != "pass"
                or summary["completeness"] is not True):
            raise ValueError("experience review is incomplete")
        return summary

    def writer_identity(self, config: Any) -> dict[str, Any] | None:
        """Bind the complete installed Python implementation, including read gates."""

        package = Path(__file__).resolve().parents[1]
        try:
            from agent_mesh.workbench_freshness import (
                WorkbenchCodeError, workbench_code_fingerprint,
            )

            manifest = workbench_code_fingerprint(package)
        except (OSError, ValueError, WorkbenchCodeError):
            return None
        return {
            "writer_implementation_sha256": manifest,
            "writer_installation_identity": {
                "python_executable": str(Path(sys.executable).resolve()),
                "import_root": str(package),
                "module_manifest_sha256": manifest,
            },
        }

    def capture_governing_acceptance(self, config: Any) -> dict[str, Any] | None:
        """Read both exact current accepted decisions in one verified snapshot."""

        self._accepted_governing_root = None
        self._accepted_governing_contract = None
        self._accepted_governing_supplement = None
        self._accepted_governing_subject = None
        selected = self.governing_repo
        if selected is None:
            text = os.environ.get("AGENT_MESH_HUMAN_ACTION_WRITER_GOVERNING_REPO", "").strip()
            selected = Path(text).expanduser() if text else None
        if selected is None:
            return None
        try:
            if selected.is_symlink() or selected.resolve(strict=True) != selected.absolute():
                return None
            from agent_mesh.core.decision_projection import decision_revision_sha_from_projection
            from agent_mesh.core.human_action_writer import (
                D045_REVISION_SHA256, D046_REVISION_SHA256,
                writer_contract_manifest_sha256,
            )
            from agent_mesh.store.read_model import open_read_model

            governing = load_config(selected)
            with open_read_model(governing) as snapshot:
                accepted_events = {}
                for decision_id, expected_revision in (
                    ("D045", D045_REVISION_SHA256),
                    ("D046", D046_REVISION_SHA256),
                ):
                    matches = snapshot.conn.execute(
                        f"SELECT * FROM decisions WHERE human_id='{decision_id}'"
                    ).fetchall()
                    if len(matches) != 1 or str(matches[0]["status"]) != "in_force":
                        return None
                    decision = matches[0]
                    revision = decision_revision_sha_from_projection(snapshot.conn, decision)
                    if revision != expected_revision:
                        return None
                    accepted = [record for record in snapshot.records
                                if record.get("kind") == "decision_accepted"
                                and record.get("entity_id") == decision["dec_ulid"]
                                and record.get("payload", {}).get("approved_revision_sha") == revision
                                and record.get("payload", {}).get("accepted_by") == record.get("actor")
                                and record.get("actor") in governing.decision_approval_identities]
                    if (len(accepted) != 1
                            or int(accepted[0]["event_seq"]) > int(decision["event_seq"])):
                        return None
                    accepted_events[decision_id] = str(accepted[0]["event_id"])
                contract = {
                    "authority_store_id": governing.store_id,
                    "decision_id": "D045",
                    "decision_revision_sha256": D045_REVISION_SHA256,
                    "acceptance_event_id": accepted_events["D045"],
                    "contract_manifest_sha256": writer_contract_manifest_sha256(),
                }
                supplement = {
                    "authority_store_id": governing.store_id,
                    "decision_id": "D046",
                    "decision_revision_sha256": D046_REVISION_SHA256,
                    "acceptance_event_id": accepted_events["D046"],
                }
                self._accepted_governing_root = governing.project_root.resolve()
                self._accepted_governing_contract = contract
                self._accepted_governing_supplement = supplement
                self._accepted_governing_subject = (
                    str(config.project_root.resolve()), config.store_id,
                )
                return contract
        except (ConfigError, OSError, ValueError, KeyError, TypeError, RuntimeError):
            return None

    def accepted_governing_supplement(
        self, config: Any, contract: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        """Return only the tuple captured with this subject's D045 contract."""
        if (getattr(self, "_accepted_governing_subject", None)
                != (str(config.project_root.resolve()), config.store_id)
                or getattr(self, "_accepted_governing_contract", None) != contract):
            return None
        supplement = getattr(self, "_accepted_governing_supplement", None)
        return dict(supplement) if isinstance(supplement, dict) else None

    def cached_readiness(self, config: Any, grant: Mapping[str, Any]) -> dict[str, Any]:
        """Cheap, fail-closed status; no report import or suite execution."""

        inventory = self._inventory_cache
        managed = self._managed_load_cache
        reasons: list[str] = []
        bindings = grant.get("bindings") if isinstance(grant, Mapping) else None
        evidence = grant.get("activation_evidence") if isinstance(grant, Mapping) else None
        if not isinstance(bindings, Mapping) or not isinstance(evidence, Mapping):
            return {"ready": False, "reason_codes": ["writer_implementation_unverified"],
                    "inventory": inventory, "managed_load": managed}
        if inventory is None or not inventory.get("scope_complete"):
            reasons.append("reader_inventory_incomplete")
        elif (inventory.get("scope_manifest_sha256") != bindings.get("scope_manifest_sha256")
              or inventory.get("supported_reader_set_sha256") != bindings.get("supported_reader_set_sha256")):
            reasons.append("reader_inventory_changed")
        summaries = evidence.get("compatibility_receipt_summaries")
        if not isinstance(summaries, list) or not summaries:
            reasons.append("reader_compatibility_unverified")
        else:
            stable_fields = (
                "surface_id", "installation_identity", "implementation_sha256",
                "contract_manifest_sha256", "fixture_manifest_sha256", "case_set_sha256",
            )
            available = {
                tuple(getattr(receipt, key) for key in stable_fields)
                for receipt in self._reader_receipts.values()
                if receipt.producer_generation == self.generation
                and receipt.canonical_before_sha256 == receipt.canonical_after_sha256
            }
            expected = {
                tuple(summary.get(key) for key in stable_fields)
                for summary in summaries if isinstance(summary, Mapping)
            }
            if not expected or available != expected:
                reasons.append("reader_compatibility_unverified")
        if managed is None:
            reasons.append("managed_handshake_unavailable")
        elif (managed.get("loaded_implementation_sha256") != bindings.get("writer_implementation_sha256")
              or managed.get("contract_manifest_sha256") != grant.get("contract", {}).get("contract_manifest_sha256")):
            reasons.append("writer_implementation_changed")
        if inventory is not None and isinstance(bindings, Mapping):
            try:
                self._assert_local_subject_current(config, grant, inventory)
            except ValueError:
                reasons.append("reader_subject_changed")
        return {
            "ready": not reasons,
            "reason_codes": reasons,
            "inventory": inventory,
            "managed_load": managed,
        }

    current_readiness = cached_readiness

    def _assert_local_subject_current(
        self, config: Any, grant: Mapping[str, Any], inventory: Mapping[str, Any],
    ) -> None:
        """Recheck selected local bytes without owner locks, HTTP, or test runners."""
        try:
            from agent_mesh.workbench_freshness import WorkbenchCodeError, workbench_code_fingerprint

            if sha256(_safe_bytes(registry_path(), MAX_REGISTRY_BYTES)).hexdigest() != inventory["registry_sha256"]:
                raise ValueError("reader registry changed")
            for row in inventory["row_results"]:
                root_text = row.get("root")
                if row.get("classification") == "selected_verified":
                    root = Path(root_text)
                    if root.is_symlink():
                        raise ValueError("selected reader root replaced")
                    observed = load_config(root)
                    stat = os.stat(root, follow_symlinks=False)
                    identity = row["root_identity"]
                    if (str(observed.project_root.resolve()) != identity["resolved_root"]
                            or observed.store_id != row["observed_store_id"]
                            or observed.project_key != identity["project_key"]
                            or stat.st_dev != identity["device"]
                            or stat.st_ino != identity["inode"]):
                        raise ValueError("selected reader project changed")
                elif row.get("classification") == "out_of_scope_absent":
                    if Path(root_text).exists() or Path(root_text).is_symlink():
                        raise ValueError("unapproved reader root appeared")
                else:
                    raise ValueError("reader root classification changed")
            for surface in inventory["client_surface_results"]:
                path = Path(surface["path"])
                if surface["status"] == "absent":
                    if path.exists() or path.is_symlink():
                        raise ValueError("reader configuration appeared")
                elif surface["status"] == "present":
                    if sha256(_safe_bytes(path, MAX_CLIENT_BYTES)).hexdigest() != surface["sha256"]:
                        raise ValueError("reader configuration changed")
                else:
                    raise ValueError("reader configuration unavailable")
            expected_surfaces = {item["surface_id"] for item in inventory["supported_reader_set"]}
            captured = getattr(self, "_installed_cli_identities", {})
            if expected_surfaces - {"managed-workbench"} != set(captured):
                raise ValueError("installed reader identities unavailable")
            for runtime in captured.values():
                launcher = Path(runtime["launcher_path"])
                import_root = Path(runtime["import_root"])
                if (sha256(_safe_bytes(launcher, 1024 * 1024)).hexdigest() != runtime["launcher_sha256"]
                        or import_root.is_symlink()
                        or not import_root.is_dir()
                        or workbench_code_fingerprint(import_root) != runtime["module_manifest_sha256"]):
                    raise ValueError("installed reader implementation changed")
            current = self.writer_identity(config)
            bindings = grant["bindings"]
            if current is None or any(
                current.get(key) != bindings.get(key)
                for key in ("writer_implementation_sha256", "writer_installation_identity")
            ):
                raise ValueError("writer implementation changed")
        except (OSError, KeyError, TypeError, ConfigError, WorkbenchCodeError) as exc:
            raise ValueError("writer subject recheck unavailable") from exc

    def assert_current_subject(
        self, config: Any, grant: Mapping[str, Any], expected_load: Mapping[str, Any],
    ) -> None:
        """Lock-held guard shares the status path's local currency predicate."""

        inventory = self._inventory_cache
        if inventory is None:
            raise ValueError("writer inventory is unavailable")
        self._assert_local_subject_current(config, grant, inventory)
        ready = self.cached_readiness(config, grant)
        if not ready["ready"] or ready["managed_load"] != expected_load:
            raise ValueError("writer subject evidence is not current")

    def issue_preparation(
        self,
        config: Any,
        *,
        inventory: Mapping[str, Any],
        reader_receipts: list[HumanActionReaderProbeReceipt],
        managed_load: Mapping[str, Any] | None,
        experience_receipt: Any = None,
    ) -> HumanActionWriterPreparationReceipt:
        if not inventory.get("scope_complete") or not managed_load:
            raise ValueError("complete scope and current managed load are required")
        if not reader_receipts or any(
            self._reader_receipts.get(item.receipt_id) is not item
            or item.canonical_before_sha256 != item.canonical_after_sha256
            for item in reader_receipts
        ):
            raise ValueError("producer-bound installed reader receipts are required")
        review_summary = self.summary_for_experience(experience_receipt)
        material = {
            "store_id": config.store_id,
            "project_root": str(config.project_root.resolve()),
            "inventory_revision_sha256": inventory.get("inventory_revision_sha256"),
            "reader_receipts": [item.receipt_id for item in reader_receipts],
            "managed_load": managed_load,
            "experience_receipt": review_summary,
        }
        subject = _digest(material)
        receipt = HumanActionWriterPreparationReceipt(
            token=secrets.token_urlsafe(32), subject_sha256=subject,
            producer_generation=self.generation,
        )
        self._preparations[receipt.token] = (receipt, material)
        return receipt

    def validate_preparation(
        self, receipt: HumanActionWriterPreparationReceipt, *, config: Any,
        inventory: Mapping[str, Any], managed_load: Mapping[str, Any] | None,
        consume: bool = False,
    ) -> bool:
        registered = self._preparations.get(getattr(receipt, "token", ""))
        if registered is None or registered[0] is not receipt or receipt.producer_generation != self.generation:
            return False
        if not inventory.get("scope_complete") or not managed_load:
            return False
        material = dict(registered[1])
        material["store_id"] = config.store_id
        material["project_root"] = str(config.project_root.resolve())
        material["inventory_revision_sha256"] = inventory.get("inventory_revision_sha256")
        material["managed_load"] = managed_load
        if _digest(material) != receipt.subject_sha256:
            return False
        if consume:
            del self._preparations[receipt.token]
        return True

    @contextmanager
    def current_managed_lease(
        self, config: Any, expected_load: Mapping[str, Any] | None,
    ) -> Iterator[HumanActionManagedLeaseWitness]:
        """Acquire D015 ownership before the project lock and hold through append."""

        if not expected_load or not self._managed_load_cache or expected_load != self._managed_load_cache:
            raise ValueError("authenticated managed writer load is unavailable or changed")
        from agent_mesh.workbench_service import (
            WorkbenchOwnershipBinding,
            acquire_workbench_request_lease,
            managed_workbench_authority,
        )

        authority = managed_workbench_authority(include_health=False)
        if (authority.mode != "configured"
                or authority.generation != expected_load.get("process_generation")
                or authority.ownership_revision != expected_load.get("service_owner_revision")):
            raise ValueError("managed writer ownership changed")
        binding = WorkbenchOwnershipBinding(
            server_mode="managed", generation=authority.generation,
            ownership_revision=authority.ownership_revision,
        )
        lease = acquire_workbench_request_lease(
            binding, operation="human-action-writer-append", require_reader_parity=True,
        )
        witness = HumanActionManagedLeaseWitness(
            store_id=config.store_id, load_digest=_digest(expected_load),
        )
        try:
            yield witness
        finally:
            witness._release()
            lease.release()


_DEFAULT_PRODUCER = HumanActionWriterProbeProducer()


def default_writer_probe_producer() -> HumanActionWriterProbeProducer:
    return _DEFAULT_PRODUCER
