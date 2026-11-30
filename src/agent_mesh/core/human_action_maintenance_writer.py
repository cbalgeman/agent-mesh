"""Automatic reader-first admission for role-derived curator maintenance.

The existing human-selected curator mapping is the only human permission.  A
process-local compatibility witness is a technical prerequisite, never a grant.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from agent_mesh.core.hashing import canonical_json

D047_AUTHORITY_STORE_ID = "store_01KZPR603PBSJ1VKR9KA9PB6M4"
D047_ROLE_REVISION_SHA256 = "75ece6104e54e1eb4b272d1bc8565e7e51b1df74a46d46099fc09692333d7032"
_APPEND_GUARDS: dict[int, tuple[object, str, str, str, str, str, Any, Any, Any, Any]] = {}


class MaintenanceWriterError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def maintenance_contract_manifest_sha256() -> str:
    from agent_mesh.store.rebuild import PROJECTION_VERSION

    manifest = {
        "schema": "agent-mesh.human-action-maintenance-role-contract.v2",
        "authority_store_id": D047_AUTHORITY_STORE_ID,
        "decision_id": "D047",
        "decision_revision_sha256": D047_ROLE_REVISION_SHA256,
        "mail_schema_version": 9,
        "projection_version": PROJECTION_VERSION,
        "read": {"configuration": ["agent-mesh.human-action-config.v1"],
                 "maintenance": ["agent-mesh.human-action-maintenance.v2"]},
        "write": {"maintenance": ["agent-mesh.human-action-maintenance.v2"]},
    }
    return hashlib.sha256(canonical_json(manifest)).hexdigest()


def maintenance_writer_status(config: Any, *, conn: Any = None, producer: Any = None) -> dict[str, Any]:
    """Cache-only effective state; never recursively probes managed Workbench."""
    if producer is None:
        from agent_mesh.core.human_action_maintenance_writer_probe import default_maintenance_probe_producer
        producer = default_maintenance_probe_producer()
    reasons: list[str] = []
    if not producer.policy_current(config):
        reasons.append("governing_policy_unaccepted")
    if conn is None:
        from agent_mesh.store.read_model import open_read_model
        try:
            with open_read_model(config) as snapshot:
                row = snapshot.conn.execute(
                    "SELECT enabled FROM human_action_configuration WHERE singleton_id=1"
                ).fetchone()
        except (OSError, RuntimeError, ValueError):
            row = None
    else:
        row = conn.execute(
            "SELECT enabled FROM human_action_configuration WHERE singleton_id=1"
        ).fetchone()
    if row is None or not bool(row["enabled"]):
        reasons.append("configuration_unavailable")
    try:
        ready = producer.cached_readiness(config)
        if not ready.get("ready"):
            reasons.extend(ready.get("reason_codes") or ["maintenance_reader_compatibility_unverified"])
    except (AttributeError, OSError, RuntimeError, ValueError):
        reasons.append("maintenance_reader_compatibility_unverified")
    return {
        "schema": "agent-mesh.human-action-maintenance-readiness.v2",
        "store_id": config.store_id,
        "effective_enabled": not reasons,
        "reason_codes": list(dict.fromkeys(reasons)),
        "contract_manifest_sha256": maintenance_contract_manifest_sha256(),
    }


def refresh_maintenance_readiness_if_cold(config: Any, *, producer: Any = None) -> None:
    """One bounded read-only capture outside the project lock; no caller scope."""
    if producer is None:
        from agent_mesh.core.human_action_maintenance_writer_probe import default_maintenance_probe_producer
        producer = default_maintenance_probe_producer()
    try:
        if producer.policy_current(config) and producer.cached_readiness(config).get("ready"):
            return
        producer.refresh_readiness(config)
    except (AttributeError, OSError, RuntimeError, ValueError):
        return


@contextmanager
def maintenance_writer_append_guard(
    config: Any, *, kind: str, actor: str, operation_key: str,
) -> Iterator[object]:
    """Acquire managed ownership before .mail-lock and retain it through append."""
    from agent_mesh.core.human_action_maintenance_writer_probe import default_maintenance_probe_producer

    producer = default_maintenance_probe_producer()
    refresh_maintenance_readiness_if_cold(config, producer=producer)
    status = maintenance_writer_status(config, producer=producer)
    if not status["effective_enabled"]:
        raise MaintenanceWriterError("MAINTENANCE_WRITER_WRITE_DISABLED", ",".join(status["reason_codes"]))
    managed = producer.managed_load
    if managed is None:
        raise MaintenanceWriterError("MAINTENANCE_WRITER_MANAGED_LOAD_UNAVAILABLE")
    with producer.current_managed_lease(config, managed) as witness:
        if not maintenance_writer_status(config, producer=producer)["effective_enabled"]:
            raise MaintenanceWriterError("MAINTENANCE_WRITER_WRITE_DISABLED")
        marker = object()
        _APPEND_GUARDS[id(marker)] = (
            marker, str(config.events_path.resolve()), config.store_id, kind,
            actor, operation_key, witness, managed, producer, config,
        )
        try:
            yield marker
        finally:
            _APPEND_GUARDS.pop(id(marker), None)


def maintenance_writer_guard_config(
    marker: object, lock_handle: Any, events_path: Path, event: Any,
) -> Any | None:
    """Only bounded local witness checks while the canonical lock is held."""
    from agent_mesh.core.lock import is_active_lock_handle

    saved = _APPEND_GUARDS.get(id(marker))
    if (saved is None or saved[0] is not marker
            or saved[1] != str(events_path.resolve())
            or saved[3] != event.kind or saved[4] != event.actor
            or saved[5] != event.payload.get("operation_key")
            or not is_active_lock_handle(lock_handle, events_path.parent / ".mail-lock")):
        return None
    try:
        fresh = saved[9]
        if (fresh.store_id != saved[2]
                or fresh.events_path.resolve() != events_path.resolve()
                or not saved[8]._local_inventory_current()):
            return None
        saved[6].assert_held(fresh, saved[7])
        # The projector checks current v1 configuration/role/CAS below.  Here
        # only local policy and loaded-reader witnesses are rechecked; opening a
        # read model would parse/rebuild beneath the canonical lock.
        if saved[8].policy_current(fresh) and saved[8].cached_readiness(fresh).get("ready"):
            return fresh
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        pass
    return None


def validate_maintenance_writer_append_guard(
    marker: object, lock_handle: Any, events_path: Path, event: Any,
) -> bool:
    return maintenance_writer_guard_config(marker, lock_handle, events_path, event) is not None
