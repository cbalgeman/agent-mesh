"""Mutation-free reads over one verified canonical event-log snapshot."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import sys
import threading
import time
from array import array
from collections import OrderedDict
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterator, overload

from agent_mesh.config import AgentMeshConfig
from agent_mesh.core.chain import verify_chain_bytes
from agent_mesh.core.events import require_supported_mail_schema
from agent_mesh.core.hashing import SENTINEL_PREV_HASH, hash_event_line
from agent_mesh.store.rebuild import PROJECTION_VERSION, apply_record
from agent_mesh.store.sqlite import initialize_schema, set_meta


class ReadModelUnavailable(RuntimeError):
    """Raised when a verified canonical query snapshot cannot be established safely."""


_SNAPSHOT_READ_CHUNK_BYTES = 64 * 1024


@dataclass(frozen=True)
class CanonicalEventSnapshot:
    """One stable, hash-chain-verified capture of the canonical event log."""

    records: Sequence[dict[str, Any]]
    source_log_sha256: str
    source_log_bytes: int
    event_seq: int
    tail_event_sha256: str
    source_identity: tuple[int, int, int, int, int, int]
    source_bytes: bytes = b""


@dataclass(frozen=True)
class ReadModelSnapshot:
    """One verified event-log snapshot and its in-memory projection."""

    conn: sqlite3.Connection
    records: Sequence[dict[str, Any]]
    read_model: str
    projection_version: str
    source_log_sha256: str
    source_log_bytes: int
    event_seq: int
    tail_event_sha256: str
    warnings: tuple[str, ...] = ()
    freshness: str = "current"


@dataclass
class _VerifiedCacheEntry:
    """One bounded projection tied to a retained verified source descriptor."""

    canonical: CanonicalEventSnapshot
    serialized: bytes
    source_descriptor: int
    retained_record_bytes: int
    last_access_monotonic: float

    @property
    def weight(self) -> int:
        return (
            len(self.serialized)
            + self.canonical.source_log_bytes
            + self.retained_record_bytes
        )


class _CanonicalRecordSequence(Sequence[dict[str, Any]]):
    """Lazy immutable JSON-line view over already verified canonical bytes."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._spans = array("Q")
        start = 0
        while start < len(data):
            end = data.find(b"\n", start)
            if end < 0:
                end = len(data)
            if data[start:end].strip():
                self._spans.extend((start, end))
            start = end + 1

    def __len__(self) -> int:
        return len(self._spans) // 2

    @overload
    def __getitem__(self, index: int) -> dict[str, Any]: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[dict[str, Any], ...]: ...

    def __getitem__(
        self,
        index: int | slice,
    ) -> dict[str, Any] | tuple[dict[str, Any], ...]:
        if isinstance(index, slice):
            return tuple(self[item] for item in range(*index.indices(len(self))))
        normalized = index if index >= 0 else len(self) + index
        if normalized < 0 or normalized >= len(self):
            raise IndexError(index)
        start = int(self._spans[normalized * 2])
        end = int(self._spans[normalized * 2 + 1])
        value = json.loads(self._data[start:end])
        if not isinstance(value, dict):  # pragma: no cover - verified before admission.
            raise TypeError("verified canonical record is not an object")
        return value

    @property
    def retained_index_bytes(self) -> int:
        return sys.getsizeof(self) + sys.getsizeof(self._spans)


@dataclass
class _ProjectCacheState:
    """Content-free coordination and metrics for one repository."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    users: int = 0
    waiters: int = 0
    active: bool = False
    refresh_in_flight: bool = False
    state: str = "idle"
    last_access_monotonic: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0
    verifications: int = 0
    replays: int = 0
    failures: int = 0
    background_refreshes: int = 0
    last_verified_serves: int = 0
    refresh_failures: int = 0
    retry_after_monotonic: float = 0.0
    last_verified_event_seq: int | None = None
    last_verified_tail_event_sha256: str = ""
    last_verified_source_log_sha256: str = ""


def _estimated_retained_record_bytes(records: Sequence[dict[str, Any]]) -> int:
    """Estimate the live Python object graph retained for verified records.

    Cache entries use a compact immutable JSON-line index, so canonical source
    bytes are counted once through ``source_log_bytes`` and this function counts
    only the retained index. The tuple fallback remains conservative for direct
    callers and compatibility tests.
    """

    if isinstance(records, _CanonicalRecordSequence):
        return records.retained_index_bytes

    def tree_size(value: Any) -> int:
        size = sys.getsizeof(value)
        if isinstance(value, dict):
            return size + sum(
                tree_size(key) + tree_size(child) for key, child in value.items()
            )
        if isinstance(value, (list, tuple)):
            return size + sum(tree_size(child) for child in value)
        return size

    return tree_size(records)


def _compact_cache_snapshot(
    canonical: CanonicalEventSnapshot,
) -> CanonicalEventSnapshot:
    if canonical.source_log_bytes and not canonical.source_bytes:
        raise ReadModelUnavailable(
            "verified canonical bytes are unavailable for compact cache admission"
        )
    return replace(
        canonical,
        records=_CanonicalRecordSequence(canonical.source_bytes),
    )


def _without_source_bytes(
    canonical: CanonicalEventSnapshot,
) -> CanonicalEventSnapshot:
    if not canonical.source_bytes:
        return canonical
    return replace(canonical, source_bytes=b"")


class VerifiedReadModelCache:
    """Bounded project-scoped coordinator for verified canonical snapshots.

    A cold open captures and verifies the full canonical event log before it is
    replayed.  A warm open may reuse that exact snapshot only while a retained
    descriptor and a fresh no-follow descriptor for the configured path have
    the same unchanged regular-file identity.  Unsupported descriptor
    capabilities disable the fast path.  Each repository has its own
    singleflight gate, so concurrent misses for one repository replay once
    without blocking verification for unrelated repositories.  Serialized
    entries still share one bounded process-level memory budget and are lazily
    evicted after their idle deadline.
    """

    def __init__(
        self,
        *,
        max_entries: int,
        max_serialized_bytes: int,
        max_idle_seconds: float = 300.0,
    ) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        if max_serialized_bytes < 1:
            raise ValueError("max_serialized_bytes must be at least 1")
        if max_idle_seconds <= 0:
            raise ValueError("max_idle_seconds must be greater than zero")
        self._max_entries = max_entries
        self._max_serialized_bytes = max_serialized_bytes
        self._max_idle_seconds = float(max_idle_seconds)
        self._entries: OrderedDict[tuple[str, str, str], _VerifiedCacheEntry] = OrderedDict()
        self._accounted_bytes = 0
        self._last_candidate_bytes = 0
        self._last_candidate_retained_record_bytes = 0
        self._last_candidate_admitted = False
        self._state_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._project_states: dict[str, _ProjectCacheState] = {}
        self._clear_epoch = 0
        self._cache_hits = 0
        self._cache_misses = 0
        self._verifications = 0
        self._replays = 0
        self._deserializations = 0
        self._invalidations = 0
        self._idle_evictions = 0
        self._capacity_evictions = 0
        self._admission_rejections = 0
        self._failures = 0
        self._background_refreshes = 0
        self._last_verified_serves = 0
        self._refresh_failures = 0
        self._wait_count = 0
        self._wait_milliseconds = 0.0

    def clear(self) -> None:
        """Clear retained coordinator state without racing an active replay."""

        with self._lifecycle_lock:
            with self._state_lock:
                states = list(self._project_states.values())
            for state in states:
                state.lock.acquire()
            try:
                with self._state_lock:
                    self._clear_epoch += 1
                    for entry in self._entries.values():
                        _close_descriptor(entry.source_descriptor)
                    self._entries.clear()
                    self._accounted_bytes = 0
                    self._last_candidate_bytes = 0
                    self._last_candidate_retained_record_bytes = 0
                    self._last_candidate_admitted = False
                    self._cache_hits = 0
                    self._cache_misses = 0
                    self._verifications = 0
                    self._replays = 0
                    self._deserializations = 0
                    self._invalidations = 0
                    self._idle_evictions = 0
                    self._capacity_evictions = 0
                    self._admission_rejections = 0
                    self._failures = 0
                    self._background_refreshes = 0
                    self._last_verified_serves = 0
                    self._refresh_failures = 0
                    self._wait_count = 0
                    self._wait_milliseconds = 0.0
                    self._project_states = {
                        key: state
                        for key, state in self._project_states.items()
                        if state.users
                    }
            finally:
                for state in reversed(states):
                    state.lock.release()

    def stats(self) -> dict[str, Any]:
        """Return bounded, content-free cache accounting for local diagnostics."""

        with self._state_lock:
            self._evict_idle_locked(time.monotonic())
            return {
                "entries": len(self._entries),
                "serialized_projection_bytes": sum(
                    len(entry.serialized) for entry in self._entries.values()
                ),
                "verified_source_log_bytes": sum(
                    entry.canonical.source_log_bytes for entry in self._entries.values()
                ),
                "retained_record_bytes": sum(
                    entry.retained_record_bytes for entry in self._entries.values()
                ),
                "accounted_bytes": self._accounted_bytes,
                "last_candidate_bytes": self._last_candidate_bytes,
                "last_candidate_retained_record_bytes": (
                    self._last_candidate_retained_record_bytes
                ),
                "last_candidate_admitted": self._last_candidate_admitted,
                "max_entries": self._max_entries,
                "byte_budget": self._max_serialized_bytes,
                "max_idle_seconds": self._max_idle_seconds,
                "project_states": len(self._project_states),
                "active_projects": sum(
                    int(state.active or state.refresh_in_flight)
                    for state in self._project_states.values()
                ),
                "waiting_requests": sum(
                    state.waiters for state in self._project_states.values()
                ),
                "cache_hits": self._cache_hits,
                "cache_misses": self._cache_misses,
                "verifications": self._verifications,
                "replays": self._replays,
                "deserializations": self._deserializations,
                "invalidations": self._invalidations,
                "idle_evictions": self._idle_evictions,
                "capacity_evictions": self._capacity_evictions,
                "admission_rejections": self._admission_rejections,
                "failures": self._failures,
                "background_refreshes": self._background_refreshes,
                "last_verified_serves": self._last_verified_serves,
                "refresh_failures": self._refresh_failures,
                "wait_count": self._wait_count,
                "wait_milliseconds": round(self._wait_milliseconds, 3),
            }

    def project_stats(self, config: AgentMeshConfig) -> dict[str, Any]:
        """Return content-free coordinator state for one configured repository."""

        project_root = str(config.project_root.resolve())
        with self._state_lock:
            state = self._project_states.get(project_root)
            cached = any(key[0] == project_root for key in self._entries)
            if state is None:
                return {
                    "schema": "agent-mesh.project-read-coordinator.v1",
                    "state": "idle",
                    "cached": cached,
                    "active": False,
                    "refresh_in_flight": False,
                    "waiters": 0,
                    "cache_hits": 0,
                    "cache_misses": 0,
                    "verifications": 0,
                    "replays": 0,
                    "failures": 0,
                    "background_refreshes": 0,
                    "last_verified_serves": 0,
                    "refresh_failures": 0,
                    "last_verified_event_seq": None,
                    "last_verified_tail_event_sha256": "",
                    "last_verified_source_log_sha256": "",
                }
            return {
                "schema": "agent-mesh.project-read-coordinator.v1",
                "state": state.state,
                "cached": cached,
                "active": state.active or state.refresh_in_flight,
                "refresh_in_flight": state.refresh_in_flight,
                "waiters": state.waiters,
                "cache_hits": state.cache_hits,
                "cache_misses": state.cache_misses,
                "verifications": state.verifications,
                "replays": state.replays,
                "failures": state.failures,
                "background_refreshes": state.background_refreshes,
                "last_verified_serves": state.last_verified_serves,
                "refresh_failures": state.refresh_failures,
                "last_verified_event_seq": state.last_verified_event_seq,
                "last_verified_tail_event_sha256": (
                    state.last_verified_tail_event_sha256
                ),
                "last_verified_source_log_sha256": (
                    state.last_verified_source_log_sha256
                ),
            }

    def evict_idle(self) -> int:
        """Lazily evict inactive entries whose idle deadline has elapsed."""

        with self._state_lock:
            before = self._idle_evictions
            self._evict_idle_locked(time.monotonic())
            return self._idle_evictions - before

    @contextmanager
    def open_responsive(
        self,
        config: AgentMeshConfig,
        *,
        max_bytes: int | None = None,
        max_events: int | None = None,
        deadline_monotonic: float | None = None,
        background_deadline_seconds: float = 30.0,
        failure_retry_seconds: float = 1.0,
        require_current: bool = False,
    ) -> Iterator[ReadModelSnapshot]:
        """Serve the last verified snapshot while one changed source refreshes.

        A cold project still opens synchronously because there is no verified
        fallback. Once a project has an admitted snapshot, a source-identity
        change starts one bounded background verification for that project and
        returns the immutable prior snapshot with explicit freshness. Callers
        that require the current revision fail fast after starting the same
        singleflight refresh.
        """

        if background_deadline_seconds <= 0:
            raise ValueError("background_deadline_seconds must be greater than zero")
        if failure_retry_seconds <= 0:
            raise ValueError("failure_retry_seconds must be greater than zero")
        project_root = str(config.project_root.resolve())
        key = self._cache_key(config)
        state, open_epoch = self._retain_project_state(project_root, waiting=False)
        released = False

        def release_request() -> None:
            nonlocal released
            if released:
                return
            released = True
            self._release_project_state(state)

        with self._state_lock:
            now = time.monotonic()
            self._evict_idle_locked(now, exclude_project=project_root)
            entry = self._entries.get(key)
            refresh_active = state.refresh_in_flight

        if entry is None or not _descriptor_fast_path_supported():
            release_request()
            with self.open(
                config,
                max_bytes=max_bytes,
                max_events=max_events,
                deadline_monotonic=deadline_monotonic,
            ) as snapshot:
                yield snapshot
            return

        if not refresh_active and _cached_source_is_current(
            config.events_path,
            entry,
            max_bytes=max_bytes,
            max_events=max_events,
            deadline_monotonic=deadline_monotonic,
        ):
            with self._state_lock:
                entry_replaced = self._entries.get(key) is not entry
                if not entry_replaced:
                    entry.last_access_monotonic = time.monotonic()
                    self._entries.move_to_end(key)
                    serialized = entry.serialized
                    canonical = entry.canonical
            if entry_replaced:
                release_request()
                with self.open(
                    config,
                    max_bytes=max_bytes,
                    max_events=max_events,
                    deadline_monotonic=deadline_monotonic,
                ) as snapshot:
                    yield snapshot
                return
            try:
                conn = _deserialize_read_model(serialized)
            except (sqlite3.Error, MemoryError):
                with self._state_lock:
                    if self._entries.get(key) is entry:
                        self._remove_locked(key)
                        self._invalidations += 1
                release_request()
                with self.open(
                    config,
                    max_bytes=max_bytes,
                    max_events=max_events,
                    deadline_monotonic=deadline_monotonic,
                ) as snapshot:
                    yield snapshot
                return
            with self._state_lock:
                self._cache_hits += 1
                self._deserializations += 1
                state.cache_hits += 1
            snapshot = ReadModelSnapshot(
                conn=conn,
                records=canonical.records,
                read_model="in_memory",
                projection_version=PROJECTION_VERSION,
                source_log_sha256=canonical.source_log_sha256,
                source_log_bytes=canonical.source_log_bytes,
                event_seq=canonical.event_seq,
                tail_event_sha256=canonical.tail_event_sha256,
                freshness="current",
            )
            try:
                yield snapshot
            finally:
                conn.close()
                release_request()
            return

        start_refresh = False
        freshness = "updating"
        with self._state_lock:
            current_entry = self._entries.get(key)
            entry_replaced = current_entry is not entry
            if not entry_replaced:
                now = time.monotonic()
                if not state.refresh_in_flight:
                    if now < state.retry_after_monotonic:
                        freshness = "last_verified"
                    else:
                        state.refresh_in_flight = True
                        state.state = "updating"
                        state.users += 1
                        state.background_refreshes += 1
                        self._background_refreshes += 1
                        start_refresh = True
                entry.last_access_monotonic = now
                self._entries.move_to_end(key)
                serialized = entry.serialized
                canonical = entry.canonical

        if entry_replaced:
            release_request()
            with self.open(
                config,
                max_bytes=max_bytes,
                max_events=max_events,
                deadline_monotonic=deadline_monotonic,
            ) as snapshot:
                yield snapshot
            return

        if start_refresh:
            try:
                threading.Thread(
                    target=self._refresh_in_background,
                    kwargs={
                        "config": config,
                        "key": key,
                        "state": state,
                        "expected_entry": entry,
                        "open_epoch": open_epoch,
                        "max_bytes": max_bytes,
                        "max_events": max_events,
                        "deadline_seconds": background_deadline_seconds,
                        "failure_retry_seconds": failure_retry_seconds,
                    },
                    name="agent-mesh-read-model-refresh",
                    daemon=True,
                ).start()
            except RuntimeError:
                with self._state_lock:
                    state.refresh_in_flight = False
                    state.state = "unavailable"
                    state.users -= 1
                    state.failures += 1
                    state.refresh_failures += 1
                    state.retry_after_monotonic = (
                        time.monotonic() + failure_retry_seconds
                    )
                    self._failures += 1
                    self._refresh_failures += 1
                freshness = "last_verified"

        if require_current:
            release_request()
            raise ReadModelUnavailable(
                "repository verification is in progress; retry the current-revision read"
            )

        try:
            conn = _deserialize_read_model(serialized)
        except (sqlite3.Error, MemoryError):
            with self._state_lock:
                if self._entries.get(key) is entry:
                    self._remove_locked(key)
                    self._invalidations += 1
            release_request()
            with self.open(
                config,
                max_bytes=max_bytes,
                max_events=max_events,
                deadline_monotonic=deadline_monotonic,
            ) as snapshot:
                yield snapshot
            return

        with self._state_lock:
            self._deserializations += 1
            state.last_verified_serves += 1
            self._last_verified_serves += 1
        snapshot = ReadModelSnapshot(
            conn=conn,
            records=canonical.records,
            read_model="in_memory",
            projection_version=PROJECTION_VERSION,
            source_log_sha256=canonical.source_log_sha256,
            source_log_bytes=canonical.source_log_bytes,
            event_seq=canonical.event_seq,
            tail_event_sha256=canonical.tail_event_sha256,
            freshness=freshness,
        )
        try:
            yield snapshot
        finally:
            conn.close()
            release_request()

    @contextmanager
    def open(
        self,
        config: AgentMeshConfig,
        *,
        max_bytes: int | None = None,
        max_events: int | None = None,
        deadline_monotonic: float | None = None,
    ) -> Iterator[ReadModelSnapshot]:
        project_root = str(config.project_root.resolve())
        state, open_epoch = self._retain_project_state(project_root)
        wait_started = time.monotonic()
        if deadline_monotonic is None:
            acquired = state.lock.acquire()
        else:
            remaining = deadline_monotonic - wait_started
            acquired = remaining > 0 and state.lock.acquire(timeout=remaining)
        wait_milliseconds = max(0.0, (time.monotonic() - wait_started) * 1000)
        if not acquired:
            with self._state_lock:
                state.users -= 1
                state.waiters -= 1
                self._wait_count += 1
                self._wait_milliseconds += wait_milliseconds
            raise ReadModelUnavailable("read-model cache wait exceeded its time budget")
        conn: sqlite3.Connection | None = None
        canonical: CanonicalEventSnapshot | None = None
        succeeded = False
        try:
            with self._state_lock:
                state.waiters -= 1
                state.active = True
                state.state = "checking"
                self._wait_count += int(wait_milliseconds >= 0.5)
                self._wait_milliseconds += wait_milliseconds
            key = self._cache_key(config)
            now = time.monotonic()
            with self._state_lock:
                self._evict_idle_locked(now, exclude_project=project_root)
                entry = self._entries.get(key)
                if entry is not None and self._entry_is_idle(entry, now):
                    self._remove_locked(key)
                    self._idle_evictions += 1
                    entry = None
            if entry is not None and _cached_source_is_current(
                config.events_path,
                entry,
                max_bytes=max_bytes,
                max_events=max_events,
                deadline_monotonic=deadline_monotonic,
            ):
                try:
                    conn = _deserialize_read_model(entry.serialized)
                except (sqlite3.Error, MemoryError):
                    with self._state_lock:
                        self._remove_locked(key)
                        self._invalidations += 1
                else:
                    canonical = entry.canonical
                    with self._state_lock:
                        entry.last_access_monotonic = time.monotonic()
                        self._entries.move_to_end(key)
                        self._cache_hits += 1
                        self._deserializations += 1
                        state.cache_hits += 1
            elif entry is not None:
                with self._state_lock:
                    self._remove_locked(key)
                    self._invalidations += 1
            if conn is None:
                with self._state_lock:
                    self._cache_misses += 1
                    state.cache_misses += 1
                    state.state = "verifying"
                canonical = capture_event_snapshot(
                    config,
                    max_bytes=max_bytes,
                    max_events=max_events,
                    deadline_monotonic=deadline_monotonic,
                    retain_source_bytes=True,
                )
                with self._state_lock:
                    self._verifications += 1
                    state.verifications += 1
                    state.state = "replaying"
                conn = _replay_in_memory(
                    config,
                    canonical.records,
                    source_sha=canonical.source_log_sha256,
                    deadline_monotonic=deadline_monotonic,
                )
                with self._state_lock:
                    self._replays += 1
                    state.replays += 1
                serialized = None
                try:
                    page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
                    page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
                    if page_count * page_size <= self._max_serialized_bytes:
                        serialized = conn.serialize()
                except (sqlite3.Error, MemoryError, NotImplementedError, TypeError, ValueError):
                    pass
                if serialized is not None:
                    retained_descriptor = _retain_verified_source(
                        config.events_path,
                        canonical.source_identity,
                    )
                    if retained_descriptor is not None:
                        cached_canonical = _compact_cache_snapshot(canonical)
                        self._store(
                            key,
                            _VerifiedCacheEntry(
                                canonical=cached_canonical,
                                serialized=serialized,
                                source_descriptor=retained_descriptor,
                                retained_record_bytes=_estimated_retained_record_bytes(
                                    cached_canonical.records
                                ),
                                last_access_monotonic=time.monotonic(),
                            ),
                            open_epoch=open_epoch,
                        )
                canonical = _without_source_bytes(canonical)
            if _deadline_expired(deadline_monotonic):
                raise ReadModelUnavailable("read-model cache open exceeded its time budget")
            assert conn is not None
            assert canonical is not None
            with self._state_lock:
                state.state = "ready"
                state.last_verified_event_seq = canonical.event_seq
                state.last_verified_tail_event_sha256 = canonical.tail_event_sha256
                state.last_verified_source_log_sha256 = canonical.source_log_sha256
            succeeded = True
        except Exception:
            if conn is not None:
                conn.close()
            with self._state_lock:
                self._failures += 1
                state.failures += 1
                state.state = "unavailable"
            raise
        finally:
            with self._state_lock:
                state.active = False
                state.users -= 1
                state.last_access_monotonic = time.monotonic()
                if succeeded:
                    state.state = "ready"
            state.lock.release()

        assert conn is not None
        assert canonical is not None
        snapshot = ReadModelSnapshot(
            conn=conn,
            records=canonical.records,
            read_model="in_memory",
            projection_version=PROJECTION_VERSION,
            source_log_sha256=canonical.source_log_sha256,
            source_log_bytes=canonical.source_log_bytes,
            event_seq=canonical.event_seq,
            tail_event_sha256=canonical.tail_event_sha256,
        )
        try:
            yield snapshot
        finally:
            conn.close()

    def _cache_key(self, config: AgentMeshConfig) -> tuple[str, str, str]:
        project_root = str(config.project_root.resolve())
        config_sha = hashlib.sha256(repr(config).encode("utf-8")).hexdigest()
        return (project_root, config_sha, PROJECTION_VERSION)

    def _release_project_state(self, state: _ProjectCacheState) -> None:
        with self._state_lock:
            state.users -= 1
            state.last_access_monotonic = time.monotonic()

    def _refresh_in_background(
        self,
        *,
        config: AgentMeshConfig,
        key: tuple[str, str, str],
        state: _ProjectCacheState,
        expected_entry: _VerifiedCacheEntry,
        open_epoch: int,
        max_bytes: int | None,
        max_events: int | None,
        deadline_seconds: float,
        failure_retry_seconds: float,
    ) -> None:
        """Replace one stale entry without removing its verified fallback early."""

        conn: sqlite3.Connection | None = None
        succeeded = False
        admission_lock_acquired = False
        try:
            with self._state_lock:
                current_entry = self._entries.get(key)
                if open_epoch != self._clear_epoch:
                    state.state = "idle"
                    return
                if current_entry is not expected_entry:
                    state.state = "ready" if current_entry is not None else "idle"
                    succeeded = current_entry is not None
                    return
                self._cache_misses += 1
                state.cache_misses += 1
                state.state = "updating"
            deadline_monotonic = time.monotonic() + deadline_seconds
            canonical = capture_event_snapshot(
                config,
                max_bytes=max_bytes,
                max_events=max_events,
                deadline_monotonic=deadline_monotonic,
                retain_source_bytes=True,
            )
            with self._state_lock:
                self._verifications += 1
                state.verifications += 1
            conn = _replay_in_memory(
                config,
                canonical.records,
                source_sha=canonical.source_log_sha256,
                deadline_monotonic=deadline_monotonic,
            )
            with self._state_lock:
                self._replays += 1
                state.replays += 1
            serialized = None
            try:
                page_count = int(conn.execute("PRAGMA page_count").fetchone()[0])
                page_size = int(conn.execute("PRAGMA page_size").fetchone()[0])
                if page_count * page_size <= self._max_serialized_bytes:
                    serialized = conn.serialize()
            except (
                sqlite3.Error,
                MemoryError,
                NotImplementedError,
                TypeError,
                ValueError,
            ):
                pass
            if serialized is None:
                raise ReadModelUnavailable(
                    "background read-model refresh could not serialize a bounded projection"
                )
            if _deadline_expired(deadline_monotonic):
                raise ReadModelUnavailable(
                    "background read-model refresh exceeded its time budget"
                )
            remaining = deadline_monotonic - time.monotonic()
            admission_lock_acquired = remaining > 0 and state.lock.acquire(
                timeout=remaining
            )
            if not admission_lock_acquired:
                raise ReadModelUnavailable(
                    "background read-model refresh admission exceeded its time budget"
                )
            with self._state_lock:
                current_entry = self._entries.get(key)
                if open_epoch != self._clear_epoch:
                    state.state = "idle"
                    return
                if current_entry is not expected_entry:
                    state.state = "ready" if current_entry is not None else "idle"
                    succeeded = current_entry is not None
                    return
            retained_descriptor = _retain_verified_source(
                config.events_path,
                canonical.source_identity,
            )
            if retained_descriptor is None:
                raise ReadModelUnavailable(
                    "background read-model refresh could not retain the verified source"
                )
            cached_canonical = _compact_cache_snapshot(canonical)
            admitted = self._store(
                key,
                _VerifiedCacheEntry(
                    canonical=cached_canonical,
                    serialized=serialized,
                    source_descriptor=retained_descriptor,
                    retained_record_bytes=_estimated_retained_record_bytes(
                        cached_canonical.records
                    ),
                    last_access_monotonic=time.monotonic(),
                ),
                open_epoch=open_epoch,
                preserve_existing_on_rejection=True,
            )
            if not admitted:
                raise ReadModelUnavailable(
                    "background read-model refresh exceeded the coordinator cache budget"
                )
            with self._state_lock:
                state.state = "ready"
                state.retry_after_monotonic = 0.0
                state.last_verified_event_seq = canonical.event_seq
                state.last_verified_tail_event_sha256 = canonical.tail_event_sha256
                state.last_verified_source_log_sha256 = canonical.source_log_sha256
            succeeded = True
        except Exception:
            with self._state_lock:
                self._failures += 1
                self._refresh_failures += 1
                state.failures += 1
                state.refresh_failures += 1
                state.state = "unavailable"
                state.retry_after_monotonic = (
                    time.monotonic() + failure_retry_seconds
                )
        finally:
            if conn is not None:
                conn.close()
            with self._state_lock:
                state.refresh_in_flight = False
                state.users -= 1
                state.last_access_monotonic = time.monotonic()
                if succeeded:
                    state.state = "ready"
            if admission_lock_acquired:
                state.lock.release()

    def _retain_project_state(
        self,
        project_root: str,
        *,
        waiting: bool = True,
    ) -> tuple[_ProjectCacheState, int]:
        with self._lifecycle_lock:
            with self._state_lock:
                state = self._project_states.get(project_root)
                if state is None:
                    state = _ProjectCacheState(last_access_monotonic=time.monotonic())
                    self._project_states[project_root] = state
                state.users += 1
                state.waiters += int(waiting)
                return state, self._clear_epoch

    def _entry_is_idle(self, entry: _VerifiedCacheEntry, now: float) -> bool:
        return now - entry.last_access_monotonic >= self._max_idle_seconds

    def _evict_idle_locked(
        self,
        now: float,
        *,
        exclude_project: str | None = None,
    ) -> None:
        for key, entry in tuple(self._entries.items()):
            project_root = key[0]
            state = self._project_states.get(project_root)
            if (
                project_root != exclude_project
                and (state is None or state.users == 0)
                and self._entry_is_idle(entry, now)
            ):
                self._remove_locked(key)
                self._idle_evictions += 1
        self._prune_project_states_locked(now)

    def _prune_project_states_locked(self, now: float) -> None:
        cached_projects = {key[0] for key in self._entries}
        removable = [
            (project_root, state)
            for project_root, state in self._project_states.items()
            if state.users == 0
            and project_root not in cached_projects
            and now - state.last_access_monotonic >= self._max_idle_seconds
        ]
        for project_root, _state in removable:
            self._project_states.pop(project_root, None)

    def _remove_locked(self, key: tuple[str, str, str]) -> None:
        removed = self._entries.pop(key, None)
        if removed is not None:
            self._accounted_bytes -= removed.weight
            _close_descriptor(removed.source_descriptor)

    def _store(
        self,
        key: tuple[str, str, str],
        entry: _VerifiedCacheEntry,
        *,
        open_epoch: int,
        preserve_existing_on_rejection: bool = False,
    ) -> bool:
        with self._state_lock:
            self._last_candidate_bytes = entry.weight
            self._last_candidate_retained_record_bytes = entry.retained_record_bytes
            self._last_candidate_admitted = False

            def reject() -> bool:
                if not preserve_existing_on_rejection:
                    self._remove_stale_project_entries_locked(key)
                    self._remove_locked(key)
                self._admission_rejections += 1
                _close_descriptor(entry.source_descriptor)
                return False

            if open_epoch != self._clear_epoch or entry.weight > self._max_serialized_bytes:
                return reject()

            replacement_keys = {
                candidate
                for candidate in self._entries
                if candidate == key or candidate[0] == key[0]
            }
            projected_entries = len(self._entries) - len(replacement_keys)
            projected_bytes = self._accounted_bytes - sum(
                self._entries[candidate].weight for candidate in replacement_keys
            )
            victim_keys: list[tuple[str, str, str]] = []
            while (
                projected_entries + 1 > self._max_entries
                or projected_bytes + entry.weight > self._max_serialized_bytes
            ):
                victim_key = next(
                    (
                        candidate
                        for candidate in self._entries
                        if candidate not in replacement_keys
                        and candidate not in victim_keys
                        if self._project_states.get(candidate[0]) is None
                        or self._project_states[candidate[0]].users == 0
                    ),
                    None,
                )
                if victim_key is None:
                    return reject()
                victim_keys.append(victim_key)
                projected_entries -= 1
                projected_bytes -= self._entries[victim_key].weight

            self._remove_stale_project_entries_locked(key)
            self._remove_locked(key)
            for victim_key in victim_keys:
                self._remove_locked(victim_key)
                self._capacity_evictions += 1
            self._entries[key] = entry
            self._accounted_bytes += entry.weight
            self._last_candidate_admitted = True
            return True

    def _remove_stale_project_entries_locked(
        self, key: tuple[str, str, str]
    ) -> None:
        project_root = key[0]
        for stale_key in tuple(self._entries):
            if stale_key[0] == project_root and stale_key != key:
                self._remove_locked(stale_key)
                self._invalidations += 1


def _deserialize_read_model(serialized: bytes) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        conn.deserialize(serialized)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        return conn
    except Exception:
        conn.close()
        raise


def _deadline_expired(deadline_monotonic: float | None) -> bool:
    return deadline_monotonic is not None and time.monotonic() >= deadline_monotonic


def _source_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        int(value.st_dev),
        int(value.st_ino),
        int(value.st_mode),
        int(value.st_size),
        int(value.st_mtime_ns),
        int(value.st_ctime_ns),
    )


def _descriptor_fast_path_supported() -> bool:
    return all(
        (
            hasattr(os, "O_NOFOLLOW"),
            hasattr(os, "O_CLOEXEC"),
            hasattr(os, "O_DIRECTORY"),
            os.open in getattr(os, "supports_dir_fd", ()),
        )
    )


def _close_descriptor(descriptor: int) -> None:
    try:
        os.close(descriptor)
    except OSError:
        pass


def _retain_verified_source(
    path: Path,
    expected_identity: tuple[int, int, int, int, int, int],
) -> int | None:
    """Retain the exact verified regular file, or disable reuse for this capture."""

    if not _descriptor_fast_path_supported():
        return None
    parent_descriptor: int | None = None
    descriptor: int | None = None
    try:
        parent_descriptor = os.open(
            path.parent,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_descriptor,
        )
        current = os.fstat(descriptor)
        if not stat.S_ISREG(current.st_mode) or _source_identity(current) != expected_identity:
            _close_descriptor(descriptor)
            return None
        return descriptor
    except (AttributeError, OSError):
        if descriptor is not None:
            _close_descriptor(descriptor)
        return None
    finally:
        if parent_descriptor is not None:
            _close_descriptor(parent_descriptor)


def _cached_source_is_current(
    path: Path,
    entry: _VerifiedCacheEntry,
    *,
    max_bytes: int | None,
    max_events: int | None,
    deadline_monotonic: float | None,
) -> bool:
    """Check a warm entry without trusting pathname metadata or cached bytes."""

    canonical = entry.canonical
    if max_bytes is not None and canonical.source_log_bytes > max_bytes:
        return False
    if max_events is not None and len(canonical.records) > max_events:
        return False
    if _deadline_expired(deadline_monotonic) or not _descriptor_fast_path_supported():
        return False
    fresh_descriptor = _retain_verified_source(path, canonical.source_identity)
    if fresh_descriptor is None:
        return False
    try:
        retained_before = os.fstat(entry.source_descriptor)
        retained_after = os.fstat(entry.source_descriptor)
    except OSError:
        return False
    finally:
        _close_descriptor(fresh_descriptor)
    return (
        stat.S_ISREG(retained_before.st_mode)
        and _source_identity(retained_before) == canonical.source_identity
        and _source_identity(retained_after) == canonical.source_identity
        and not _deadline_expired(deadline_monotonic)
    )


def _stable_bytes(
    path: Path,
    *,
    attempts: int = 3,
    max_bytes: int | None = None,
    deadline_monotonic: float | None = None,
) -> bytes:
    """Capture bytes only when the source identity is unchanged around the read."""

    data, _ = _stable_bytes_with_identity(
        path,
        attempts=attempts,
        max_bytes=max_bytes,
        deadline_monotonic=deadline_monotonic,
    )
    return data


def _stable_bytes_with_identity(
    path: Path,
    *,
    attempts: int = 3,
    max_bytes: int | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[bytes, tuple[int, int, int, int, int, int]]:
    """Capture bytes and the stable regular-file identity that produced them."""

    for _ in range(attempts):
        if _deadline_expired(deadline_monotonic):
            raise ReadModelUnavailable("canonical snapshot exceeded its time budget")
        descriptor: int | None = None
        try:
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(path, flags)
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise ReadModelUnavailable("canonical event log is not a regular file")
            if max_bytes is not None and before.st_size > max_bytes:
                raise ReadModelUnavailable(
                    f"canonical event log exceeds the {max_bytes}-byte read budget"
                )
            chunks: list[bytes] = []
            captured_bytes = 0
            while True:
                if _deadline_expired(deadline_monotonic):
                    raise ReadModelUnavailable("canonical snapshot exceeded its time budget")
                read_size = _SNAPSHOT_READ_CHUNK_BYTES
                if max_bytes is not None:
                    read_size = min(read_size, max_bytes - captured_bytes + 1)
                chunk = os.read(descriptor, read_size)
                if not chunk:
                    break
                chunks.append(chunk)
                captured_bytes += len(chunk)
                if max_bytes is not None and captured_bytes > max_bytes:
                    raise ReadModelUnavailable(
                        f"canonical event log exceeds the {max_bytes}-byte read budget"
                    )
                if _deadline_expired(deadline_monotonic):
                    raise ReadModelUnavailable("canonical snapshot exceeded its time budget")
            data = b"".join(chunks)
            after = os.fstat(descriptor)
            current = path.stat()
        except ReadModelUnavailable:
            raise
        except OSError as exc:
            raise ReadModelUnavailable(f"cannot read canonical event log: {exc}") from exc
        finally:
            if descriptor is not None:
                _close_descriptor(descriptor)
        if _deadline_expired(deadline_monotonic):
            raise ReadModelUnavailable("canonical snapshot exceeded its time budget")
        before_identity = _source_identity(before)
        after_identity = _source_identity(after)
        current_identity = _source_identity(current)
        if (
            before_identity == after_identity == current_identity
            and len(data) == before.st_size
        ):
            return data, before_identity
    raise ReadModelUnavailable("canonical event log changed during bounded snapshot capture")


def _records_from_snapshot(
    data: bytes,
    *,
    max_events: int | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[dict[str, Any], ...]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(data.splitlines(), start=1):
        if _deadline_expired(deadline_monotonic):
            raise ReadModelUnavailable("canonical snapshot parsing exceeded its time budget")
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReadModelUnavailable(
                f"canonical event log line {line_number} is not valid JSON"
            ) from exc
        if not isinstance(value, dict):
            raise ReadModelUnavailable(f"canonical event log line {line_number} is not an object")
        require_supported_mail_schema(value)
        records.append(value)
        if max_events is not None and len(records) > max_events:
            raise ReadModelUnavailable(
                f"canonical event log exceeds the {max_events}-event replay budget"
            )
    return tuple(records)


def _replay_in_memory(
    config: AgentMeshConfig,
    records: Sequence[dict[str, Any]],
    *,
    source_sha: str,
    deadline_monotonic: float | None = None,
) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        initialize_schema(conn)
        for record in records:
            if _deadline_expired(deadline_monotonic):
                raise ReadModelUnavailable("read-model replay exceeded its time budget")
            apply_record(
                record,
                config,
                conn=conn,
                require_next=True,
                manage_transaction=False,
            )
        if _deadline_expired(deadline_monotonic):
            raise ReadModelUnavailable("read-model replay exceeded its time budget")
        with conn:
            set_meta(conn, "events_jsonl_sha", source_sha)
            set_meta(conn, "projection_version", PROJECTION_VERSION)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        return conn
    except ReadModelUnavailable:
        conn.close()
        raise
    except Exception as exc:
        conn.close()
        raise ReadModelUnavailable(f"cannot replay verified read model: {exc}") from exc


def capture_event_snapshot(
    config: AgentMeshConfig,
    *,
    max_bytes: int | None = None,
    max_events: int | None = None,
    deadline_monotonic: float | None = None,
    retain_source_bytes: bool = False,
) -> CanonicalEventSnapshot:
    """Capture canonical bytes once and fail closed unless their hash chain verifies."""

    data, source_identity = _stable_bytes_with_identity(
        config.events_path,
        max_bytes=max_bytes,
        deadline_monotonic=deadline_monotonic,
    )
    chain = verify_chain_bytes(data)
    if _deadline_expired(deadline_monotonic):
        raise ReadModelUnavailable("canonical verification exceeded its time budget")
    if not chain.ok:
        raise ReadModelUnavailable(f"canonical event chain is invalid: {chain.error}")
    records = _records_from_snapshot(
        data,
        max_events=max_events,
        deadline_monotonic=deadline_monotonic,
    )
    source_sha = hashlib.sha256(data).hexdigest()
    try:
        event_seq = int(records[-1]["event_seq"]) if records else 0
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ReadModelUnavailable("canonical event log has an invalid final event_seq") from exc
    if records:
        previous_newline = data.rfind(b"\n", 0, len(data) - 1)
        tail_event_sha256 = hash_event_line(data[previous_newline + 1 :])
    else:
        tail_event_sha256 = SENTINEL_PREV_HASH
    return CanonicalEventSnapshot(
        records=records,
        source_log_sha256=source_sha,
        source_log_bytes=len(data),
        event_seq=event_seq,
        tail_event_sha256=tail_event_sha256,
        source_identity=source_identity,
        source_bytes=data if retain_source_bytes else b"",
    )


def latest_read_model_match(
    config: AgentMeshConfig,
    canonical: CanonicalEventSnapshot | ReadModelSnapshot,
    *,
    predicate: Callable[[sqlite3.Connection, dict[str, Any]], bool],
    capture: Callable[[sqlite3.Connection, dict[str, Any]], Any],
    max_events: int,
    max_source_bytes: int,
    deadline_monotonic: float,
) -> tuple[int, Any] | None:
    """Capture the latest matching state in one bounded verified-snapshot replay."""

    if len(canonical.records) > max_events:
        raise ReadModelUnavailable(
            f"historical comparison exceeds the {max_events}-event replay budget"
        )
    if canonical.source_log_bytes > max_source_bytes:
        raise ReadModelUnavailable(
            f"historical comparison exceeds the {max_source_bytes}-byte replay budget"
        )
    if _deadline_expired(deadline_monotonic):
        raise ReadModelUnavailable("historical comparison exceeded its time budget")

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    latest: tuple[int, Any] | None = None
    try:
        initialize_schema(conn)
        for record in canonical.records:
            if _deadline_expired(deadline_monotonic):
                raise ReadModelUnavailable("historical comparison exceeded its time budget")
            apply_record(record, config, conn=conn, require_next=True)
            if predicate(conn, record):
                try:
                    event_seq = int(record["event_seq"])
                except (KeyError, TypeError, ValueError, OverflowError) as exc:
                    raise ReadModelUnavailable(
                        "matching canonical event has an invalid event_seq"
                    ) from exc
                latest = (event_seq, capture(conn, record))
            if _deadline_expired(deadline_monotonic):
                raise ReadModelUnavailable("historical comparison exceeded its time budget")
        return latest
    except ReadModelUnavailable:
        raise
    except Exception as exc:
        raise ReadModelUnavailable(f"cannot inspect verified historical state: {exc}") from exc
    finally:
        conn.close()


@contextmanager
def open_read_model(
    config: AgentMeshConfig,
    *,
    max_bytes: int | None = None,
    max_events: int | None = None,
    deadline_monotonic: float | None = None,
) -> Iterator[ReadModelSnapshot]:
    """Yield an exact in-memory replay of one verified canonical snapshot.

    The on-disk projection is intentionally ignored. It is WAL-backed and may be
    rebuilt concurrently, so treating it as immutable would disable SQLite's
    locking and change detection without satisfying the immutability contract.
    """

    canonical = capture_event_snapshot(
        config,
        max_bytes=max_bytes,
        max_events=max_events,
        deadline_monotonic=deadline_monotonic,
    )
    conn = _replay_in_memory(
        config,
        canonical.records,
        source_sha=canonical.source_log_sha256,
        deadline_monotonic=deadline_monotonic,
    )
    snapshot = ReadModelSnapshot(
        conn=conn,
        records=canonical.records,
        read_model="in_memory",
        projection_version=PROJECTION_VERSION,
        source_log_sha256=canonical.source_log_sha256,
        source_log_bytes=canonical.source_log_bytes,
        event_seq=canonical.event_seq,
        tail_event_sha256=canonical.tail_event_sha256,
    )
    try:
        yield snapshot
    finally:
        conn.close()
