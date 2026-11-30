"""OFFLINE PROPOSAL, not a Workbench route or live evidence.

Caller preconditions: independently authenticate the exact registered store and
human; resolve non-migrating authority; verify a single current complete source
prefix and matching read model. Supply a dedicated sqlite3 connection, already
in a query-only read transaction, without progress callbacks. The caller owns
snapshot/connection lifetime and all upstream opens. Boundary is a declaration,
NOT a capability or an independent proof of those upstream facts.

This primitive opens no storage, registry, review-boundary or network surface.
The real projector/filter/ranker supplies the default population. SQLite VM,
SQLite cell/row length, fetched rows, source bytes and canonical record count
are capped. This is deterministic work limiting, not a wall-clock SLA, and it
does not bound caller's prior snapshot acquisition. No route integration,
registry/lease side effects, snapshot verification or live deployment is tested.
"""
from dataclasses import dataclass
import json
import re
import sqlite3

from agent_mesh.core.attention import (
    filter_attention_items, order_attention_items, project_attention_items,
)
from agent_mesh.core.request_lifecycle import parse_utc

SCHEMA = 'agent-mesh.offline-attention-counts.v1'
MAX_OUTPUT_BYTES = 4096


@dataclass(frozen=True)
class Boundary:
    store_id: str
    recipient: str
    event_seq: int
    source_log_sha256: str
    as_of_utc: str
    authority: str
    freshness: str
    coverage_complete: bool


@dataclass(frozen=True)
class Budget:
    max_vm_steps: int = 200000
    max_rows: int = 2000
    max_source_bytes: int = 2 * 1024 * 1024
    max_cell_bytes: int = 256 * 1024
    max_records: int = 1000


class Exhausted(ValueError):
    pass


def _encode(value):
    wire = json.dumps(value, ensure_ascii=False, separators=(',', ':'),
                      allow_nan=False).encode('utf-8')
    if len(wire) > MAX_OUTPUT_BYTES:
        return _failure('incomplete')
    return wire


def _failure(status):
    value = {'schema': SCHEMA, 'status': status}
    if status != 'denied':
        value['counts'] = dict(page_count=None, total=None, omitted=None)
    return json.dumps(value, separators=(',', ':')).encode('utf-8')


class _Reads:
    def __init__(self, conn, budget):
        self.conn, self.budget = conn, budget
        self.rows = 0
        self.bytes = 0

    def charge(self, value):
        # Source values are SQLite primitives or already-validated canonical JSON.
        stack = [(value, 0)]
        nodes = 0
        while stack:
            item, depth = stack.pop()
            nodes += 1
            if depth > 32 or nodes > self.budget.max_source_bytes:
                raise Exhausted()
            if type(item) is str:
                if len(item) > self.budget.max_source_bytes - self.bytes:
                    raise Exhausted()
                self.bytes += len(item.encode('utf-8'))
            elif item is None or type(item) in (int, float, bool):
                self.bytes += 8
            elif type(item) in (tuple, list, dict):
                children = item.items() if type(item) is dict else item
                # Do not expand a huge preexisting container before checking it.
                if len(item) > self.budget.max_source_bytes - self.bytes:
                    raise Exhausted()
                stack.extend((child, depth + 1) for child in children)
                self.bytes += len(item)
            else:
                raise Exhausted()
            if self.bytes > self.budget.max_source_bytes:
                raise Exhausted()

    def execute(self, sql, parameters=()):
        cursor = self.conn.execute(sql, parameters)
        return _Cursor(cursor, self)


class _Cursor:
    def __init__(self, cursor, reads):
        self.cursor, self.reads = cursor, reads

    def fetchone(self):
        row = self.cursor.fetchone()
        if row is not None:
            self.reads.rows += 1
            if self.reads.rows > self.reads.budget.max_rows:
                raise Exhausted()
            self.reads.charge(tuple(row))
        return row

    def fetchall(self):
        rows = []
        while True:
            row = self.fetchone()
            if row is None:
                return rows
            rows.append(row)


def produce(conn, *, boundary, records, approval_identities, budget=Budget()):
    """Return bounded serialized bytes at a caller-qualified projected boundary.

    Denied/ambiguous/excluded/revoked scope has no count fields. Stale, incomplete,
    invalid and exhausted results withhold all three counts. No raw exception or
    projected item content is serialized. Settings are restored, transaction kept.
    """
    if boundary.authority != 'qualified':
        return _failure('denied')
    if boundary.freshness != 'current':
        return _failure('stale')
    if boundary.coverage_complete is not True:
        return _failure('incomplete')
    old_length = None
    progress_installed = False
    try:
        for field in (boundary.store_id, boundary.recipient):
            if type(field) is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,128}', field) is None:
                raise ValueError()
        if (type(boundary.event_seq) is not int or not 0 <= boundary.event_seq < 2**63
            or type(boundary.source_log_sha256) is not str
            or re.fullmatch(r'[a-f0-9]{64}', boundary.source_log_sha256) is None
            or type(boundary.as_of_utc) is not str or len(boundary.as_of_utc) > 32):
            raise ValueError()
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'
                        r'(?:\.\d{1,6})?(?:Z|\+00:00)', boundary.as_of_utc) is None:
            raise ValueError()
        as_of_utc = parse_utc(boundary.as_of_utc).isoformat()
        if type(records) not in (tuple, list) or len(records) > budget.max_records:
            raise Exhausted()
        if type(approval_identities) not in (tuple, list) or len(approval_identities) > 128:
            raise Exhausted()
        for value in vars(budget).values():
            if type(value) is not int or value < 0:
                raise ValueError()
        if not conn.in_transaction or conn.execute('PRAGMA query_only').fetchone()[0] != 1:
            raise ValueError()
        reads = _Reads(conn, budget)
        reads.charge(records)
        reads.charge(approval_identities)
        old_length = conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH)
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, min(old_length, budget.max_cell_bytes))
        remaining = budget.max_vm_steps

        def progress():
            nonlocal remaining
            remaining -= 1
            return int(remaining < 0)

        conn.set_progress_handler(progress, 1)
        progress_installed = True
        projected = project_attention_items(
            reads, recipient=boundary.recipient, approval_identities=approval_identities,
            project={'id': boundary.store_id, 'store_id': boundary.store_id},
            records=records, now_utc=as_of_utc)
        selected = filter_attention_items(projected['items'])
        ranked = order_attention_items(selected, 'ranked')
        total = len(ranked)
        page = min(total, 6)
        return _encode(dict(schema=SCHEMA, scope='this', population='default_ranked',
            page_size=6, status='complete' if total <= 6 else 'bounded',
            revision=dict(store_id=boundary.store_id, recipient=boundary.recipient,
                          event_seq=boundary.event_seq,
                          source_log_sha256=boundary.source_log_sha256,
                          as_of_utc=as_of_utc),
            counts=dict(page_count=page, total=total, omitted=total-page)))
    except Exception:
        return _failure('incomplete')
    finally:
        if progress_installed:
            conn.set_progress_handler(None, 0)
        if old_length is not None:
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, old_length)
