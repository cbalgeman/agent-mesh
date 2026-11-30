"""Read-only direct Human Action queue activity from one verified snapshot.

This is write activity, not a review/sweep receipt or external-evidence freshness.
The caller supplies the already-verified canonical record prefix and its projection;
this module never opens an event log or performs an independent refresh.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Iterable, Mapping

from agent_mesh.core.request_lifecycle import parse_utc


QUEUE_MUTATIONS = frozenset(
    {
        "human_action_created",
        "human_action_curated",
        "human_action_revised",
        "human_action_withdrawn",
        "human_action_responded",
        "human_action_resolved",
        "human_action_reopened",
        "human_action_human_pin_released",
    }
)


def project_human_action_queue_activity(
    conn: Any,
    *,
    recipient: str,
    records: Iterable[Mapping[str, Any]],
    as_of_event_seq: int,
    store_id: str,
    source_log_sha256: str,
    now_utc: str | None = None,
    complete: bool = True,
) -> dict[str, Any]:
    """Describe only this recipient's direct asks at the supplied source prefix.

    All eight row-changing lifecycle kinds count as queue writes, including
    terminal writes; configuration changes do not. A revision moving an action
    between recipients changes both queues. Explicit ``None`` means unknown
    when the snapshot is incomplete, or no recorded write/oldest row when it is
    complete. In a complete snapshot, zero pending rows is a real zero.
    """

    if not recipient or not recipient.strip():
        raise ValueError("queue activity requires an exact recipient")
    if as_of_event_seq < 0 or not store_id or not source_log_sha256:
        raise ValueError("queue activity requires a verified store and source prefix")
    result: dict[str, Any] = {
        "last_queue_write_utc": None,
        "last_queue_write_kind": None,
        "pending_direct_asks": None,
        "a1_direct_asks": None,
        "oldest_pending_created_utc": None,
        "oldest_pending_age_seconds": None,
        "as_of_event_seq": as_of_event_seq,
        "store_id": store_id,
        "source_log_sha256": source_log_sha256,
        "complete": False,
    }
    if not complete:
        return result

    # Track the recipient at each event, not merely the current row recipient:
    # an action may be revised into or out of this queue.
    recipients: dict[str, str] = {}
    created_ids: set[str] = set()
    observed_mutations: set[tuple[int, str, str]] = set()
    last: tuple[int, str, str] | None = None
    for position, record in enumerate(records, start=1):
        sequence = int(record.get("event_seq") or position)
        if sequence > as_of_event_seq:
            continue
        kind = str(record.get("kind") or "")
        if kind not in QUEUE_MUTATIONS:
            continue
        action_id = str(record.get("entity_id") or "")
        if not action_id:
            continue
        observed_mutations.add((sequence, kind, action_id))
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            payload = {}
        previous = recipients.get(action_id, "")
        current = previous
        if kind in {"human_action_created", "human_action_revised"}:
            current = str(payload.get("recipient") or "")
            recipients[action_id] = current
        if kind == "human_action_created":
            created_ids.add(action_id)
        if recipient not in {previous, current}:
            continue
        occurred = str(record.get("occurred_utc") or "")
        if occurred and (last is None or sequence >= last[0]):
            last = (sequence, occurred, kind)

    all_rows = conn.execute(
        "SELECT action_id, state, attention_code, created_utc, event_seq FROM human_actions "
        "WHERE recipient=? ORDER BY created_utc, action_id",
        (recipient,),
    ).fetchall()
    # A partial record stream cannot justify 'none recorded' even if its
    # projection is populated. The caller must supply the full verified prefix.
    if any(
        str(row["action_id"]) not in created_ids or int(row["event_seq"]) > as_of_event_seq
        for row in all_rows
    ):
        return result
    projected_mutations = {
        (int(row["event_seq"]), str(row["event_kind"]), str(row["action_id"]))
        for row in conn.execute(
            "SELECT event_seq, event_kind, action_id FROM human_action_events WHERE event_seq<=?",
            (as_of_event_seq,),
        ).fetchall()
        if str(row["event_kind"]) in QUEUE_MUTATIONS
    }
    if not projected_mutations.issubset(observed_mutations):
        return result

    rows = [row for row in all_rows if str(row["state"]) == "pending"]
    now = parse_utc(now_utc) if now_utc else datetime.now(UTC)
    oldest = str(rows[0]["created_utc"]) if rows else None
    result.update(
        {
            "last_queue_write_utc": last[1] if last else None,
            "last_queue_write_kind": last[2] if last else None,
            "pending_direct_asks": len(rows),
            "a1_direct_asks": sum(str(row["attention_code"] or "") == "A1" for row in rows),
            "oldest_pending_created_utc": oldest,
            "oldest_pending_age_seconds": (
                max(0, int((now - parse_utc(oldest)).total_seconds())) if oldest else None
            ),
            "complete": True,
        }
    )
    return result
