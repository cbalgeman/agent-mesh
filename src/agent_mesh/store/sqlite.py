"""SQLite projection store for agent-mesh events."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

AGENT_INSTANCE_TABLES = (
    "agent_instances",
    "agent_instance_aliases",
    "agent_instance_launch_attempts",
    "agent_instance_launch_runs",
)
MESSAGE_TABLES = (
    "messages",
    "request_lifecycle",
    "message_refs",
    "message_source_context_refs",
    "message_causal_edges",
    "message_source_selection",
    "events_seen",
    "meta",
)
DECISION_TABLES = (
    "decisions",
    "decision_aliases",
    "decision_globs",
    "decision_checks",
    "decision_verifications",
    "decision_assumptions",
    "decision_evidence",
    "decision_contract_documents",
    "decision_references_in_code",
    "decision_tags",
)
AGENT_RULING_TABLES = (
    "agent_rulings",
    "agent_ruling_revisions",
    "agent_ruling_events",
)
HUMAN_ACTION_TABLES = (
    "human_action_writer_capability",
    "human_action_writer_capability_events",
    "human_action_configuration",
    "human_action_configuration_revisions",
    "human_actions",
    "human_action_revisions",
    "human_action_curations",
    "human_action_events",
    "human_action_delegations",
)
AGENT_NOTIFICATION_TABLES = (
    "agent_outcome_notifications",
    "agent_outcome_notification_receipts",
)
HANDOFF_TABLES = (
    "handoffs",
    "handoff_references",
)
BACKLOG_TABLES = (
    "backlog_items",
    "backlog_item_links",
    "backlog_events",
)
DISPATCH_TABLES = (
    "mcp_dispatch_start_operations",
    "dispatch_policies",
    "dispatch_runs",
    "dispatch_leases",
    "governing_delivery_evidence",
    "review_assurances",
    "review_assurance_lifecycle",
    "assurance_artifact_refs",
)
EXTERNAL_ATTRIBUTION_TABLES = (
    "external_native_attribution_handshakes",
    "external_native_attribution_events",
    "external_native_attribution_active",
    "external_native_attribution_active_responses",
)
ALL_TABLES = (
    AGENT_INSTANCE_TABLES
    + MESSAGE_TABLES
    + DECISION_TABLES
    + AGENT_RULING_TABLES
    + HUMAN_ACTION_TABLES
    + AGENT_NOTIFICATION_TABLES
    + HANDOFF_TABLES
    + BACKLOG_TABLES
    + DISPATCH_TABLES
    + EXTERNAL_ATTRIBUTION_TABLES
)


class StoreError(RuntimeError):
    """Raised for projection-store errors."""


@dataclass(frozen=True)
class MessageRow:
    id: str
    kind: str
    thread_id: str
    sender: str
    title: str | None
    summary: str | None
    status: str
    created_utc: str
    body: str


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def connect_read_only(db_path: str | Path) -> sqlite3.Connection:
    """Open an existing projection without creating files, locks, or schema state."""

    path = Path(db_path).resolve()
    if not path.is_file():
        raise StoreError(f"projection database not found: {path}")
    uri = f"{path.as_uri()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    with conn:
        yield conn


def _execute_schema_script(
    conn: sqlite3.Connection,
    script: str,
    *,
    preserve_transaction: bool,
) -> None:
    if not preserve_transaction:
        conn.executescript(script)
        return

    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            conn.execute(pending)
            pending = ""
    if pending.strip():
        raise StoreError("incomplete projection schema statement")


def initialize_schema(
    conn: sqlite3.Connection,
    *,
    preserve_transaction: bool = False,
) -> None:
    # Existing projection DBs may already have a pre-source-provenance messages
    # table. Add new columns before CREATE INDEX statements reference them.
    _migrate_messages_source_schema(conn)
    _migrate_workflow_origin_schema(conn)
    _migrate_agent_instance_schema(conn)
    _migrate_dispatch_schema(conn)
    _migrate_human_action_schema(conn)
    _execute_schema_script(
        conn,
        """
        CREATE TABLE IF NOT EXISTS agent_instances (
          id                          TEXT PRIMARY KEY,
          participant                 TEXT NOT NULL,
          provider                    TEXT NOT NULL,
          label                       TEXT NOT NULL,
          workstream                  TEXT,
          runtime_profile             TEXT,
          external_session_ref_digest TEXT,
          instance_contract_version   INTEGER NOT NULL DEFAULT 1,
          durable_role                TEXT,
          role                        TEXT,
          capabilities_json           TEXT NOT NULL DEFAULT '[]',
          permission_mode             TEXT,
          authentication_mode         TEXT,
          billing_mode                TEXT,
          adapter_trust               TEXT NOT NULL DEFAULT 'legacy',
          session_identity_mode       TEXT NOT NULL DEFAULT 'legacy',
          resumable                   INTEGER NOT NULL DEFAULT 0,
          concurrent_attachment       INTEGER NOT NULL DEFAULT 0,
          terminal_observation        TEXT NOT NULL DEFAULT 'legacy',
          registrar                   TEXT,
          registration_origin         TEXT NOT NULL DEFAULT 'legacy',
          parent_instance_id          TEXT,
          originating_run_id          TEXT,
          launch_attempt_digest       TEXT,
          last_binding_source         TEXT,
          active_launch_run_ids_json  TEXT NOT NULL DEFAULT '[]',
          terminal_outcome            TEXT,
          terminal_utc                TEXT,
          status                      TEXT NOT NULL,
          created_utc                 TEXT NOT NULL,
          updated_utc                 TEXT NOT NULL,
          retired_utc                 TEXT,
          last_seen_utc               TEXT,
          last_seen_event_seq         INTEGER,
          created_event_seq           INTEGER NOT NULL,
          event_seq                   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_agent_instances_participant
          ON agent_instances(participant, status);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_instances_label
          ON agent_instances(label);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_instances_active_session
          ON agent_instances(participant, provider, external_session_ref_digest)
          WHERE status='active' AND external_session_ref_digest IS NOT NULL
            AND external_session_ref_digest<>'';
        CREATE UNIQUE INDEX IF NOT EXISTS uq_agent_instances_launch_attempt
          ON agent_instances(launch_attempt_digest)
          WHERE launch_attempt_digest IS NOT NULL AND launch_attempt_digest<>'';

        CREATE TABLE IF NOT EXISTS agent_instance_aliases (
          label       TEXT PRIMARY KEY,
          instance_id TEXT NOT NULL,
          is_primary  INTEGER NOT NULL,
          event_seq   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_agent_instance_aliases_id
          ON agent_instance_aliases(instance_id);

        CREATE TABLE IF NOT EXISTS agent_instance_launch_attempts (
          digest      TEXT PRIMARY KEY,
          instance_id TEXT NOT NULL,
          lifecycle_disposition TEXT NOT NULL DEFAULT '',
          event_seq   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_agent_instance_launch_attempts_id
          ON agent_instance_launch_attempts(instance_id);

        CREATE TABLE IF NOT EXISTS agent_instance_launch_runs (
          run_id             TEXT PRIMARY KEY,
          instance_id        TEXT NOT NULL,
          status             TEXT NOT NULL,
          outcome            TEXT,
          bound_event_seq    INTEGER NOT NULL,
          released_event_seq INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_agent_instance_launch_runs_id
          ON agent_instance_launch_runs(instance_id, status);

        CREATE TABLE IF NOT EXISTS messages (
          id              TEXT PRIMARY KEY,
          kind            TEXT NOT NULL,
          schema_version  INTEGER NOT NULL,
          thread_id       TEXT NOT NULL,
          request_id      TEXT,
          parent_id       TEXT,
          sender          TEXT NOT NULL,
          sender_instance_id TEXT,
          recipients_json TEXT,
          recipient_instance_ids_json TEXT,
          feature_id      TEXT,
          workflow_origin TEXT,
          workflow_origin_valid INTEGER NOT NULL DEFAULT 1,
          workflow_origin_source TEXT NOT NULL DEFAULT 'none',
          title           TEXT,
          summary         TEXT,
          body_preview    TEXT,
          body_sha        TEXT NOT NULL,
          body_path       TEXT,
          body_bytes      INTEGER NOT NULL,
          body_media_type TEXT DEFAULT 'text/markdown',
          body_authority  TEXT NOT NULL DEFAULT 'unknown',
          body_fidelity   TEXT,
          review_envelope_json TEXT,
          status          TEXT NOT NULL DEFAULT 'open',
          resolution      TEXT,
          resolved_utc    TEXT,
          claimed_by      TEXT,
          claimed_utc     TEXT,
          has_fenced_json INTEGER NOT NULL DEFAULT 0,
          json_packet_type TEXT,
          created_utc     TEXT NOT NULL,
          updated_utc     TEXT NOT NULL,
          event_seq       INTEGER NOT NULL,
          source_file     TEXT,
          source_line_start INTEGER,
          source_line_end   INTEGER,
          import_batch_id TEXT,
          meta_json       TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_messages_status      ON messages(status);
        CREATE INDEX IF NOT EXISTS idx_messages_recipient   ON messages(recipients_json);
        CREATE INDEX IF NOT EXISTS idx_messages_feature     ON messages(feature_id);
        CREATE INDEX IF NOT EXISTS idx_messages_workflow_origin ON messages(workflow_origin);
        CREATE INDEX IF NOT EXISTS idx_messages_created     ON messages(created_utc);
        CREATE INDEX IF NOT EXISTS idx_messages_request_id  ON messages(request_id);
        CREATE INDEX IF NOT EXISTS idx_messages_thread      ON messages(thread_id);
        CREATE INDEX IF NOT EXISTS idx_messages_kind_status ON messages(kind, status);
        CREATE INDEX IF NOT EXISTS idx_messages_body_authority ON messages(body_authority);
        CREATE INDEX IF NOT EXISTS idx_messages_body_fidelity  ON messages(body_fidelity);

        CREATE TABLE IF NOT EXISTS request_lifecycle (
          request_id             TEXT PRIMARY KEY,
          lifecycle_state        TEXT NOT NULL,
          opened_event_seq       INTEGER NOT NULL,
          opened_utc             TEXT NOT NULL,
          latest_response_id     TEXT,
          latest_response_event_seq INTEGER,
          latest_response_utc    TEXT,
          closed_event_seq       INTEGER,
          closed_utc             TEXT,
          activity_event_seq     INTEGER NOT NULL,
          activity_utc           TEXT NOT NULL,
          hygiene_action         TEXT,
          hygiene_until_utc      TEXT,
          hygiene_reason         TEXT,
          hygiene_actor          TEXT,
          hygiene_event_seq      INTEGER,
          hygiene_utc            TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_request_lifecycle_state
          ON request_lifecycle(lifecycle_state, activity_utc);
        CREATE INDEX IF NOT EXISTS idx_request_lifecycle_hygiene
          ON request_lifecycle(hygiene_action, hygiene_until_utc);

        CREATE TABLE IF NOT EXISTS message_refs (
          message_id TEXT NOT NULL,
          ref_type   TEXT NOT NULL,
          ref_value  TEXT NOT NULL,
          PRIMARY KEY (message_id, ref_type, ref_value)
        );
        CREATE INDEX IF NOT EXISTS idx_refs_value ON message_refs(ref_value);

        CREATE TABLE IF NOT EXISTS message_source_context_refs (
          message_id      TEXT NOT NULL,
          ref_index       INTEGER NOT NULL,
          channel         TEXT,
          source_kind     TEXT,
          source_id       TEXT,
          source_event_id TEXT,
          source_uri      TEXT,
          role            TEXT,
          observed_utc    TEXT,
          confidence      REAL,
          event_seq       INTEGER NOT NULL,
          meta_json       TEXT,
          PRIMARY KEY (message_id, ref_index)
        );
        CREATE INDEX IF NOT EXISTS idx_source_refs_channel
          ON message_source_context_refs(channel);
        CREATE INDEX IF NOT EXISTS idx_source_refs_source_id
          ON message_source_context_refs(source_id);
        CREATE INDEX IF NOT EXISTS idx_source_refs_event_id
          ON message_source_context_refs(source_event_id);

        CREATE TABLE IF NOT EXISTS message_causal_edges (
          message_id  TEXT NOT NULL,
          edge_index  INTEGER NOT NULL,
          relation    TEXT NOT NULL,
          from_ref    TEXT,
          to_ref      TEXT,
          confidence  REAL,
          event_seq   INTEGER NOT NULL,
          meta_json   TEXT,
          PRIMARY KEY (message_id, edge_index)
        );
        CREATE INDEX IF NOT EXISTS idx_causal_edges_relation ON message_causal_edges(relation);
        CREATE INDEX IF NOT EXISTS idx_causal_edges_from ON message_causal_edges(from_ref);
        CREATE INDEX IF NOT EXISTS idx_causal_edges_to ON message_causal_edges(to_ref);

        CREATE TABLE IF NOT EXISTS message_source_selection (
          message_id       TEXT PRIMARY KEY,
          mode             TEXT NOT NULL,
          confidence       REAL NOT NULL,
          selected_by      TEXT NOT NULL,
          requires_review  INTEGER NOT NULL,
          event_seq        INTEGER NOT NULL,
          meta_json        TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_source_selection_mode ON message_source_selection(mode);
        CREATE INDEX IF NOT EXISTS idx_source_selection_review ON message_source_selection(requires_review);

        CREATE TABLE IF NOT EXISTS events_seen (
          last_event_seq INTEGER NOT NULL,
          rebuilt_utc    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT
        );

        CREATE TABLE IF NOT EXISTS decisions (
          dec_ulid           TEXT PRIMARY KEY,
          human_id           TEXT NOT NULL,
          parent_human_id    TEXT,
          title              TEXT NOT NULL,
          tier               TEXT NOT NULL,
          tier_valid         INTEGER NOT NULL DEFAULT 1,
          status             TEXT NOT NULL,
          contract_version   INTEGER NOT NULL DEFAULT 0,
          applicability_scope TEXT NOT NULL DEFAULT 'manual',
          enforcement_mode   TEXT NOT NULL,
          owner              TEXT,
          body_sha           TEXT NOT NULL,
          body_path          TEXT,
          body_bytes         INTEGER NOT NULL,
          body_media_type    TEXT DEFAULT 'text/markdown',
          superseded_by      TEXT,
          supersedes         TEXT,
          proposed_utc       TEXT NOT NULL,
          accepted_utc       TEXT,
          in_force_utc       TEXT,
          retired_utc        TEXT,
          last_verified_utc  TEXT,
          drift_risk         TEXT,
          event_seq          INTEGER NOT NULL,
          meta_json          TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_decisions_human_id        ON decisions(human_id);
        CREATE INDEX IF NOT EXISTS idx_decisions_parent_human_id ON decisions(parent_human_id);
        CREATE INDEX IF NOT EXISTS idx_decisions_status          ON decisions(status);
        CREATE INDEX IF NOT EXISTS idx_decisions_tier            ON decisions(tier);
        CREATE INDEX IF NOT EXISTS idx_decisions_owner           ON decisions(owner);

        CREATE TABLE IF NOT EXISTS decision_aliases (
          human_id   TEXT NOT NULL,
          dec_ulid   TEXT NOT NULL,
          is_primary INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (human_id, dec_ulid)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_aliases_ulid ON decision_aliases(dec_ulid);

        CREATE TABLE IF NOT EXISTS decision_globs (
          dec_ulid   TEXT NOT NULL,
          pattern    TEXT NOT NULL,
          kind       TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, pattern, kind)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_globs_kind ON decision_globs(kind);

        CREATE TABLE IF NOT EXISTS decision_checks (
          dec_ulid   TEXT NOT NULL,
          check_name TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, check_name)
        );

        CREATE TABLE IF NOT EXISTS decision_verifications (
          dec_ulid           TEXT NOT NULL,
          command            TEXT NOT NULL,
          execution_mode     TEXT NOT NULL DEFAULT 'legacy_shell',
          argv_json          TEXT,
          definition_json    TEXT,
          expected_signal    TEXT NOT NULL,
          runtime_cost       TEXT,
          drift_risk         TEXT,
          last_verified_utc  TEXT,
          last_outcome       TEXT,
          last_event_id      TEXT,
          last_binding_json  TEXT,
          PRIMARY KEY (dec_ulid, command)
        );

        CREATE TABLE IF NOT EXISTS decision_assumptions (
          dec_ulid           TEXT NOT NULL,
          assumption_id      TEXT NOT NULL,
          text               TEXT NOT NULL,
          references_json    TEXT,
          status             TEXT NOT NULL DEFAULT 'active',
          invalidated_event_id TEXT,
          PRIMARY KEY (dec_ulid, assumption_id)
        );

        CREATE TABLE IF NOT EXISTS decision_evidence (
          dec_ulid       TEXT NOT NULL,
          evidence_kind  TEXT NOT NULL,
          ref_value      TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, evidence_kind, ref_value)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_evidence_value ON decision_evidence(ref_value);

        CREATE TABLE IF NOT EXISTS decision_contract_documents (
          dec_ulid TEXT NOT NULL,
          ordinal  INTEGER NOT NULL,
          path     TEXT NOT NULL,
          sha256   TEXT NOT NULL,
          binding  TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, binding),
          UNIQUE (dec_ulid, ordinal)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_contract_documents_order
          ON decision_contract_documents(dec_ulid, ordinal);

        CREATE TABLE IF NOT EXISTS decision_references_in_code (
          dec_ulid       TEXT NOT NULL,
          file_path      TEXT NOT NULL,
          line_start     INTEGER NOT NULL,
          line_end       INTEGER NOT NULL,
          reference_form TEXT NOT NULL,
          commit_sha     TEXT,
          scanner_run_id TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, file_path, line_start, line_end, reference_form)
        );
        CREATE INDEX IF NOT EXISTS idx_dec_refs_file    ON decision_references_in_code(file_path);
        CREATE INDEX IF NOT EXISTS idx_dec_refs_scanner ON decision_references_in_code(scanner_run_id);

        CREATE TABLE IF NOT EXISTS decision_tags (
          dec_ulid TEXT NOT NULL,
          tag      TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, tag)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_tags_tag ON decision_tags(tag);

        CREATE TABLE IF NOT EXISTS decision_invariants (
          dec_ulid       TEXT NOT NULL,
          invariant_id   TEXT NOT NULL,
          ordinal        INTEGER NOT NULL,
          invariant_json TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, invariant_id)
        );
        CREATE INDEX IF NOT EXISTS idx_decision_invariants_order
          ON decision_invariants(dec_ulid, ordinal, invariant_id);

        CREATE TABLE IF NOT EXISTS decision_invariant_identities (
          dec_ulid       TEXT NOT NULL,
          invariant_id   TEXT NOT NULL,
          first_event_id TEXT NOT NULL,
          PRIMARY KEY (dec_ulid, invariant_id)
        );

        CREATE TABLE IF NOT EXISTS agent_rulings (
          ruling_id             TEXT PRIMARY KEY,
          contract_version      TEXT NOT NULL,
          author                TEXT NOT NULL,
          author_instance_id    TEXT NOT NULL,
          request_id            TEXT NOT NULL,
          question              TEXT NOT NULL,
          ruling                TEXT NOT NULL,
          targets_json          TEXT NOT NULL,
          reversibility         TEXT NOT NULL,
          disposition           TEXT NOT NULL,
          assumptions_json      TEXT NOT NULL,
          assumptions_none      INTEGER NOT NULL,
          authority_basis_json  TEXT NOT NULL,
          work_ref_json         TEXT NOT NULL,
          revisit_condition     TEXT,
          alternatives_json     TEXT NOT NULL,
          rationale             TEXT,
          expected_consequence  TEXT,
          verification          TEXT,
          evidence_refs_json    TEXT NOT NULL,
          revision_sha256       TEXT NOT NULL,
          revision_number       INTEGER NOT NULL,
          lifecycle_state       TEXT NOT NULL,
          requires_attention    INTEGER NOT NULL DEFAULT 0,
          acknowledged_utc      TEXT,
          challenged_utc        TEXT,
          created_utc           TEXT NOT NULL,
          updated_utc           TEXT NOT NULL,
          event_seq             INTEGER NOT NULL,
          meta_json             TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_agent_rulings_request
          ON agent_rulings(request_id, event_seq);
        CREATE INDEX IF NOT EXISTS idx_agent_rulings_attention
          ON agent_rulings(requires_attention, lifecycle_state, event_seq);
        CREATE INDEX IF NOT EXISTS idx_agent_rulings_author
          ON agent_rulings(author_instance_id, event_seq);

        CREATE TABLE IF NOT EXISTS agent_ruling_revisions (
          ruling_id          TEXT NOT NULL,
          revision_number    INTEGER NOT NULL,
          revision_sha256    TEXT NOT NULL,
          operation_key      TEXT NOT NULL,
          payload_json       TEXT NOT NULL,
          authored_utc       TEXT NOT NULL,
          author             TEXT NOT NULL,
          author_instance_id TEXT NOT NULL,
          event_id           TEXT NOT NULL,
          event_seq          INTEGER NOT NULL,
          PRIMARY KEY (ruling_id, revision_number),
          UNIQUE (revision_sha256),
          UNIQUE (operation_key),
          UNIQUE (event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_ruling_revisions_current
          ON agent_ruling_revisions(ruling_id, revision_number DESC);

        CREATE TABLE IF NOT EXISTS agent_ruling_events (
          event_id           TEXT PRIMARY KEY,
          ruling_id          TEXT NOT NULL,
          event_kind         TEXT NOT NULL,
          target_revision    TEXT NOT NULL,
          operation_key      TEXT NOT NULL UNIQUE,
          actor              TEXT NOT NULL,
          actor_instance_id  TEXT,
          reason             TEXT,
          occurred_utc       TEXT NOT NULL,
          payload_json       TEXT NOT NULL,
          event_seq          INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_agent_ruling_events_ruling
          ON agent_ruling_events(ruling_id, event_seq);

        CREATE TABLE IF NOT EXISTS human_action_configuration (
          singleton_id             INTEGER PRIMARY KEY CHECK(singleton_id=1),
          revision_sha256          TEXT NOT NULL,
          enabled                  INTEGER NOT NULL,
          recipients_json          TEXT NOT NULL,
          curators_json            TEXT NOT NULL,
          wake_json                TEXT NOT NULL,
          actor                    TEXT NOT NULL,
          occurred_utc             TEXT NOT NULL,
          event_seq                INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS human_action_configuration_revisions (
          revision_sha256          TEXT PRIMARY KEY,
          expected_revision_sha256 TEXT NOT NULL,
          operation_key            TEXT NOT NULL UNIQUE,
          payload_json             TEXT NOT NULL,
          actor                    TEXT NOT NULL,
          event_id                 TEXT NOT NULL UNIQUE,
          occurred_utc             TEXT NOT NULL,
          event_seq                INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS human_action_writer_capability (
          singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
          state TEXT NOT NULL,
          generation INTEGER NOT NULL,
          revision_sha256 TEXT NOT NULL,
          store_id TEXT NOT NULL,
          contract_json TEXT NOT NULL,
          bindings_json TEXT,
          activation_evidence_json TEXT,
          configuration_revision_sha256 TEXT,
          actor TEXT NOT NULL,
          occurred_utc TEXT NOT NULL,
          event_seq INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS human_action_writer_capability_events (
          event_id TEXT PRIMARY KEY,
          event_seq INTEGER NOT NULL UNIQUE,
          generation INTEGER NOT NULL UNIQUE,
          revision_sha256 TEXT NOT NULL UNIQUE,
          expected_revision_sha256 TEXT NOT NULL,
          operation_key TEXT NOT NULL UNIQUE,
          state TEXT NOT NULL,
          actor TEXT NOT NULL,
          occurred_utc TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS human_actions (
          action_id                  TEXT PRIMARY KEY,
          contract_version           TEXT NOT NULL,
          author                     TEXT NOT NULL,
          author_instance_id         TEXT,
          recipient                  TEXT NOT NULL,
          kind                       TEXT NOT NULL,
          reason                     TEXT NOT NULL,
          ask                        TEXT NOT NULL,
          recommendation             TEXT,
          choice_options_json         TEXT NOT NULL DEFAULT '[]',
          questions_json              TEXT NOT NULL DEFAULT '[]',
          recommended_choice_id       TEXT,
          consequence                TEXT NOT NULL,
          source_ref_json            TEXT NOT NULL,
          assumption_refs_json       TEXT NOT NULL,
          local_assumptions_json     TEXT NOT NULL,
          evidence_refs_json         TEXT NOT NULL,
          ask_evidence_json          TEXT NOT NULL DEFAULT '{}',
          blockers_json              TEXT NOT NULL,
          urgency_json               TEXT NOT NULL,
          configuration_revision     TEXT NOT NULL,
          revision_sha256            TEXT NOT NULL,
          revision_number            INTEGER NOT NULL,
          state                      TEXT NOT NULL,
          resolution_ref_json        TEXT,
          resolved_by                TEXT,
          resolved_utc               TEXT,
          response_origin            TEXT,
          response_text              TEXT,
          response_ref_json          TEXT,
          selected_choice_id          TEXT,
          selected_choice_json        TEXT,
          selected_answers_json       TEXT,
          attention_code             TEXT,
          attention_reason           TEXT,
          attention_origin           TEXT,
          attention_actor            TEXT,
          attention_actor_instance_id TEXT,
          relative_order             INTEGER NOT NULL DEFAULT 0,
          curation_revision_sha256    TEXT NOT NULL,
          human_pinned                INTEGER NOT NULL DEFAULT 0,
          created_utc                 TEXT NOT NULL,
          updated_utc                 TEXT NOT NULL,
          event_seq                   INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_human_actions_needs_you
          ON human_actions(recipient, state, attention_code, relative_order, created_utc, action_id);
        CREATE INDEX IF NOT EXISTS idx_human_actions_source
          ON human_actions(state, event_seq);

        CREATE TABLE IF NOT EXISTS human_action_revisions (
          action_id          TEXT NOT NULL,
          revision_number    INTEGER NOT NULL,
          revision_sha256    TEXT NOT NULL,
          operation_key      TEXT NOT NULL UNIQUE,
          payload_json       TEXT NOT NULL,
          authored_utc       TEXT NOT NULL,
          author             TEXT NOT NULL,
          author_instance_id TEXT,
          event_id           TEXT NOT NULL UNIQUE,
          event_seq          INTEGER NOT NULL,
          PRIMARY KEY (action_id, revision_number),
          UNIQUE (revision_sha256)
        );

        CREATE TABLE IF NOT EXISTS human_action_curations (
          action_id                TEXT NOT NULL,
          curation_number          INTEGER NOT NULL,
          curation_revision_sha256 TEXT NOT NULL,
          action_revision_sha256   TEXT NOT NULL,
          configuration_revision   TEXT NOT NULL,
          attention_code           TEXT NOT NULL,
          reason                   TEXT NOT NULL,
          relative_order           INTEGER NOT NULL,
          origin                   TEXT NOT NULL,
          actor                    TEXT NOT NULL,
          actor_instance_id        TEXT,
          occurred_utc             TEXT NOT NULL,
          event_id                 TEXT NOT NULL UNIQUE,
          event_seq                INTEGER NOT NULL,
          PRIMARY KEY (action_id, curation_number),
          UNIQUE (curation_revision_sha256)
        );

        CREATE TABLE IF NOT EXISTS human_action_events (
          event_id          TEXT PRIMARY KEY,
          action_id         TEXT NOT NULL,
          event_kind        TEXT NOT NULL,
          target_revision   TEXT NOT NULL,
          operation_key     TEXT NOT NULL UNIQUE,
          actor             TEXT NOT NULL,
          actor_instance_id TEXT,
          reason            TEXT,
          occurred_utc      TEXT NOT NULL,
          payload_json      TEXT NOT NULL,
          event_seq         INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_human_action_events_action
          ON human_action_events(action_id, event_seq);

        CREATE TABLE IF NOT EXISTS agent_outcome_notifications (
          notification_id        TEXT PRIMARY KEY,
          schema                 TEXT NOT NULL,
          source_action_id       TEXT NOT NULL,
          terminal_event_id      TEXT NOT NULL,
          terminal_event_seq     INTEGER NOT NULL,
          projected_event_seq    INTEGER NOT NULL,
          outcome                TEXT NOT NULL,
          occurred_utc           TEXT NOT NULL,
          target_instance_id     TEXT NOT NULL,
          target_instance_handle TEXT NOT NULL,
          target_participant     TEXT NOT NULL,
          state                  TEXT NOT NULL,
          reason_code            TEXT NOT NULL,
          delivery_receipt_id    TEXT,
          UNIQUE(source_action_id, terminal_event_id, target_instance_id)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_outcome_notifications_target
          ON agent_outcome_notifications(
            target_instance_id, projected_event_seq, notification_id
          );
        CREATE INDEX IF NOT EXISTS idx_agent_outcome_notifications_source
          ON agent_outcome_notifications(
            source_action_id, terminal_event_seq, notification_id
          );

        CREATE TABLE IF NOT EXISTS agent_outcome_notification_receipts (
          receipt_id                    TEXT PRIMARY KEY,
          schema                        TEXT NOT NULL,
          notification_id               TEXT NOT NULL,
          source_terminal_event_id      TEXT NOT NULL,
          target_instance_id            TEXT NOT NULL,
          target_instance_handle        TEXT NOT NULL,
          runtime_profile               TEXT NOT NULL,
          adapter_revision              TEXT NOT NULL,
          adapter_configuration_revision TEXT NOT NULL,
          attempt_id                    TEXT NOT NULL,
          idempotency_key                TEXT NOT NULL,
          digest_sha256                 TEXT NOT NULL,
          digest_bytes                  INTEGER NOT NULL,
          outcome                       TEXT NOT NULL,
          state                         TEXT NOT NULL,
          reason_code                   TEXT NOT NULL,
          actor                         TEXT NOT NULL,
          event_id                      TEXT NOT NULL UNIQUE,
          occurred_utc                  TEXT NOT NULL,
          event_seq                     INTEGER NOT NULL,
          UNIQUE(notification_id, idempotency_key, outcome)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_outcome_notification_receipts_source
          ON agent_outcome_notification_receipts(
            notification_id, event_seq, receipt_id
          );
        CREATE INDEX IF NOT EXISTS idx_agent_outcome_notification_receipts_attempt
          ON agent_outcome_notification_receipts(
            idempotency_key, event_seq, receipt_id
          );

        CREATE TABLE IF NOT EXISTS human_action_delegations (
          request_id                    TEXT PRIMARY KEY,
          action_id                     TEXT NOT NULL,
          action_revision_sha256        TEXT NOT NULL,
          source_ref_json               TEXT NOT NULL,
          store_id                      TEXT NOT NULL,
          store_event_seq               INTEGER NOT NULL,
          store_tail_event_sha256       TEXT NOT NULL,
          target_instance_id            TEXT NOT NULL,
          target_instance_handle        TEXT NOT NULL,
          mandate                       TEXT NOT NULL,
          instructions                  TEXT NOT NULL,
          configuration_revision        TEXT NOT NULL,
          delegation_revision_sha256    TEXT NOT NULL UNIQUE,
          operation_key                 TEXT NOT NULL UNIQUE,
          actor                         TEXT NOT NULL,
          occurred_utc                  TEXT NOT NULL,
          event_seq                     INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_human_action_delegations_action
          ON human_action_delegations(action_id, event_seq);

        CREATE TABLE IF NOT EXISTS handoffs (
          handoff_id                 TEXT PRIMARY KEY,
          contract_version           TEXT NOT NULL,
          lane                       TEXT NOT NULL,
          objective                  TEXT NOT NULL,
          verified_completed_summary TEXT NOT NULL,
          verified_completed_json    TEXT NOT NULL,
          stop_line                  TEXT NOT NULL,
          open_questions_json        TEXT NOT NULL,
          next_safe_action           TEXT NOT NULL,
          refs_json                  TEXT NOT NULL,
          assumptions_json           TEXT NOT NULL,
          risks_json                 TEXT NOT NULL,
          unverified_notes_json      TEXT NOT NULL,
          context_json               TEXT NOT NULL DEFAULT '{}',
          supersedes                 TEXT,
          git_snapshot_sha256        TEXT,
          project_key                TEXT NOT NULL,
          store_id                   TEXT NOT NULL,
          cursor_event_seq           INTEGER NOT NULL,
          cursor_event_sha256        TEXT NOT NULL,
          revision_sha256            TEXT NOT NULL UNIQUE,
          authored_sha256            TEXT NOT NULL,
          operation_key              TEXT NOT NULL UNIQUE,
          actor                      TEXT NOT NULL,
          actor_instance_id          TEXT,
          event_id                   TEXT NOT NULL UNIQUE,
          created_utc                TEXT NOT NULL,
          event_seq                  INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_handoffs_lane
          ON handoffs(lane, event_seq DESC);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_handoffs_supersedes
          ON handoffs(supersedes) WHERE supersedes IS NOT NULL AND supersedes != '';

        CREATE TABLE IF NOT EXISTS handoff_references (
          handoff_id          TEXT NOT NULL,
          ref_index           INTEGER NOT NULL,
          relation            TEXT NOT NULL,
          ref_json            TEXT NOT NULL,
          PRIMARY KEY (handoff_id, relation, ref_index)
        );
        CREATE INDEX IF NOT EXISTS idx_handoff_references_handoff
          ON handoff_references(handoff_id, relation, ref_index);

        CREATE TABLE IF NOT EXISTS backlog_items (
          id                     TEXT PRIMARY KEY,
          title                  TEXT NOT NULL,
          item_type              TEXT,
          summary                TEXT,
          root_cause_summary     TEXT,
          architectural_category TEXT,
          status                 TEXT NOT NULL,
          priority               TEXT,
          launch_scope           TEXT,
          release_phase          TEXT,
          production_state       TEXT,
          disposition            TEXT,
          owner_hint             TEXT,
          owner_instance_id      TEXT,
          lane                   TEXT,
          notes                  TEXT,
          workflow_origin        TEXT,
          workflow_origin_valid  INTEGER NOT NULL DEFAULT 1,
          workflow_origin_source TEXT NOT NULL DEFAULT 'none',
          refs_json              TEXT,
          created_utc            TEXT NOT NULL,
          updated_utc            TEXT NOT NULL,
          event_seq              INTEGER NOT NULL,
          meta_json              TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_backlog_items_status ON backlog_items(status);
        CREATE INDEX IF NOT EXISTS idx_backlog_items_lane ON backlog_items(lane);
        CREATE INDEX IF NOT EXISTS idx_backlog_items_priority ON backlog_items(priority);
        CREATE INDEX IF NOT EXISTS idx_backlog_items_workflow_origin ON backlog_items(workflow_origin);
        CREATE INDEX IF NOT EXISTS idx_backlog_items_owner_instance
          ON backlog_items(owner_instance_id);

        CREATE TABLE IF NOT EXISTS backlog_item_links (
          link_event_id TEXT NOT NULL PRIMARY KEY,
          item_id       TEXT NOT NULL,
          ref_type      TEXT NOT NULL,
          ref_value     TEXT NOT NULL,
          created_utc   TEXT NOT NULL,
          event_seq     INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_backlog_links_ref ON backlog_item_links(ref_type, ref_value);

        CREATE TABLE IF NOT EXISTS backlog_events (
          event_id     TEXT PRIMARY KEY,
          item_id      TEXT NOT NULL,
          event_type   TEXT NOT NULL,
          actor        TEXT NOT NULL,
          actor_instance_id TEXT,
          created_utc  TEXT NOT NULL,
          details_json TEXT,
          event_seq    INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_backlog_events_item ON backlog_events(item_id, event_seq);

        CREATE TABLE IF NOT EXISTS mcp_dispatch_start_operations (
          parent_id TEXT PRIMARY KEY,
          project_key TEXT NOT NULL,
          store_id TEXT NOT NULL,
          actor TEXT NOT NULL,
          actor_instance_id TEXT NOT NULL,
          authority_sha256 TEXT NOT NULL,
          operation_key TEXT NOT NULL,
          normalized_input_sha256 TEXT NOT NULL,
          request_id TEXT NOT NULL,
          expected_request_revision_sha256 TEXT NOT NULL,
          runtime_profile TEXT NOT NULL,
          expected_profile_sha256 TEXT NOT NULL,
          policy_id TEXT NOT NULL UNIQUE,
          run_id TEXT NOT NULL UNIQUE,
          grant_revision_sha256 TEXT NOT NULL,
          event_id TEXT NOT NULL UNIQUE,
          event_seq INTEGER NOT NULL UNIQUE,
          UNIQUE(store_id, actor_instance_id, operation_key)
        );

        CREATE TABLE IF NOT EXISTS dispatch_policies (
          policy_id                 TEXT PRIMARY KEY,
          request_id                TEXT NOT NULL,
          contract_version          TEXT NOT NULL,
          policy_digest             TEXT NOT NULL,
          purpose                   TEXT NOT NULL,
          role                      TEXT NOT NULL,
          required_capabilities_json TEXT NOT NULL,
          permission_ceiling        TEXT NOT NULL,
          response_contract_json    TEXT NOT NULL,
          artifact_contract_json    TEXT NOT NULL,
          provenance_requirements_json TEXT NOT NULL,
          retry_json                TEXT NOT NULL,
          response_slot_kind        TEXT NOT NULL,
          response_slot_key         TEXT NOT NULL,
          target_json               TEXT NOT NULL,
          runtime_profile_revision_json TEXT NOT NULL,
          management_level          TEXT NOT NULL,
          subject_json              TEXT,
          assurance_policy_json     TEXT,
          retry_exhausted_run_id    TEXT,
          retry_exhausted_utc       TEXT,
          frozen_utc                TEXT NOT NULL,
          event_seq                 INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS uq_dispatch_policies_digest
          ON dispatch_policies(policy_digest);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_dispatch_policies_request_slot
          ON dispatch_policies(request_id, response_slot_kind, response_slot_key);

        CREATE TABLE IF NOT EXISTS dispatch_runs (
          run_id                    TEXT PRIMARY KEY,
          run_mode                  TEXT NOT NULL,
          input_message_id          TEXT NOT NULL,
          target_agent              TEXT NOT NULL,
          gen_ai_system             TEXT,
          model                     TEXT,
          session_key               TEXT,
          session_key_source        TEXT,
          session_uuid              TEXT,
          wave                      TEXT,
          classification            TEXT,
          gate                      TEXT,
          gate_reason_code          TEXT,
          requires_gate_json        TEXT,
          grounding_complete        INTEGER,
          grounding_digest          TEXT,
          plan_artifact_hash        TEXT,
          adapter_capabilities_json TEXT,
          target_event_seq          INTEGER,
          response_mode             TEXT,
          status                    TEXT NOT NULL,
          planned                   INTEGER NOT NULL DEFAULT 0,
          block_reason_codes_json   TEXT,
          missing_count             INTEGER,
          thread_id                 TEXT,
          output_message_id         TEXT,
          error_class               TEXT,
          input_tokens              INTEGER,
          cache_read_input_tokens   INTEGER,
          cache_creation_input_tokens INTEGER,
          total_input_tokens        INTEGER,
          planned_utc               TEXT,
          started_utc               TEXT,
          completed_utc             TEXT,
          failed_utc                TEXT,
          policy_id                 TEXT,
          policy_digest             TEXT,
          attempt_number            INTEGER,
          previous_attempt_id       TEXT,
          management_level          TEXT,
          runtime_profile           TEXT,
          effective_capability_evidence_digest TEXT,
          capability_receipt_json   TEXT,
          terminal_code             TEXT,
          event_seq                 INTEGER NOT NULL,
          native_attribution_json   TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_dispatch_runs_input ON dispatch_runs(input_message_id);
        CREATE INDEX IF NOT EXISTS idx_dispatch_runs_output ON dispatch_runs(output_message_id);
        CREATE INDEX IF NOT EXISTS idx_dispatch_runs_agent_status ON dispatch_runs(target_agent, status);
        CREATE INDEX IF NOT EXISTS idx_dispatch_runs_session ON dispatch_runs(session_key);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_dispatch_runs_active_policy
          ON dispatch_runs(policy_id)
          WHERE policy_id IS NOT NULL AND status IN ('planned','started');

        CREATE TABLE IF NOT EXISTS dispatch_leases (
          lease_id             TEXT PRIMARY KEY,
          run_id               TEXT NOT NULL,
          input_message_id     TEXT NOT NULL,
          target_agent         TEXT NOT NULL,
          session_uuid         TEXT,
          ttl_seconds          INTEGER,
          status               TEXT NOT NULL,
          reason               TEXT,
          superseded_by_run_id TEXT,
          created_utc          TEXT,
          released_utc         TEXT,
          event_seq            INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_dispatch_leases_run ON dispatch_leases(run_id);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_dispatch_leases_open
          ON dispatch_leases(input_message_id, target_agent) WHERE status='open';

        CREATE TABLE IF NOT EXISTS governing_delivery_evidence (
          event_seq   INTEGER PRIMARY KEY,
          kind        TEXT NOT NULL,
          entity_id   TEXT NOT NULL,
          policy_id   TEXT,
          run_id      TEXT,
          record_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_governing_delivery_policy
          ON governing_delivery_evidence(policy_id, event_seq);
        CREATE INDEX IF NOT EXISTS idx_governing_delivery_run
          ON governing_delivery_evidence(run_id, event_seq);

        CREATE TABLE IF NOT EXISTS review_assurances (
          assurance_id              TEXT PRIMARY KEY,
          request_id                TEXT NOT NULL,
          attempt_id                TEXT NOT NULL,
          bound                     INTEGER NOT NULL,
          policy_id                 TEXT,
          policy_digest             TEXT,
          subject_json              TEXT NOT NULL,
          reviewer_json             TEXT NOT NULL,
          policy_revision           TEXT NOT NULL,
          disposition               TEXT NOT NULL,
          finding_counts_json       TEXT NOT NULL,
          management_level          TEXT NOT NULL,
          originating_response_id   TEXT,
          recorded_utc              TEXT NOT NULL,
          valid_until_utc           TEXT NOT NULL,
          authoritative             INTEGER NOT NULL,
          event_seq                 INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_review_assurances_subject
          ON review_assurances(request_id, policy_revision, authoritative);
        CREATE INDEX IF NOT EXISTS idx_review_assurances_policy
          ON review_assurances(policy_id, event_seq);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_review_assurances_response
          ON review_assurances(originating_response_id)
          WHERE originating_response_id IS NOT NULL;

        CREATE TABLE IF NOT EXISTS review_assurance_lifecycle (
          lifecycle_event_id       TEXT PRIMARY KEY,
          assurance_id             TEXT NOT NULL,
          lifecycle_version        INTEGER NOT NULL,
          state                    TEXT NOT NULL,
          reason_code              TEXT,
          note                     TEXT,
          actor                    TEXT NOT NULL,
          occurred_utc             TEXT NOT NULL,
          replacement_assurance_id TEXT,
          operation_key            TEXT NOT NULL UNIQUE,
          event_seq                INTEGER NOT NULL,
          UNIQUE(assurance_id, lifecycle_version)
        );
        CREATE INDEX IF NOT EXISTS idx_review_assurance_lifecycle_current
          ON review_assurance_lifecycle(assurance_id, lifecycle_version DESC);

        CREATE TABLE IF NOT EXISTS external_native_attribution_handshakes (
          event_id TEXT PRIMARY KEY,
          event_seq INTEGER NOT NULL UNIQUE,
          instance_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_external_attribution_handshake_instance
          ON external_native_attribution_handshakes(instance_id,event_seq);
        CREATE TABLE IF NOT EXISTS external_native_attribution_events (
          event_id TEXT PRIMARY KEY,
          event_seq INTEGER NOT NULL UNIQUE,
          binding_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          work_id TEXT NOT NULL,
          contribution_id TEXT NOT NULL,
          binding_revision_sha256 TEXT NOT NULL,
          state TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          actor TEXT NOT NULL,
          actor_instance_id TEXT NOT NULL,
          occurred_utc TEXT NOT NULL,
          operation_key TEXT NOT NULL UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_external_attribution_history_work
          ON external_native_attribution_events(work_id,event_seq);
        CREATE TABLE IF NOT EXISTS external_native_attribution_active (
          binding_id TEXT PRIMARY KEY,
          work_id TEXT NOT NULL,
          contribution_id TEXT NOT NULL,
          store_id TEXT NOT NULL,
          provider_namespace TEXT NOT NULL,
          thread_ref_digest TEXT NOT NULL,
          turn_ref_digest TEXT NOT NULL,
          response_ref_digests_json TEXT NOT NULL,
          binding_revision_sha256 TEXT NOT NULL,
          source_kind TEXT NOT NULL,
          record_json TEXT NOT NULL,
          event_seq INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_external_attribution_active_work
          ON external_native_attribution_active(work_id,event_seq);
        CREATE INDEX IF NOT EXISTS idx_external_attribution_active_turn
          ON external_native_attribution_active(
            store_id,provider_namespace,thread_ref_digest,turn_ref_digest);
        CREATE TABLE IF NOT EXISTS external_native_attribution_active_responses (
          store_id TEXT NOT NULL,
          provider_namespace TEXT NOT NULL,
          response_ref_digest TEXT NOT NULL,
          binding_id TEXT NOT NULL,
          binding_revision_sha256 TEXT NOT NULL,
          PRIMARY KEY(store_id,provider_namespace,response_ref_digest)
        );

        CREATE TABLE IF NOT EXISTS assurance_artifact_refs (
          assurance_id      TEXT NOT NULL,
          ref_index         INTEGER NOT NULL,
          location_type     TEXT NOT NULL,
          location          TEXT NOT NULL,
          sha256            TEXT NOT NULL,
          byte_size         INTEGER NOT NULL,
          media_type        TEXT NOT NULL,
          revision          TEXT NOT NULL,
          visibility        TEXT NOT NULL,
          provenance        TEXT NOT NULL,
          subject_digest    TEXT NOT NULL,
          field_privacy_json TEXT NOT NULL,
          PRIMARY KEY (assurance_id, ref_index)
        );
        CREATE INDEX IF NOT EXISTS idx_assurance_artifact_digest
          ON assurance_artifact_refs(sha256);
        """,
        preserve_transaction=preserve_transaction,
    )
    _migrate_messages_source_schema(conn)
    _migrate_decisions_schema(conn)
    _migrate_backlog_item_links_schema(conn)
    _migrate_dispatch_runs_schema(conn)
    _migrate_handoff_schema(conn)
    conn.execute(
        "INSERT INTO meta(key, value) VALUES ('schema_version', '1') ON CONFLICT(key) DO NOTHING"
    )
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (
            "domain_versions",
            '{"messages":4,"source_provenance":1,"workflow_origin":1,"decisions":6,"agent_rulings":1,"human_actions":3,"agent_notifications":1,"handoffs":1,"backlog":3,"dispatch":4,"agent_instances":1,"review_assurance":2}',
        ),
    )
    if conn.execute("SELECT COUNT(*) FROM events_seen").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO events_seen(last_event_seq, rebuilt_utc) VALUES (0, '1970-01-01T00:00:00Z')"
        )


def _migrate_backlog_item_links_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(backlog_item_links)")]
    if not columns or "link_event_id" in columns:
        return
    conn.executescript(
        """
        ALTER TABLE backlog_item_links RENAME TO backlog_item_links_legacy;
        CREATE TABLE backlog_item_links (
          link_event_id TEXT NOT NULL PRIMARY KEY,
          item_id       TEXT NOT NULL,
          ref_type      TEXT NOT NULL,
          ref_value     TEXT NOT NULL,
          created_utc   TEXT NOT NULL,
          event_seq     INTEGER NOT NULL
        );
        INSERT INTO backlog_item_links(link_event_id, item_id, ref_type, ref_value, created_utc, event_seq)
        SELECT 'legacy:' || event_seq || ':' || item_id || ':' || ref_type || ':' || ref_value,
               item_id, ref_type, ref_value, created_utc, event_seq
        FROM backlog_item_links_legacy;
        DROP TABLE backlog_item_links_legacy;
        CREATE INDEX IF NOT EXISTS idx_backlog_links_ref ON backlog_item_links(ref_type, ref_value);
        """
    )


def _migrate_dispatch_runs_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(dispatch_runs)")]
    if columns and "native_attribution_json" not in columns:
        conn.execute("ALTER TABLE dispatch_runs ADD COLUMN native_attribution_json TEXT")


def _migrate_messages_source_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(messages)")]
    if not columns:
        return
    if "body_authority" not in columns:
        conn.execute(
            "ALTER TABLE messages ADD COLUMN body_authority TEXT NOT NULL DEFAULT 'unknown'"
        )
    if "body_fidelity" not in columns:
        conn.execute("ALTER TABLE messages ADD COLUMN body_fidelity TEXT")
    if "review_envelope_json" not in columns:
        conn.execute("ALTER TABLE messages ADD COLUMN review_envelope_json TEXT")


def _migrate_handoff_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(handoffs)")]
    if columns and "context_json" not in columns:
        conn.execute(
            "ALTER TABLE handoffs ADD COLUMN context_json TEXT NOT NULL DEFAULT '{}'"
        )


def _migrate_human_action_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(human_actions)")]
    if not columns:
        return
    additions = {
        "choice_options_json": "TEXT NOT NULL DEFAULT '[]'",
        "questions_json": "TEXT NOT NULL DEFAULT '[]'",
        "ask_evidence_json": "TEXT NOT NULL DEFAULT '{}'",
        "recommended_choice_id": "TEXT",
        "selected_choice_id": "TEXT",
        "selected_choice_json": "TEXT",
        "selected_answers_json": "TEXT",
    }
    for column, declaration in additions.items():
        if column not in columns:
            conn.execute(
                f"ALTER TABLE human_actions ADD COLUMN {column} {declaration}"
            )


def _migrate_workflow_origin_schema(conn: sqlite3.Connection) -> None:
    for table in ("messages", "backlog_items"):
        columns = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})")]
        if not columns:
            continue
        if "workflow_origin" not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN workflow_origin TEXT")
        if "workflow_origin_valid" not in columns:
            conn.execute(
                f"ALTER TABLE {table} ADD COLUMN workflow_origin_valid INTEGER NOT NULL DEFAULT 1"
            )
        if "workflow_origin_source" not in columns:
            conn.execute(
                f"ALTER TABLE {table} ADD COLUMN "
                "workflow_origin_source TEXT NOT NULL DEFAULT 'none'"
            )


def _migrate_agent_instance_schema(conn: sqlite3.Connection) -> None:
    instance_columns = [row["name"] for row in conn.execute("PRAGMA table_info(agent_instances)")]
    if instance_columns:
        additions = {
            "instance_contract_version": "INTEGER NOT NULL DEFAULT 1",
            "durable_role": "TEXT",
            "role": "TEXT",
            "capabilities_json": "TEXT NOT NULL DEFAULT '[]'",
            "permission_mode": "TEXT",
            "authentication_mode": "TEXT",
            "billing_mode": "TEXT",
            "adapter_trust": "TEXT NOT NULL DEFAULT 'legacy'",
            "session_identity_mode": "TEXT NOT NULL DEFAULT 'legacy'",
            "resumable": "INTEGER NOT NULL DEFAULT 0",
            "concurrent_attachment": "INTEGER NOT NULL DEFAULT 0",
            "terminal_observation": "TEXT NOT NULL DEFAULT 'legacy'",
            "registrar": "TEXT",
            "registration_origin": "TEXT NOT NULL DEFAULT 'legacy'",
            "parent_instance_id": "TEXT",
            "originating_run_id": "TEXT",
            "launch_attempt_digest": "TEXT",
            "last_binding_source": "TEXT",
            "active_launch_run_ids_json": "TEXT NOT NULL DEFAULT '[]'",
            "terminal_outcome": "TEXT",
            "terminal_utc": "TEXT",
        }
        for column, declaration in additions.items():
            if column not in instance_columns:
                conn.execute(
                    f"ALTER TABLE agent_instances ADD COLUMN {column} {declaration}"
                )

    launch_attempt_columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(agent_instance_launch_attempts)")
    ]
    if launch_attempt_columns and "lifecycle_disposition" not in launch_attempt_columns:
        conn.execute(
            "ALTER TABLE agent_instance_launch_attempts "
            "ADD COLUMN lifecycle_disposition TEXT NOT NULL DEFAULT ''"
        )

    message_columns = [row["name"] for row in conn.execute("PRAGMA table_info(messages)")]
    if message_columns:
        if "sender_instance_id" not in message_columns:
            conn.execute("ALTER TABLE messages ADD COLUMN sender_instance_id TEXT")
        if "recipient_instance_ids_json" not in message_columns:
            conn.execute("ALTER TABLE messages ADD COLUMN recipient_instance_ids_json TEXT")

    backlog_columns = [row["name"] for row in conn.execute("PRAGMA table_info(backlog_items)")]
    if backlog_columns and "owner_instance_id" not in backlog_columns:
        conn.execute("ALTER TABLE backlog_items ADD COLUMN owner_instance_id TEXT")

    event_columns = [row["name"] for row in conn.execute("PRAGMA table_info(backlog_events)")]
    if event_columns and "actor_instance_id" not in event_columns:
        conn.execute("ALTER TABLE backlog_events ADD COLUMN actor_instance_id TEXT")


def _migrate_dispatch_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(dispatch_policies)")]
    if columns:
        additions = {
            "runtime_profile_revision_json": "TEXT NOT NULL DEFAULT '{}'",
            "retry_exhausted_run_id": "TEXT",
            "retry_exhausted_utc": "TEXT",
        }
        for column, declaration in additions.items():
            if column not in columns:
                conn.execute(
                    f"ALTER TABLE dispatch_policies ADD COLUMN {column} {declaration}"
                )


def _migrate_decisions_schema(conn: sqlite3.Connection) -> None:
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(decisions)")]
    if columns and "tier_valid" not in columns:
        conn.execute("ALTER TABLE decisions ADD COLUMN tier_valid INTEGER NOT NULL DEFAULT 1")
    if columns and "applicability_scope" not in columns:
        conn.execute(
            "ALTER TABLE decisions ADD COLUMN applicability_scope TEXT NOT NULL DEFAULT 'manual'"
        )
    verification_columns = [
        row["name"] for row in conn.execute("PRAGMA table_info(decision_verifications)")
    ]
    if verification_columns and "execution_mode" not in verification_columns:
        conn.execute(
            "ALTER TABLE decision_verifications "
            "ADD COLUMN execution_mode TEXT NOT NULL DEFAULT 'legacy_shell'"
        )
    if verification_columns and "argv_json" not in verification_columns:
        conn.execute("ALTER TABLE decision_verifications ADD COLUMN argv_json TEXT")
    if verification_columns and "definition_json" not in verification_columns:
        conn.execute("ALTER TABLE decision_verifications ADD COLUMN definition_json TEXT")
    if verification_columns and "last_binding_json" not in verification_columns:
        conn.execute("ALTER TABLE decision_verifications ADD COLUMN last_binding_json TEXT")


def _quoted_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def reset_schema(
    conn: sqlite3.Connection,
    *,
    preserve_transaction: bool = False,
) -> None:
    """Replace the disposable projection schema, including unowned legacy objects."""

    rows = conn.execute(
        "SELECT type, name FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' AND type IN ('trigger', 'view', 'index', 'table') "
        "ORDER BY CASE type "
        "WHEN 'trigger' THEN 1 WHEN 'view' THEN 2 WHEN 'index' THEN 3 ELSE 4 END, name"
    ).fetchall()
    for row in rows:
        object_type = str(row["type"]).upper()
        name = _quoted_identifier(str(row["name"]))
        conn.execute(f"DROP {object_type} IF EXISTS {name}")
    initialize_schema(conn, preserve_transaction=preserve_transaction)


def get_last_event_seq(conn: sqlite3.Connection) -> int:
    initialize_schema(conn)
    row = conn.execute("SELECT last_event_seq FROM events_seen LIMIT 1").fetchone()
    return int(row["last_event_seq"]) if row else 0


def set_last_event_seq(conn: sqlite3.Connection, event_seq: int, rebuilt_utc: str) -> None:
    conn.execute("DELETE FROM events_seen")
    conn.execute(
        "INSERT INTO events_seen(last_event_seq, rebuilt_utc) VALUES (?, ?)",
        (event_seq, rebuilt_utc),
    )


def set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return str(row["value"]) if row is not None and row["value"] is not None else None


def json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def json_loads(value: str | None, default: Any) -> Any:
    if value is None or value == "":
        return default
    return json.loads(value)


def resolve_decision(conn: sqlite3.Connection, identifier: str) -> str | None:
    if identifier.startswith("dec_"):
        row = conn.execute(
            "SELECT dec_ulid FROM decisions WHERE dec_ulid = ?", (identifier,)
        ).fetchone()
        return str(row["dec_ulid"]) if row else None
    row = conn.execute(
        "SELECT dec_ulid FROM decision_aliases WHERE human_id = ? ORDER BY is_primary DESC",
        (identifier,),
    ).fetchone()
    return str(row["dec_ulid"]) if row else None


def resolve_message(conn: sqlite3.Connection, identifier: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM messages WHERE id = ?", (identifier,)).fetchone()


def resolve_agent_instance(conn: sqlite3.Connection, identifier: str) -> sqlite3.Row | None:
    direct = conn.execute("SELECT * FROM agent_instances WHERE id=?", (identifier,)).fetchone()
    if direct is not None:
        return direct
    alias = conn.execute(
        "SELECT instance_id FROM agent_instance_aliases WHERE label=?",
        (identifier.strip().lower(),),
    ).fetchone()
    if alias is None:
        return None
    return conn.execute(
        "SELECT * FROM agent_instances WHERE id=?", (alias["instance_id"],)
    ).fetchone()


def body_from_message_row(row: sqlite3.Row) -> str:
    meta = json_loads(row["meta_json"], {})
    return str(meta.get("body", ""))


def fetch_message_body(conn: sqlite3.Connection, message_id: str) -> str | None:
    row = resolve_message(conn, message_id)
    if row is None:
        return None
    return body_from_message_row(row)


def canonical_table_dump(conn: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    # Transfer ordinary SQLite scalar rows in one result. Keep sorting and the
    # canonical JSON/hash in Python: SQLite's JSON rendering of REAL values is
    # not necessarily bit-equivalent to sqlite3's Python float transport.
    columns = tuple(column[0] for column in conn.execute(f"SELECT * FROM {table} LIMIT 0").description)
    names = tuple('"' + name.replace('"', '""') + '"' for name in columns)
    supported = " AND ".join(
        f"typeof({name}) IN ('null', 'integer', 'text')" for name in names
    )
    serialized = ", ".join(names)
    sql = (
        "SELECT SUM(CASE WHEN NOT (" + supported + ") THEN 1 ELSE 0 END), "
        "json_group_array(CASE WHEN " + supported + " THEN json_array("
        + serialized + ") ELSE NULL END) FROM " + table
    )
    try:
        unsupported_count, payload = conn.execute(sql).fetchone()
    except sqlite3.OperationalError as exc:
        if str(exc) not in (
            "no such function: json_array",
            "no such function: json_group_array",
        ):
            raise
        return _legacy_canonical_table_dump(conn, table)
    if unsupported_count:
        return _legacy_canonical_table_dump(conn, table)
    try:
        values = json.loads(payload)
    except json.JSONDecodeError:
        return _legacy_canonical_table_dump(conn, table)
    natural = _natural_order_key(table)
    return sorted(
        (dict(zip(columns, row, strict=True)) for row in values),
        key=lambda row: tuple(row[key] for key in natural),
    )


def _legacy_canonical_table_dump(conn: sqlite3.Connection, table: str) -> list[dict[str, Any]]:
    rows = conn.execute(f"SELECT * FROM {table}").fetchall()
    natural = _natural_order_key(table)
    return [
        {key: row[key] for key in row.keys()}
        for row in sorted(rows, key=lambda row: tuple(row[key] for key in natural))
    ]


def dump_all_tables(conn: sqlite3.Connection) -> dict[str, list[dict[str, Any]]]:
    return {table: canonical_table_dump(conn, table) for table in ALL_TABLES}


def _natural_order_key(table: str) -> tuple[str, ...]:
    return {
        "mcp_dispatch_start_operations": ("event_seq", "parent_id"),
        "external_native_attribution_handshakes": ("event_seq", "event_id"),
        "external_native_attribution_events": ("event_seq", "event_id"),
        "external_native_attribution_active": ("binding_id",),
        "external_native_attribution_active_responses": (
            "store_id", "provider_namespace", "response_ref_digest",
        ),
        "agent_instances": ("created_event_seq", "id"),
        "agent_instance_aliases": ("label",),
        "agent_instance_launch_attempts": ("event_seq", "digest"),
        "agent_instance_launch_runs": ("bound_event_seq", "run_id"),
        "messages": ("event_seq", "id"),
        "request_lifecycle": ("activity_event_seq", "request_id"),
        "message_refs": ("message_id", "ref_type", "ref_value"),
        "message_source_context_refs": ("message_id", "ref_index"),
        "message_causal_edges": ("message_id", "edge_index"),
        "message_source_selection": ("message_id",),
        "events_seen": ("last_event_seq",),
        "meta": ("key",),
        "decisions": ("event_seq", "dec_ulid"),
        "decision_aliases": ("human_id", "dec_ulid"),
        "decision_globs": ("dec_ulid", "pattern", "kind"),
        "decision_checks": ("dec_ulid", "check_name"),
        "decision_verifications": ("dec_ulid", "command"),
        "decision_assumptions": ("dec_ulid", "assumption_id"),
        "decision_evidence": ("dec_ulid", "evidence_kind", "ref_value"),
        "decision_contract_documents": ("dec_ulid", "ordinal"),
        "decision_references_in_code": (
            "dec_ulid",
            "file_path",
            "line_start",
            "line_end",
            "reference_form",
        ),
        "decision_tags": ("dec_ulid", "tag"),
        "agent_rulings": ("event_seq", "ruling_id"),
        "agent_ruling_revisions": ("event_seq", "ruling_id", "revision_number"),
        "agent_ruling_events": ("event_seq", "event_id"),
        "human_action_configuration": ("singleton_id",),
        "human_action_writer_capability": ("singleton_id",),
        "human_action_writer_capability_events": ("event_seq", "event_id"),
        "human_action_configuration_revisions": ("event_seq", "revision_sha256"),
        "human_actions": ("event_seq", "action_id"),
        "human_action_revisions": ("event_seq", "action_id", "revision_number"),
        "human_action_curations": ("event_seq", "action_id", "curation_number"),
        "human_action_events": ("event_seq", "event_id"),
        "human_action_delegations": ("event_seq", "request_id"),
        "agent_outcome_notifications": (
            "projected_event_seq",
            "notification_id",
        ),
        "agent_outcome_notification_receipts": (
            "event_seq",
            "receipt_id",
        ),
        "handoffs": ("event_seq", "handoff_id"),
        "handoff_references": ("handoff_id", "relation", "ref_index"),
        "backlog_items": ("event_seq", "id"),
        "backlog_item_links": ("event_seq", "link_event_id"),
        "backlog_events": ("event_seq", "event_id"),
        "dispatch_policies": ("event_seq", "policy_id"),
        "dispatch_runs": ("run_id",),
        "dispatch_leases": ("lease_id",),
        "governing_delivery_evidence": ("event_seq",),
        "review_assurances": ("event_seq", "assurance_id"),
        "review_assurance_lifecycle": ("assurance_id", "lifecycle_version"),
        "assurance_artifact_refs": ("assurance_id", "ref_index"),
    }[table]


def resolve_dispatch_run(conn: sqlite3.Connection, identifier: str) -> str | None:
    """Resolve a run identifier to a ``run_id``. Accepts a full ``run_<ulid>`` or a unique suffix."""
    row = conn.execute(
        "SELECT run_id FROM dispatch_runs WHERE run_id = ?", (identifier,)
    ).fetchone()
    if row is not None:
        return str(row["run_id"])
    matches = conn.execute(
        "SELECT run_id FROM dispatch_runs WHERE run_id LIKE ? ORDER BY run_id",
        (f"%{identifier}",),
    ).fetchall()
    if len(matches) == 1:
        return str(matches[0]["run_id"])
    return None
