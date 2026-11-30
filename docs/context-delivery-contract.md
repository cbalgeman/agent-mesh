# Canonical context delivery contract

For intentional cross-session work resume, use the separate bounded handoff
domain documented in `docs/domains/handoffs.md`. The context bootstrap reports
managed-contract and lifecycle freshness; a handoff records the objective,
verified work, exact stop line, and next safe action. Neither mechanism captures
or restores a provider transcript, and neither requires a hook for correctness.

Agent Mesh exposes a zero-hook bootstrap boundary for harnesses that need to
discover canonical repository state without copying decision meanings into
prompts, hooks, or model memory:

```bash
agent-q context bootstrap --pretty
```

The command is bounded, mutation-free, provider-neutral, and project-private.
It does not install integration files, launch a model, restore a provider
context window, accept a decision, or claim that an installed harness invokes
any lifecycle event.

## Exit contract

| Exit | Meaning |
|---|---|
| `0` | Bootstrap retrieval is complete. Delivery capabilities may still all be `unreported`. |
| `2` | An explicit prior cursor, self-report, or mapping fixture is invalid. Standard output is empty. |
| `3` | Canonical retrieval, fixed-target inspection, or bounded output is unavailable or incomplete. The JSON envelope says why. |

`complete` describes bounded retrieval only. It is independent of managed
contract health, protocol availability, and harness delivery state. Missing
optional lifecycle integration does not change `agent-mesh adopt --check`
health or its exit code.

## Contract-document delivery (D034)

The Agent Mesh decision register's D034 binds governing document bytes to an
exact decision revision, separately from evidence. Production authoring still
emits V7. This reader can replay the exact `agent-mesh.decision.v8` discriminator
and its sorted, unique `contract_documents` bindings; integer `8` is unsupported.
New V8 fixtures are compatibility tests, not permission to enable V8 writers.

Consumers explicitly select the versioned metadata contract:

```bash
agent-q decisions preflight --path src/example.py --json --contract-documents-v1
agent-q packet --id <exact-message-ID> --contract-documents-v1
```

These return `agent-mesh.decision-context.v2` and
`agent-mesh.message-packet.v2` (packet version 2), respectively, with nested
`agent-mesh.contract-document-context.v1` metadata. The flag is a consumer's
explicit compatibility declaration; it does not prove a runtime has loaded
the governing text. Existing callers without this declaration get incomplete
preflight or packet refusal if selected documents require the new semantics.
The CLI returns exit 3 for incomplete/unavailable contract context. Preflight's
metadata flag requires JSON; old text/digest/hooks do not silently drop contracts.

Preflight uses only its existing path-selected decisions. Packet lookup uses
only typed decision references on the selected message, resolves each uniquely
in the same snapshot, and does not establish path applicability. Unresolved,
ambiguous, and omitted references make packet context incomplete.

Each document identifies the owning decision, exact revision digest, path,
bound file digest, lifecycle status, and observed read status. Status is one of
`matching`, `changed`, `missing`, `unsafe`, `unreadable`, or `omitted`. Only
`matching` is consumable. File changes never change the accepted decision's
revision digest. Valid empty bindings are complete; failed or omitted bindings
are never an empty-success result. Shared file reads are deduplicated while
preserving all owning decision revisions.

Metadata verification is limited to 64 document entries, 256 KiB per file,
1 MiB aggregate file bytes, and a one-second cooperative read deadline.
Each canonical V8 revision admits at most 32 bindings and 4,096 UTF-8 bytes
per document path; output limits apply across all selected revisions.
Every path component is opened without following symlinks; only stable regular
UTF-8 files are accepted. OS system calls themselves cannot be preempted by this
deadline. The existing bounded preflight JSON envelope still applies.

Discovery returns metadata only. Its closed `retrieval_status` is `available`
(matching and within the text limit), `over_limit` (matching but too large),
`unavailable` (file verification failed), or `unsupported` (no bound repository
and store capability). Only `available` includes a derived `retrieval_argv`.
Run argv as an argument array, without shell interpolation. It includes an
absolute repository root and exact store ID, so the current directory cannot
silently redirect the read. Metadata completeness does not mean text delivery.

`agent-q decisions contract-text` requires `--repo`, `--store-id`, `--decision`,
`--decision-revision-sha256`, `--path`, `--sha256`, and `--json`. It resolves only
the current canonical decision ID and revision, then requires exact binding
membership before opening a file. The root must be the canonical absolute
project root; subdirectories, symlink spellings, and store mismatches fail.
The command uses one verified snapshot and one stable no-follow file read.
It returns `agent-mesh.contract-document-text.v1`, one complete UTF-8 document,
and snapshot provenance. The limits are 64 KiB file/aggregate bytes, 512 KiB
serialized JSON, and a one-second cooperative document-read deadline. Snapshot
loading separately allows at most 64 MiB of canonical source, 50,000 events, and
a 30-second cooperative deadline; the response reports these budgets separately. `--max-bytes` may
lower the file limit. JSON escaping counts toward the output limit. Overflow
fails atomically; a truncated prefix is never returned as complete text.

Successful retrieval exits 0. Unavailable, stale, unsafe, or omitted retrieval
exits 3 with `complete:false`, a reason code, and no `text` member. Invalid
selectors or missing required options exit 2 without document content.
Proposed, rejected, and retired revisions can be retrieved for review. The
response reports `decision_status`, `normative` (accepted/in-force only), and
`applicability_evaluated:false`; retrieval never establishes path applicability.

Message authors may explicitly attach current-project decisions using repeatable
`--decision-ref D034` on request, reply, respond, and promoted request/response
commands. This creates a typed decision reference. Ordinary `--ref` strings and
decision IDs mentioned in prose retain their old semantics. Only references on
the selected message select packet contract documents.
No document content, linked file, command, or embedded instruction is executed.
Output remains project-private. Installed reader/consumer checks precede any
future writer enablement; all shared-store readers must support V8 before its
first event, after which a V7 downgrade is unsupported.

## Bootstrap envelope

`agent-mesh.context-bootstrap.v1` contains:

- canonical repository provenance from one stable, fully hash-chain-verified
  `events.jsonl` snapshot;
- bounded inspection of only `AGENTS.md` and `CLAUDE.md`;
- the full managed-contract body SHA-256 plus its 12-character display digest;
- a structured freshness cursor and optional comparison;
- a compact protocol-discovery pointer and explicit non-claims;
- a delivery self-report and, only when a validator ran, a separate
  point-in-time verification receipt;
- bounded warnings and diagnostics.

It never includes decision prose, copied decision glosses, provider prompts,
provider session identifiers, credentials, or hand-maintained project-domain
values. Retrieve decision meaning with `agent-q decisions preflight` and
resolve cited records with `agent-q refs resolve`.

Structured rules use the separate bounded
`agent-mesh.decision-invariant-projection.v1` contract described in
`docs/domains/decision-invariants.md`. Its adapter-local epoch receipts prevent
unchanged rules from being injected repeatedly, while every resume, fork, fresh
worker, clear, or completed compaction requires acknowledged rehydration before
required work continues. This does not turn a static lifecycle mapping into a
verified delivery claim.

For an exact current checkpoint, `agent-q context rehydrate` emits the compact
`agent-mesh.invariant-rehydration-packet.v1` view prescribed by D022. Select one
checkpoint by exact handoff ID, unambiguous lane, or linked work; repeat
`--path` to use an exact planned-path rule scope. The packet keeps only the
objective, stop line, in-force rule lines, active ruling and assumption
references, unresolved linked human actions, freshness, omission metadata, and
follow-up argv. It does not load full bodies, rationale, transcripts, logs, or
unrelated history.

The envelope is `project_private`. Its hashes are comparison metadata, not
secrets, signatures, credentials, nonces, or authorization. They can
fingerprint a repository and should not be copied into a public prompt or log.

## Fixed-target inspection

The bootstrap inspector never calls the recursive legacy-conflict scan. It
performs fixed, no-follow reads of `AGENTS.md` and `CLAUDE.md`, with before and
after file-identity checks. An `lstat` existence check on `.claude` determines
whether `CLAUDE.md` is required; the directory is never traversed.

Each target records:

```json
{
  "target": "agents",
  "path": "AGENTS.md",
  "required": true,
  "status": "current",
  "content_sha256": "<64 lowercase hex or null>"
}
```

Statuses are `current`, `missing`, `stale`, `malformed`, `unsafe`,
`unreadable`, `oversize`, or `changing`. Unsafe, unreadable, oversize, or
changing required targets make the bootstrap incomplete. `missing` and `stale`
are successfully observed states; managed-contract health reports them
separately.

An incomplete fixed-target inspection emits `freshness.cursor=null` and
`freshness.comparison=null`; it never reports `unchanged`. Platforms without a
safe no-follow open primitive fail closed as `unsafe` instead of falling back
to a race-prone ordinary open.

Ceilings are 1 MiB per target, 2 MiB total, three stability attempts, and two
seconds of fixed-target inspection within the overall command deadline.

## Freshness cursor

The cursor schema is `agent-mesh.context-bootstrap-cursor.v1`; its domain is
`agent-mesh.context-bootstrap.freshness`. It contains only closed fields:

- `store_id`;
- `event_seq`;
- `source_log_sha256`;
- `tail_event_sha256` computed from the exact stable event bytes verified by
  the full hash-chain walk;
- managed-contract body SHA-256 and fixed target requiredness, status, and
  content SHA-256;
- `cursor_sha256`.

The cursor hash is:

```text
SHA256(
  UTF8("agent-mesh.context-bootstrap.freshness")
  + NUL
  + canonical_json(cursor_without_cursor_sha256)
)
```

Canonical JSON uses UTF-8, sorted keys, fixed compact separators, and rejects
non-finite numbers. A prior cursor is limited to 16 KiB and rejects duplicate
or unknown fields, invalid types or lowercase digests, excessive JSON nesting,
and a mismatched self-hash. At `event_seq=0`, the source hash must be SHA-256 of
the empty log and the tail must be the canonical sentinel hash.

Compare with a saved cursor:

```bash
agent-q context bootstrap --prior-cursor .private/agent-mesh-cursor.json --pretty
```

Comparison produces `refresh_required`, ordered `reasons`, and
`prefix_proven`. Reasons are:

- `unchanged`;
- `store_mismatch`;
- `canonical_state_advanced`, only when the prior tail matches the current
  verified successor record's `prev_event_hash`;
- `canonical_state_rolled_back`;
- `canonical_history_changed` for same-height or non-prefix divergence;
- `contract_changed`, independently added when managed-contract or fixed-target
  evidence changes.

Every canonical event conservatively changes freshness. The comparison proves
only what follows from the current verified snapshot and forgeable prior
metadata.

## Delivery self-report

A harness may supply a bounded closed self-report:

```bash
agent-q context bootstrap --report .private/context-delivery-report.json
```

The `agent-mesh.context-delivery-report.v1` input contains an adapter ID and
version plus zero or more capability entries. Self-reported states are only
`unsupported` or `reported`; omitted capabilities normalize to `unreported`.
Input that claims `verified`, includes fingerprints or scopes, attaches a
receipt, or adds unknown fields is invalid.

The fixed capability vocabulary is:

```text
session_bootstrap
task_preflight
pre_edit
pre_write
resume_refresh
compaction_refresh
reference_resolution
change_review
```

`reported` is not evidence that an installed lifecycle event ran. `verified`
is reserved for validator-produced installed-vertical evidence; this first
slice makes no installed-provider claim.

The default envelope leaves `protocols=[]` and carries only
`protocol_discovery.argv=["agent-q","context","bootstrap","--full"]`. This
keeps the byte-identical manual out of ordinary startup and rehydration. In
explicit `--full` mode, the `protocols` array is the portable command-discovery
seam. Every
capability has a closed `protocol_id`, argv prefix, complete-versus-prefix
classification, input transport and schema, required dynamic arguments, and
output schema. These records prevent each harness from rediscovering the CLI
mapping, but do not prove that the harness invokes it.

The catalog also exposes five explicit operations: `checkpoint_save`,
`checkpoint_resume`, `human_action_context`, `agent_rulings`, and `decision_rules`.
There are thirteen command protocols and eight lifecycle capabilities. The five
operations are discoverable without claiming any additional installed hooks.
Needs You context requires `--recipient` as well as an exact work, lane, or source
selector. Checkpoint save requires a stable operation key and the closed authored
input described in `docs/domains/handoffs.md`; resume requires an exact checkpoint
or lane/work selection. Agents use their own bound public instance handle on
these commands. Managed contract version 9 teaches this single-checkpoint workflow
to providers that load `AGENTS.md` or its managed Claude compatibility target.

## Caller-invoked Needs You upkeep

The reviewed source candidate expands CLI bootstrap's existing `start_here`
step 4 with upkeep at meaningful lane/work boundaries: start/resume, material progress, a human response, linked-work
completion, source change, replacement and checkpointing. This expanded
bootstrap guidance is not yet installed in the local CLI; the existing commands
below are usable now. Use current exact-linked
MCP data already available, or the existing same-project, recipient-scoped
`human-actions context` reads for the exact work/source/lane. The pending form
and `--state resolved` form are separate snapshot observations, never an atomic
combined queue. Exact known-ID `human-actions show <ACTION-ID> --history --json`
is a detail fallback, not permission to widen discovery.

Consume canonical answers and provenance without human re-paste; reconcile only
affected asks under existing authority and exact revision checks. Preserve pins,
terminal answers and source meaning. Do not auto-repin, expire by age, answer or
approve for the human. Keep unresolved dependencies and incomplete current scope
in the checkpoint. A scoped no-op is not whole-queue freshness or a last-curated
receipt. See `docs/domains/human-actions.md` for the normal operating loop and
bounded-read distinctions, including why authored-pending is not a response feed.

This is guidance and portable command discovery, invoked by the caller. It adds
no protocol, installed hook, scheduler, model call, automatic sweep, measured
adoption, writer activation or execution authority. The existing envelope,
protocol schemas/count and explicit omission behavior are unchanged.

## Static mapping fixtures and receipts

The installed package includes closed built-in schema fixtures for Claude,
Codex through Hermes, and a generic local harness:

```bash
agent-q context bootstrap --builtin-mapping claude --pretty
```

The GitHub repository also publishes matching reviewable JSON examples under
`examples/context-delivery/`; those paths are not required by wheel-only
installations. `--mapping <path>` validates one of those exact closed fixture
definitions.

Each `agent-mesh.context-delivery-mapping.v1` fixture lists every capability
exactly once and uses argv from a fixed provider-neutral allowlist. It cannot
contain a shell command, environment assignment, path, decision ID or meaning,
mutable project value, credential, prompt, or provider session reference.

Agent Mesh hashes the exact stable fixture bytes, independently fingerprints
the installed context-delivery validator artifact, and emits a separate
`agent-mesh.context-delivery-verification.v1` schema-fixture receipt with a UTC
time, separate fixture and adapter fingerprints, named closed-schema,
capability-command-binding, fixture-fingerprint, and adapter-fingerprint
checks, and an evidence hash. Callers cannot supply either receipt fingerprint.
The receipt verifies mapping schema only. Its verified-capability list is
empty, its runtime is null, and it is not accepted later as continuing proof.

Installed-vertical verification, persistent receipts, runtime-driver coupling,
automatic installation, and mandatory enforcement are deliberately deferred.

## Global bounds and limitations

- canonical snapshot: 64 MiB, 50,000 events, 10 seconds;
- prior cursor: 16 KiB;
- report or mapping fixture: 64 KiB;
- rendered JSON: 256 KiB;
- all explicit files use stable, no-follow reads.

The command detects stale context only when invoked. It cannot erase stale
provider context, interpret surrounding prose, guarantee a model read the
result, or compensate for lifecycle events a harness does not expose. The
supported baseline remains the managed contract plus explicit CLI retrieval;
hooks and adapters are optional delivery conveniences.

## Read-only governing bundle preparation (D034 slice 1a)

`agent-q decisions bundle --repo /absolute/project --store-id STORE --json`
composes one noncanonical `agent-mesh.governing-bundle.v1` result. Repeat
`--path` for task paths; optionally supply `--message-ref REQ-ID` and/or the
paired `--review-decision D001 --review-revision-sha256 SHA256`. Repository and
store are exact selectors, without cwd or registry fallback. Metadata is the
default; `--include-text` includes verified UTF-8 text only on complete success.
The command returns 0 for complete, 3 for unavailable/incomplete, and 2 for an
invalid selector.

Preflight always runs, even with no paths, preserving repository-wide rules.
Only the selected message's typed decision references are used; they do not
establish path applicability. Explicit review-subject entries have the separate
`under_review` role. Nonnormative references remain metadata-only, and a failed
input cannot be dropped to recover completeness. Decisions with no documents
remain in `selected_decisions` with exact revisions and lifecycle information.

All selectors use one verified snapshot. One operation-local read session holds
verified buffers for exact path/digest pairs, retains all owners and roles, and
shares file count, byte and deadline accounting between metadata and text
retrieval. Revalidation uses a fresh snapshot and fresh session. It compares
scope and complete semantic identities, including decisions with empty binding
arrays; unrelated log movement alone is not a change in selection. A changed
selection is `stale`, with bounded old/new identity details and no text. A
bundle proves verification at its recorded check point, not later freshness.

Default bounds are 64 distinct bindings, 64 physical reads, 512 selected
source/decision pairs, 64 KiB normalized inputs, 64 KiB per text file and unique
aggregate text, 1 MiB metadata-verification reads, and 512 KiB actual encoded
JSON (including repeated text). A single 2-second cooperative file deadline is
separate from the existing 64 MiB / 50,000-event / 30-second snapshot budget.
No partial text is returned after any failure or overflow. Cooperative deadlines
cannot interrupt a blocked operating-system read. Byte limits are not token
estimates.

`bundle_sha256` binds schema, inputs, snapshot identity, selected revisions,
roles/owners/statuses, verified text digests and fixed limits. It excludes text
presentation and volatile timing/checkpoint fields, so metadata and text views
have the same identity at the same snapshot. It is evidence, not an approval or
execution grant.

This operation does not launch providers, append events, mutate disk projections,
change runtime profiles, extend dispatch records, or reduce managed instructions.
Canonical delivery receipts, automatic launch integration, acknowledgment and
edit/resume enforcement remain later slices.
