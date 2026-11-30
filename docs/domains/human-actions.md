# Human actions and Needs You

Human actions turn a specific ask for a person into a durable, project-local
record. They are optional and disabled until a human configures them. The
Workbench labels them **Direct asks** inside the broader **Needs You** view.
**Attention** is the independent A0-A4 ordering system shown on those items, not
a second destination. Agents use bounded CLI reads instead of searching chat
transcripts.

## What each kind means

| Kind | Use it when the human needs to | What it does not do |
|---|---|---|
| `information` | Supply a missing fact or preference. | It does not authorize work. |
| `choice` | Select between clearly stated alternatives. | It is not decision approval. |
| `review` | Inspect an artifact or result and respond. | It does not make the reviewed artifact correct. |
| `action` | Perform a human-only operational step. | It does not prove that the step happened. |
| `approval` | Approve one exact native decision revision. | A text response cannot approve a decision. |

Each action has one configured human recipient, one concise ask, a reason, the
consequence of waiting, and one exact version-bound source. A recommendation is
advice, not an answer. Agent assumptions are visibly labelled and bounded.

For the current v1 submission contract, put the **complete exact command** in
one inline Markdown code span in the ask or recommendation, with explanations
outside the backticks. Workbench renders that span as one **Copy code** unit,
without turning paths inside it into individual location buttons. If the command
contains a backtick, use a longer backtick delimiter around the whole command.

Example authored recommendation (a single JSON string):

```json
{"recommendation":"Run `python3 /path/to/project/scripts/report.py --output /path/to/report.txt` then review the output."}
```

The v1 ask, reason, recommendation, and consequence must remain one-line text;
multiline fenced blocks cannot currently be submitted through canonical v1
writers. The renderer can display explicit fenced blocks in compatible display
input, but that is not a supported multiline authoring contract. Multiline
submission and grouped questions require a versioned contract supplement.

**Copy exact request** remains a fallback for an unformatted ask. Legacy inline
command recognition is best-effort; explicit code spans avoid guessing command
boundaries. Copying is not execution; Workbench does not run agent-authored shell
commands on the human's machine.

A `choice` may carry two to eight typed options. Every option has a unique
stable `id`, a short `label`, and a human-readable `description`. When the
author supplies recommendation prose for a typed choice,
`recommended_choice_id` must reference one of those exact IDs. Existing choice
actions without typed options remain valid legacy records.

## Attention order

Attention is independent of project priority, urgency, lifecycle state, and the
work an item blocks.

| Code | Workbench label | Meaning |
|---|---|---|
| `A0` | Immediate | Cannot wait for the next review window. |
| `A1` | Unblock active work | A validated direct blocker stalls admitted work. |
| `A2` | Next review | Ready to decide without a current work stoppage. |
| `A3` | Plan ahead | Needed for upcoming committed work. |
| `A4` | Deferred | Deliberately postponed; a reason is required. |
| unset | Needs triage | Visible immediately but not yet placed. |

An agent may suggest the initial code. Workbench labels it **Suggested** until a
configured curator or the recipient changes it. A human-set code is pinned; an
agent cannot change it until the human releases the pin. Curators can rank and
explain actions only for their configured recipients. They cannot answer,
resolve, approve, delegate, or expand their own authority.

Suggest A0 proactively when known facts warrant it, not to meet a quota or from
`blocking_now` alone. A validated direct blocker on admitted work that can wait
until the next review is A1.

Hypothetical A0 content fragment (not a current ask):

```json
{
  "ask": "Confirm renewal of the test certificate.",
  "consequence": "Missing the provider cutoff cancels the booked test slot.",
  "initial_attention": {
    "code": "A0",
    "reason": "Known provider cutoff: 2026-11-20 10:00 PST; next review: 2026-11-20 14:00 PST."
  }
}
```

Pending direct asks use the same ranked order in `agent-q human-actions list`,
selector-bounded `context`, and Workbench: pins first, effective Attention tier,
positive curator order keys before unpositioned unpinned asks, then the stored
key, creation time, and stable project/record identity. Unset pending direct asks
rank in A2 while their authored code remains unset (`Needs triage`). Updates do
not reset creation age. Private urgency/newest/oldest sorts do not change this
canonical order or pin/edit semantics.

The full pending list and `context` add `attention.effective_code` and
`attention.position_within_tier`. The position is one-based within each effective
tier after selectors are applied and before row/byte limits, not a global row
number or `attention.relative_order` (the stored curator order key). Pins count
within their effective tier too. Positions are display metadata, absent from
exact `show` records and canonical projection cursors. Workbench's ranked card
number and placement explanation use that same scoped position; grouping does
not renumber it. Untiered legacy records have no rank. Private sorts show only a
labeled list-row ordinal, never a ranked position; raw curator keys are labeled
as keys, not positions. Optimistic moves withhold rank until a refreshed read.

For comparable positions, select the same recipient and item scope. Workbench's
broader projection can include other record types and registered projects, so
its within-tier positions need not match a CLI list restricted to direct asks.
Candidate-scan, row, or byte limits still report incompleteness; a scoped rank
does not certify that an incomplete scan found every matching ask.

## Enable or disable it

Open Workbench and select the repository. If it has no saved human-action
configuration, its **Needs You** tab shows a one-time **Finish setting up Needs
You** card. Use **Open Needs You settings**, or open **Settings → This project →
Configure Needs You**, and choose:

1. whether the feature is enabled;
2. one or more eligible human recipients;
3. optional active Curator sessions; and
4. whether curators may be notified or awakened.

Saving requires a directly authenticated human identity and the exact current
configuration revision. Existing projects remain disabled by default. The setup
card is derived from that repository's unconfigured state, so each newly added
repository gets its own prompt; it disappears after the human explicitly saves
either an enabled or disabled configuration. It is not a canonical Human Action
and cannot let an agent configure human authority. Disabling does not delete,
move, resolve, or rewrite actions; Workbench warns when pending items exist.
Re-enabling restores the current canonical view.

The configuration is repository-local. While the selected repository changes,
Workbench clears and disables the prior project's controls and names the project
when the new configuration is ready. **Who can receive asks?** deliberately
selects participant identities that represent actual people; AI-agent
participants must not be selected. **Save configuration as** is the person
authorizing this exact configuration revision for the audit record; it does not
route every ask to that person. With one authorized human, Workbench displays
that audit identity without a second selector.

Recipient selection is its own deliberate project mapping. A participant does
not become a recipient because it is first in a list, is a default sender, or
can approve decisions. Conversely, a configured human-action recipient does not
gain decision-approval authority. The Workbench configuration action uses the
existing direct-human control boundary; later responses bind the exact recipient
mapping and configuration revision rather than borrowing decision authority.

### Normal lane/work upkeep

Keep Needs You small, current and quick to work top to bottom through ordinary
lane progress, not a queue-size cap or a new recurring model job. At start or
resume, material progress, a human response, linked-work completion, source
change, replacement, and before checkpointing, reconcile only the affected asks.

1. Select the exact project, recipient and work/source/lane, or known linked
   action IDs. Reuse current exact-linked MCP context when already available.
   Otherwise inspect configured recipients and use the existing scoped reads:

   ```sh
   agent-q --instance <public-handle> human-actions config --json
   agent-q --instance <public-handle> human-actions context --recipient <participant> --work <exact-ID> --json
   agent-q --instance <public-handle> human-actions context --recipient <participant> --work <exact-ID> --state resolved --json
   ```

   Pending and resolved calls are separate snapshot observations, not one atomic
   queue read. For a known linked action needing detail, use `human-actions show
   <ACTION-ID> --history --json` in that same project; do not widen discovery.
2. Consume the canonical response and its provenance directly; do not ask the
   human to re-paste it into a lane. A recorded response does not bypass separate
   execution controls or turn an agent relay into direct-human approval.
3. Keep a needed ask concise: one clear ask, recommendation, what it unblocks,
   and where the reply goes. Use the native decision/backlog Attention object
   when appropriate rather than duplicating it. Keep lower-priority or unready
   work in backlog without creating premature human asks.
4. Clarify, curate or withdraw only affected asks under that operation's current
   authority and current action, curation, configuration and source revision
   witnesses. Task completion or stale evidence alone
   is not permission to retire an ask. Preserve human pins, newer terminal
   answers, and source meaning; never answer or approve for the human, silently
   refresh reference pins, or expire an ask merely because it is old. If current
   authority cannot safely express the change, retain the dependency and route
   it to the authorized author or human instead. A material replacement uses the
   existing original-author/new-ask path; no atomic replacement is promised.
5. Before saving the checkpoint, record the truthful scoped result, remaining
   dependency, and any incomplete read. An unchanged scoped check is not proof
   of whole-queue freshness. Queue-write activity is not a last-curated receipt.

Bounded omission or unavailable context means unknown, not empty or cleaned.
Check complete/status and row/byte omissions; narrow the exact work/source/state
or read known IDs when necessary. `--changed-since-json` compares freshness; it
is not pagination. `authored-pending` is an exact-author pending inventory,
not a curator inventory or response feed. Its separate snapshot-bound paging
contract below does not make recipient context paginated.

### Curator maintenance (D047 role contract v2)

Role maintenance derives authority from the existing human-selected,
recipient-scoped Curator configuration. No second grant list or maintenance
activation setting is added. On a particular installation, the governing policy
must be human-accepted and the automatic technical admission checks below must
pass; source support alone does not establish readiness. An active Curator
may revise or withdraw a still-pending direct AI-authored ask for that Curator's
configured recipient. Removing the Curator, retiring the instance, or disabling
Needs You immediately blocks new maintenance; a committed exact-key retry remains
an immutable receipt read. A public handle alone is never authority.

Maintenance uses `agent-mesh.human-action-maintenance.v2` in mail schema 9. It
requires the current configuration, action, curation, actor, store and source
pins. Revise is limited to appending the server-derived, source-bound
clarification to otherwise byte-identical authored text; ambiguous substantive
rewrites require the original author or a new ask. Withdraw can retire a stale
queued ask without reading private source content. Neither operation answers,
approves, chooses, delegates, edits linked work, nor changes Human Attention.
The unshipped schema-8 grant/capability experiment is rejected, never mapped
to the role-derived authority. Existing v1 configuration and history retain
their original bytes and digest.

MCP target-owned reads require exact `action_ids`; broad source/work/lane
selectors do not expand visibility. Private or missing source data is omitted,
and only withdraw is offered in that case. New writes require an automatic
finite installed-reader fixture proof and a managed service ownership lease;
these technical checks cannot be overridden by agent or human request flags.
Human acceptance of D047 does not establish installed-reader compatibility or
live maintenance readiness; both remain separate deployment checks. The
[2026-10-24 local acceptance report](../reviews/2026-10-24-curator-runtime-diagnosis/independent-current-runtime-acceptance.md)
records one installation's bounded technical-readiness evidence, not readiness
on other machines or sustained queue upkeep.

**Do not wake** is the default. Starting or resuming an idle model is unavailable
unless an installed runtime adapter reports the addressed-instance wake
capability. Wake-capable policies also require nonzero request, interval,
cooldown, and per-delivery bounds. Automatic retry is not enabled.

When the human selects any non-off Curator notification option and the maximum
request count is still zero, Workbench visibly sets a conservative starting
maximum of one request per 3,600-second rolling interval. This prevents a valid
notification choice from failing later with a zero-budget error while leaving
the safe stored default at zero until the human makes that choice. The visible
advanced fields remain editable before saving.

The advanced delivery limits have separate jobs: maximum requests caps the
number of curator deliveries inside the rolling interval; the interval defines
that moving window; cooldown prevents burst requests; and actions per delivery
caps batching so a single request cannot grow without bound. These values are
inactive when **Do not wake** is selected.

The interactive CLI is a lower-level fallback. Inspect the current revision
first:

```bash
agent-q human-actions config --json
agent-mesh human-action configure --by human \
  --expected-revision <sha256> --operation-key <unique-key> \
  --json '{"enabled":true,"recipients":["human"],"curators":[],"wake":{"policy":"off","budget":{}}}'
```

The configuration command requires a real interactive terminal and an explicit
confirmation. Workbench is the normal setup surface.

## Create an action from the CLI

`agent-mesh human-action create --help` lists every authored content field and
the envelope fields supplied by the CLI. `recipient` is authored content and is
required. Select the action schema with `--action-schema`; v1 remains the
default. Do not copy `schema`, `configuration_revision_sha256`,
`operation_key`, or derived revision and authority fields from a query result
back into the content JSON.

The global `--instance` value is the public AI-agent instance handle. The
subcommand's `--from` value, when supplied, is the participant that owns that
instance. Normally omit `--from` when `--instance` is bound; Agent Mesh derives
the participant. Repeating the same bound public handle is treated as redundant
input and still records the owning participant as the canonical actor. An
unrelated participant remains an identity error.

Exact canonical references keep their `revision_sha256`; the writer does not
silently select whatever revision happens to be current. Obtain a copy-ready
digest from `agent-q backlog get BKL-... --json`, `agent-q decisions show
D... --json`, `agent-q human-actions show HAC-... --json`, or an exact
`agent-q search ... --json` result. A1 and `blocking_now` additionally require
at least one `blockers[]` entry. Reference domains use singular canonical
values—`decision`, `backlog`, `request`, `response`, `review_assurance`,
`human_action`, `agent_ruling`, or `handoff`—even though query subcommands such
as `decisions` and `human-actions` are plural.

A complete A1 action payload looks like this:

```json
{
  "recipient": "human",
  "kind": "action",
  "reason": "A human-only credential step blocks admitted work.",
  "ask": "Complete the provider credential grant.",
  "consequence": "The release remains blocked until the grant is recorded.",
  "source_ref": {
    "kind": "canonical_reference",
    "domain": "backlog",
    "public_id": "BKL-...",
    "revision_sha256": "<64 lowercase hex>"
  },
  "blockers": [{
    "blocked_ref": {
      "kind": "canonical_reference",
      "domain": "decision",
      "public_id": "D029",
      "revision_sha256": "<64 lowercase hex>"
    },
    "reason": "D029 implementation cannot continue until the grant is complete."
  }],
  "initial_attention": {
    "code": "A1",
    "reason": "Active admitted work is waiting on this human-only step."
  },
  "urgency": {
    "value": "blocking_now",
    "reason": "The active lane cannot proceed independently."
  }
}
```

For a supported event kind, valid action identity, and object payload, validation
reports independently evaluable field violations together. Structural failures
stop validation first; a single structural error does not establish that the
remaining fields are valid. Actor validation also precedes payload validation.
The author can
therefore correct the reference domain, Attention object, blocker shape, and
typed options in one edit instead of discovering one field per retry. The
canonical append remains all-or-nothing; rejected attempts write no event.
After schema validation, the shared pre-append check requires an enabled
configuration, the exact current `--configuration-revision`, and a recipient in
that configuration. A malformed payload can fail before those state checks.

A `choice` without `choice_options` deliberately requests a free-form answer.
Supply two to eight typed options when the recipient should select one exact
choice. Every option requires `id`, `label`, and `description`:

```json
{
  "choice_options": [
    {
      "id": "approve",
      "label": "Approve",
      "description": "Proceed with the bounded change."
    },
    {
      "id": "defer",
      "label": "Defer",
      "description": "Keep the current behavior for now."
    }
  ],
  "recommendation": "Proceed with the bounded change.",
  "recommended_choice_id": "approve",
  "initial_attention": {
    "code": "A2",
    "reason": "Ready for the next review window."
  }
}
```

### Private evidence on a question

Open an existing evidence-bearing Direct ask in Needs You to view its images,
recordings or prose comparison. These questions use action schema
`agent-mesh.human-action.v3`.

In this portable build, the following operations return
`HUMAN_ACTION_EVIDENCE_WRITE_DISABLED`:

- Creating or revising an evidence-bearing v3 ask.
- Submitting a new ordinary response or resolution for an evidence-bearing v3 ask.

Enabling v2 authoring does not enable v3 ask creation, revision, new responses
or new resolutions.

The staged `human-action create` and `human-action revise` formats use
`--action-schema agent-mesh.human-action.v3` with the arguments below. These
flags describe the format. Their presence in help does not enable authoring.

| To attach | Arguments |
|---|---|
| A screenshot or recording | Repeat `--media PATH` for each PNG, JPEG or QuickTime MOV. |
| A prose comparison | Use `--text-diff reviews/prose.json --artifact-revision draft-2`. The producer supplies the ordered paragraphs and their word-level changes in `text_diff.v1`. |
| Images compared in the diff | Add `--text-diff-asset PATH` for each project-relative image used on either side. The list of paths in the producer document alone gives no access to their bytes. |

Media selected by an author is copied into the owning project's private
attachment directory. The question records labels, file types, sizes and
SHA-256 hashes. A prose diff stays at its project-relative path. Its exact
JSON bytes, producer revision and selected image hashes are bound to the
question revision. Paths and labels in the question are private project
metadata. Sharing just the event log does not transfer privately stored media.

The staged Workbench authoring UI selects media in **Prepare a concrete ask**
on a backlog item. The picker and submit operation require the evidence
writer capability. Files attached to a human reply follow the separate reply
workflow. For a recording, browser playback depends on the codec inside the
MOV. A QuickTime MOV encoded with H.264 played in the Chrome test fixture.

If an evidence file is unavailable, restoring the exact file allows you to
review it again. Restoring a file does not enable a new response or revision.
A supported exact-key retry may return the receipt for an earlier committed
operation. That confirms the earlier result and does not submit a new answer.
For an approval ask, open **Review linked decision** and use the native approval
control in Decisions. That remains a separate path from an ordinary response.

## Read and resume context

The default CLI read is ten rows; the maximum is twenty rows and 8 KiB:

```bash
agent-q human-actions list --recipient human --json
agent-q human-actions list --recipient human --limit 20 --format digest --json
agent-q human-actions show HAC-... --history --json
agent-q human-actions context --recipient human --work BKL-... --json
agent-q human-actions context --recipient human --source REQ-... --json
```

`context` requires at least one exact `--work`, `--lane`, or `--source`
selector. A missing or invalid selector never widens into the recipient's whole
queue. Its cursor supports a deterministic `--changed-since-json` read; an
unchanged result returns no repeated action bodies. Workbench uses the same
cursor behavior to refresh visible local actions without a model call or manual
reload. Registered-project mode reads only the explicit machine registry, never
crawls directories, never writes an aggregate store, and reports unavailable or
disabled projects separately from an empty result.

For a low-token queue scan, `human-actions list --format digest` preserves
the v1 digest shape for v1-only results. When v2 actions are in the selected
result, the versioned digest adds each action schema, grouped-question count,
and exact `agent-q human-actions show <id> --json` read route. Each ask is
single-line and bounded to 100 characters; row and byte completeness fields remain in
the JSON envelope. Use `human-actions show` or selector-bounded `context` for
the exact references, hashes, evidence, and revision detail; the digest does
not replace them.

Both default digest versions retain their exact item fields and text columns:
no placement fields are added. For a compact pending queue with scoped positions,
opt in to `--format ranked-digest` on either `list` or `context`. It uses the
separate `agent-mesh.human-action-ranked-digest.v1` envelope. Each item includes
the compact versioned digest fields (`id`, `kind`, authored `code`, `pinned`,
100-character single-line `ask`, action `schema`, `question_count`, `exact_read`),
plus `effective_code` and `position_within_tier`. A grouped choice occupies one
position, not one per question. An unset authored code remains `Needs triage`
but has effective tier A2. The stored curator `relative_order` key is not exposed
as a position or included in this compact format.

`ranking.scope` explicitly identifies the store, recipient, pending state and
all selectors. Positions are one-based within each effective tier, after those
selectors and before row/byte limits; they are not global queue positions.
`ranking.position_basis` records that rule. With a complete candidate scan,
`ranking.position_status` is `complete_scope`, even when output rows are omitted
by the row/byte budget. When the 500-candidate scan is incomplete, it is
`scanned_candidates_only` and `ranking.candidate_scan_complete` is false:
positions are provisional within the scanned subset, not certified positions
in the whole selected queue. `complete`, `omitted` and `diagnostics` retain their
bounded-read meaning; omission counts cover known scanned matches only, not an
invented total of unseen matches. An empty incomplete scan is not an empty queue.

The ranked digest keeps pending as the default and rejects `--state resolved`
or `--state withdrawn` with exit 2 before reading the store; historical actions
have no current rank. Existing `full` and `digest` historical reads are unchanged.
For `context`, the same canonical cursor works across full and compact formats:
an unchanged cursor suppresses item bodies, and an incompatible cursor withholds
items with `ranking.position_status=unavailable`, a freshness status and a
diagnostic (exit 3). Ranked digest computes the fresh-read row/byte budget under
the CURRENT request limits before suppressing unchanged bodies. Omission counts
and complete/incomplete status describe those current limits, not the prior
read's limits or the number of suppressed bodies. Suppressed unchanged bodies
are not counted as omissions. An unchanged cursor is not proof that a truncated
queue was fully read: raising limits with the same cursor can return exit 0,
zero omissions and no bodies. After raising `--limit` or `--max-bytes`, make a
fresh read without `--changed-since-json` to retrieve those bodies for that scope;
neither an incompatible cursor nor omissions certify that nothing needs attention.

From your project checkout, list pending direct asks for its configured
recipient (here, `human`):

```bash
agent-q human-actions list --recipient human --format ranked-digest --limit 20 --json
```

Substitute that checkout's configured recipient if different. For a scoped
`context` read, supply an exact `--lane`, `--work` or `--source` selector rather
than treating the project name as a lane alias. The command is read-only.
Without `--json`, ranked-digest prints the
scope, rank basis/status and `freshness=<status>` (including `freshness=unchanged`
when bodies are suppressed) before compact rows with labeled
`effective_attention` and `position_within_tier` columns. Exit 0 means complete;
exit 3 means bounded/incomplete. Use full output for detailed placement metadata:

```bash
agent-q human-actions list --recipient human --source BKL-... --format full --json
agent-q human-actions context --recipient human --work BKL-... --json
```

Without `--json`, full ranked output appends labeled `effective_attention`,
`position_within_tier`, and `relative_order` columns. Digest output stays compact
and compatible; default full output is also unchanged.

Workbench's broader **Needs You** projection is deliberately not another
canonical queue. It combines current typed human actions with deliberately
human-addressed backlog, genuinely unanswered human-addressed requests,
proposed decision revisions, and failed or indeterminate dispatches. Every card
names its source. Backlog enters this projection only through the closed
`agent-mesh.backlog-human-attention.v1` record: `required=true`, one exact
participant recipient, and one non-empty reason. Status, lane text, owner hints,
and backlog priority do not qualify it or raise its Attention level. Legacy and
imported backlog therefore remains outside Needs You unless someone deliberately
adds this provenance. A terminal backlog status clears the projected request;
reopening the item does not resurrect it. A derived backlog card defaults to A2.
A pending typed Human Action linked to the same backlog item takes precedence so
the person sees one higher-fidelity ask rather than two cards.

Workbench exposes **Add to Needs You**, **Update Needs You request**, and
**Remove from Needs You** on the exact backlog detail. These controls append a
canonical backlog update; they do not create a Human Action, dispatch work, or
start an AI agent. The CLI equivalent is:

```bash
agent-mesh backlog update BKL-... \
  --requires-human-attention human \
  --attention-reason "Choose whether this work should proceed."
agent-mesh backlog update BKL-... \
  --clear-human-attention \
  --attention-reason "The choice was handled."
```

Use a linked typed Human Action when deliberate A0-A4 curation, structured
response, approval routing, or delegation is needed.
The **Direct asks** source remains the exact pending human-action set; filters do
not change D019 Attention ordering, backlog priority, status, or approval
authority.

The default Needs You list shows six cards and can expand to a hard bound of
100. Source, A0-A4 code, blocker, project, recipient, and minimum-age filters are
addressable Workbench route state. Hidden, omitted, snoozed response-review,
stale-reference, excluded-project, and unavailable-project counts remain visible
even when the filtered list is empty.

**Since last reviewed** is a machine-local browser convenience. Its per-human
cursor binds each included project root to its store ID, event sequence, and
canonical tail hash. Page open, refresh, filtering, and project navigation do
not advance it; only an explicit **Mark reviewed** action stores the new local
boundary. Store replacement, rollback, divergent history, removed projects,
invalid local state, and unavailable repositories are visible invalidations.
Incomplete reads cannot be marked reviewed. This cursor is not a canonical
receipt and makes no claim about cost, review, blockers, or completion.

## Respond, approve, and delegate

For information, review, action, or legacy choice items, **Respond** records the
recipient's response and resolves the action. The response text is required; an
optional closing note may preserve useful context but is never required merely
to dismiss the form. Workbench confirms the canonical response immediately and
refreshes the surrounding Needs You lists in the background. An imported
response remains labelled imported evidence and cannot impersonate the
recipient.

Workbench keeps an actionable Needs You record pinned in the left rail when the
human opens its source. The pin works for existing and newly created current
records; it is presentation state and does not alter canonical priority. A
pending information, review, or action item can be completed directly from the
pin with a custom response or a one-click, revision-bound standard response:
`Acknowledged.`, `Reviewed.`, or `Completed.` respectively. Choice items still
require an explicit typed option or custom response, and approval items still
require the native decision control. Backlog, message, decision, handoff, and
dispatch pins retain the source-specific action instead of inventing a generic
close that could conceal unresolved canonical work. Dismissing any pin removes
only the page-local reminder. After a supported canonical action succeeds, the
pin remains as a green closed receipt with its exact outcome. From that receipt
the human can return to the originating project's refreshed Needs You view or
dismiss the page-local pin; an attempted or failed mutation never produces the
closed state.

For a pending typed choice in its active project, Workbench renders every exact
option as a button. Selecting one button is the complete direct-human action: it
binds the action and configuration revisions, records the selected option ID
and its exact option snapshot, and resolves the ask only after the canonical
receipt succeeds. A stale revision or recipient mapping fails closed and
refreshes the item. Workbench never turns options parsed from legacy prose into
buttons. The interactive CLI equivalent uses `human-action respond --choice
<option-id>` and repeats the exact revision and operation-key controls.

Action schema `agent-mesh.human-action.v2` supports 2–6 ordered questions on
one `kind=choice` action. Each question has a unique `id`, one-line `prompt`,
2–8 closed options (`id`, `label`, `description`), and an optional
`recommended_choice_id`; there is no preselected answer. Top-level
`choice_options` and `recommended_choice_id` cannot be mixed with `questions`.
The action still has one recipient, source reference, revision, and lifecycle.
The direct-human CLI response uses `--answers-json` with one ordered ID-only
entry per current question, for example
`[{"question_id":"scope","selected_choice_id":"small"},{"question_id":"timing","selected_choice_id":"now"}]`.
The server derives exact option snapshots from the current action revision and
appends one `agent-mesh.human-action-response.v3` event for the complete set;
partial, stale, duplicate, or extra answers fail closed. No agent MCP tool can
answer a human action. Native decision approval remains a separate exact-revision
human control and cannot be batched as grouped options.

For approval items, use **Review linked decision** and the native decision
approval control. Agent Mesh resolves the action only from valid direct-human
acceptance of the exact linked revision. It does not append a second approval.

**Delegate** creates an instance-addressed REQ bound to the exact action,
source, project generation, target session, mandate, instructions, and current
configuration. Delegation leaves the action pending and grants no new
permission. `Other` requires instructions; all instructions are limited to 2
KiB and cannot override scope, approval, privacy, or runtime policy. The target
must revalidate every independent authority before launch, side effects, or an
outcome write.

## Privacy and failure behavior

Human actions, responses, assumptions, evidence, curation reasons, and delegated
instructions are `project_private`. Registered-project display is a local
convenience, not an access-control boundary. There is no cloud board and no
second authoritative database.

Stale revisions, unavailable stores, unsupported wake capability, invalid
authority, and exceeded bounds fail closed. The action remains visible and
pending. Failure never becomes proof that a curator read an item, that work was
completed, or that a decision was approved.

### Bound author-instance pending reads

`agent-q --instance <public-handle> human-actions authored-pending --limit 20
--max-bytes 32768 --json` reads only pending actions authored by that exact
active AI instance in the selected project. It has no `--author` or recipient
override. `authored-show <ACTION-ID> --json` reads an owned action's exact
current revision, including resolved or withdrawn state; an absent or foreign
ID has the same `not_found` result. The commands read one verified canonical
snapshot without writing or rebuilding it. An instance handle is an application
binding, not cryptographic authentication against a same-account caller.

Pending reads default to 20 items and 32,768 final JSON bytes; `--limit` must
be 1–32 and `--max-bytes` 4,096–131,072. Exact reads default to 131,072 bytes
and accept 4,096–1,048,576. The final UTF-8 JSON newline counts toward each
byte bound. Run the returned `exact_read.argv` array in its returned `cwd`;
it is argument data, not a shell command string.

Drain an incomplete page by passing its returned cursor as one literal
`--cursor-json` argument to the same command with the same bounds and binding.
For example, construct the next argv as
`["agent-q", "--instance", handle, "human-actions", "authored-pending", "--limit", "20", "--max-bytes", "32768", "--cursor-json", page["next_cursor"], "--json"]`
and run it in the same selected project directory. Continue until the final
page reports complete inventory **and** complete content. A byte-oversize or
unsupported-schema item is explicit metadata, not silently skipped; use its
`authored-show` exact-read hint and the same snapshot/revision to resolve full
content when possible. The exact read can return a larger bounded payload but
never a truncated body. A changed canonical prefix, author binding, or relevant
configuration makes continuation stale: discard all pages from that comparison
and restart. Do not merge pages from different snapshots. The incomplete exit
code is 3; invalid, stale, or unavailable reads are nonzero and never mean an
empty queue.

Supported items preserve the author-supplied reason, ask, consequence,
recommendation, choices and questions as raw JSON text, including CRLF, tabs,
Unicode and trailing newlines. These strings are **not** typed executable
commands or proof that a shell turn was observed. Existing Workbench v1 and v2
copy parsers differ; this read does not infer or authorize a command. Visibility
of the action does not authorize dereferencing private source, evidence,
assumption, blocker or response records. Hook coverage of final messages,
shell `!` turns and cron remains unknown; this read alone does not establish a
complete cross-entry sync or command-observation claim.

### From-zero outcome notification inventory (R10 stage 1)

`agent-q --instance <active-public-handle> notifications drain --limit 50
--max-bytes 32768 --json` reads the selected project's complete projected
outcome-notification inventory for that exact active AI instance, starting at
event sequence zero. It includes queued, delivered, unavailable and unsupported
states, with failed and indeterminate reasons kept distinct; **drain does not
consume or acknowledge anything**. It is
not a delivery feed or an incremental high-water cursor. There is no
`--to-instance` override on this opt-in command. The older `notifications list`
and `wait` contracts remain unchanged.

The response counts only that exact instance's rows, ordered by
`(projected_event_seq, notification_id)`, and reports `total_visible`,
`position_after`, `remaining`, `inventory_complete`, `content_complete`,
`complete`, explicit omission counts and a continuation cursor. Pass
`next_cursor` as one literal `--cursor-json` argument with the same instance,
project, limit and byte bound until the inventory is complete. A canonical
append or identity/configuration change invalidates that exact-snapshot cursor:
discard the partial comparison and restart from zero. Do not merge pages from
different snapshots. The cursor is an integrity check, not an authorization
token or proof that an agent actually read the rows. The final UTF-8 JSON
newline counts toward `--max-bytes` (4,096–131,072); `--limit` is 1–200.
Incomplete or content-omitted pages exit 3. An unavailable projection is an
error, never an empty inventory.

`agent-q --instance <active-public-handle> notifications show <NTF-ID> --json`
reads one owned body-free row, including its current receipt-driven state.
Use an emitted `exact_read.argv` in its `cwd` for an omitted row; the hint binds
the snapshot and projected event sequence. Exact reads default to 32,768 bytes
and allow up to 1,048,576. Foreign and absent IDs have the same `not_found`
result. The read does not dereference response bodies, send a notification,
append a receipt, wake a model, or establish that an adapter delivered anything.
Fresh from-zero reads can observe receipt-state changes for a still-active
target; the current sequence alone is not a safe incremental catch-up cursor.
Once the selected instance is retired, this command refuses rather than
claiming a complete retired-target inventory. A future scoped registrar read
is required for older retired or invalid targets. Older rows' observed states
do not prove whether a transport was enabled or attempted. The D028 receipt
producer and real delivery remain separately gated.

### Multiline response compatibility

Action v2 also preserves LF and CRLF in authored `ask`, `reason`,
`consequence`, and `recommendation`. D046, the in-force reason-ceiling decision,
raises only the v2 authored `reason` ceiling to 4,096 UTF-8 bytes; those other
authored text fields remain capped at 4,096 bytes, and the complete normalized
action payload remains capped at 16,384 bytes. A well-formed fenced code block
may be rendered inertly with exact copy; malformed fences remain literal text.
The legacy action v1 single-line `reason` remains capped at 2,048 bytes, with
its rule and digest unchanged. Response reasons and other reason-bearing
fields do not inherit the v2 authored-reason increase. V2 action and v3 grouped
response readers are implemented. Their writers remain **OFF by default per
project**. A successful reader handshake alone does not admit them; a CLI or
MCP attempt without that project's current admission reports
`HUMAN_ACTION_CONTRACT_WRITE_DISABLED`. The native CLI fixture tests exercise
source validation; this is not a claim of installed reader parity or live
activation. Workbench's current backlog ask form still authors v1 and does
not acquire v2's longer reason. MCP input and context schemas allow up to
4,096 characters for an explicitly declared v2 authored reason and retain
2,048 for v1 or omitted schema; the shared runtime validator enforces the
actual UTF-8 byte ceilings. The separate revise-operation reason remains
2,048. MCP v2 authoring remains unsupported.

### Project writer admission (D045)

`agent-q human-actions writer-status --json` reads the selected project's
canonical state, generation, effective write schemas, and exact refusal
reasons. The selected-store MCP Human Action context exposes only the closed
state, supported/effective schemas, contract digest and reason codes; it never
returns inventory paths, installed roots, receipts, or private endpoints.
Its canonical state and read schemas describe the selected project, while its
write schemas describe the MCP surface: v1 action authoring only, no human
response route. `writer_enabled` remains false with
`mcp_v2_authoring_not_supported` even when the project's native writer grant
is effective. New MCP v2 creates/revisions refuse before any readiness probe
under the MCP project lock; exact already-committed operation retries still
reconcile from the canonical event.
Status does not run native browser input. `--refresh-evidence` performs a
bounded read-only scope, installed-CLI and authenticated managed-reader probe.
The finite scope comes from `--scope-file` or the optional
`AGENT_MESH_HUMAN_ACTION_WRITER_SCOPE_FILE` data locator; the mixed-history
fixture comes from `--fixture-file` or
`AGENT_MESH_HUMAN_ACTION_WRITER_FIXTURE_FILE`. These paths select inputs,
not authority or pass bits. The managed owner needs the same scope and fixture
data selectors after an approved reader restart. Missing or changed inputs
leave readiness unknown/OFF; an unchanged grant can recover after a fresh
matching probe without another capability event. Ordinary status polling and
ordinary v2/v3 appends do not rerun the full compatibility suite.
Refresh also accepts `--governing-repo` (or its data locator) to constrain the
governing checkout. For an existing enabled grant, reader refresh uses the
grant's recorded authority store and the unique matching verified scope row;
it does not recheck today's external D045 decision. An explicit checkout
selector must match that row. A changed or missing root/store/scope row leaves
the reader unknown/OFF. A **new enable** still requires a fresh exact accepted
D045 lookup and a second acceptance check at append. The supported readers
are the selected checkout's fixed `.venv/bin/agent-q`,
the authenticated managed installation's native `agent-q`, and the managed
Workbench fixture read. Both CLIs run fixed cases and an isolated actual-import
identity probe. A checkout-only writer cannot enable the managed/system grant,
even with matching source bytes; `writer_installation_mismatch` is a refusal.

`agent-q human-actions writer-preview --by <human> --state enabled --reason
<reason> --scope-file <manifest> --fixture-file <fixture> --governing-repo
<repo> --json` prepares a read-only, exact-subject preview. The governing
repository selector locates the current accepted D045 contract for a **new
enable only**; it is not a pass flag and is not contacted for disable or each
ordinary action. The preview exposes incomplete reader, managed-load,
round-trip and experience gates instead of treating absent evidence as zero.
The optional `--experience-session <selector.json>` is only for a human using
an already-authorized, already-running disposable Safari fixture tab; it is
never invoked by ordinary status/preview. Its closed selector is
`{"schema":"agent-mesh.human-action-experience-session.v1","browser":"Safari","window":1,"tab":1,"fixture_root":"<absolute disposable scratch root>","harness_session_nonce":"<current disposable session nonce>"}`.
The producer verifies the exact fixture/store/action revision, loaded renderer,
authenticated readback, genuine trusted manual events, exact clipboard bytes,
viewport/keyboard observation, and one canonical grouped response before it
asks for an explicit subject-bound review. A serialized all-pass report or a
synthetic JavaScript click cannot mint that receipt. Missing Safari permission,
session, clipboard access, or browser proof is **unknown**, not a pass. The
fixture path is not a live project, and the adapter never starts a listener,
changes OS permissions, navigates a browser, or submits for the human.
For the clipboard case the human must use **Copy command** inside the revised
ask's fenced `sh` block; the checked bytes are that authored command unit,
including its trailing LF. **Copy exact request** is a separate affordance and
does not satisfy the command-unit case.

Only the direct human may run `agent-mesh human-action writer-enable` with the
exact `--preview-revision`, actor, reason, operation key, and evidence selectors.
The command rejects an agent instance or noninteractive terminal, then requires
its exact typed confirmation; neither the preview nor the command enables
another project. `agent-mesh human-action writer-disable` requires the exact
`--expected-capability-revision`, actor, reason, operation key and typed human
confirmation. Disable does not depend on currently available reader,
managed-load, browser, or external governing proof. It blocks new v2/v3 writes
without hiding historical grouped actions. No Workbench enable POST or MCP
human-answer/activation tool exists.
An exact same-operation CLI retry reads the immutable prior receipt before
rechecking today's predecessor or auxiliary scope/evidence files: disable may
reconcile after state changes, enable after evidence files disappear, and a
grouped answer after disable. Actor, input, original preview/predecessor and
direct-human terminal/instance checks still apply; changed content conflicts,
and reconciliation never appends a second event or prompts for a second answer.

The separate, fixture-only bootstrap entrypoint is
`agent-mesh human-action writer-experience-serve --by <fixture-recipient>
--session-root <disposable-scratch-clone> --golden-fixture-root <frozen-fixture>
--scope-file <manifest> --port <separately-authorized-port> --safari-window <n>
--safari-tab <n>`. It requires a direct-human TTY and typed serve confirmation,
binds only 127.0.0.1, and never opens Safari. It writes a mode-0600 private
HTML bookmark and a separate private observation selector inside the clone.
The operator opens the HTML bookmark in the selected, separately authorized
Safari tab; it redirects to the fixed loopback renderer with the bearer only
in the URL fragment. The browser consumes and clears that fragment before
authenticated API requests. Console output contains only the bookmark path,
loopback base URL, and fixture session nonce, never the bearer or fragment URL.
Both private artifacts are removed when the fixture serve loop ends. Before
confirmation it displays the exact golden question IDs,
choice IDs, and labels for the human to select manually; it does not preselect
or rewrite answers. The command is for a separately authorized disposable host;
no such host or native session has been operated here. The exact frozen pending
prefix and one complete v3 response are the only admitted write. The normal
project writer remains OFF, all other POST routes are unavailable, and a lost
response is reconciled from the exact canonical receipt without reminting a
token. The real grouped Workbench control labels the disposable provenance,
uses the fixed fixture operation key, and submits the human's selected IDs
unchanged; mismatches are rejected. Source fixture tests, installed CLI probes,
managed reader handshakes, native browser observation, human enable, and live
effective writing remain distinct gates.

Direct human responses containing LF or CRLF use
`agent-mesh.human-action-response.v2`; internal line breaks and URLs are
preserved exactly, with the existing 8192 UTF-8 byte limit. One-paragraph
responses and historical events retain `agent-mesh.human-action.v1` semantics.
The response-specific v2 schema is not valid for other Human Action events.
Other control characters remain invalid. Workbench renders response line breaks
as plain text while retaining safe links.

Readers must support the response-specific v2 schema before a multiline writer
is activated. Source-checkout Workbench requires its pinned installed reader to
match its runtime fingerprint. Restart the managed service after updating both
runtimes; a browser refresh alone cannot load changed Python code. Older readers
reject v2 responses and must be updated before reading a store containing them.

## Backlog asks and personal tracking (D036)

The typed ask form is available in source. New tracking writes are currently
disabled until the installed readers have been upgraded and verified. Workbench
shows this rollout condition instead of offering a tracking submit button.

In a backlog detail, **Prepare a concrete ask** opens a form for the recipient,
ask, reason, consequence and optional recommendation. Choices can carry complete
typed options. A review ask must bind an exact prepared decision, request or
response revision before submission; the shared append boundary also enforces
review evidence for other writers. A backlog ask cannot replace native decision
approval. Creating an ask appends only that action, so it does not change its own
backlog source revision. Preparation remains with the agent owner until there is
something the person can act on.

**Manage my tracking** lets a configured human explicitly track an item or
withdraw their tracking. Tracking is labelled as human-requested and does not
claim review readiness. It survives ordinary backlog updates and terminal status
changes until that same recipient withdraws it. A historical reason-only flag
stays **Legacy ask — readiness unverified**; its named recipient may deliberately
withdraw it here. This preserves the historical backlog row and revision.

Equivalent human-intended terminal controls are `agent-mesh backlog track`,
`untrack`, and `withdraw-legacy-attention`. Each requires `BKL-ID`, `--by HUMAN`,
`--reason TEXT`, `--operation-key KEY`, a terminal, and typed confirmation. There
is no noninteractive confirmation bypass. Retrying identical input with the same
operation key is idempotent; changing the content requires a new key.

These controls use the existing Workbench authorization and ownership lease or
interactive CLI confirmation, then check exact backlog, tracking and recipient
configuration revisions under the append lock. A request-local Workbench guard
and a single-use append receipt enforce that flow. They do not prove physical
human presence: code running as the same operating-system user can access local
surfaces. This residual is tracked separately in BKL-20260923-04. The new tracking
event uses mail schema version 5 so older readers refuse it; historical events
keep their original replay semantics. Agent-authored legacy withdrawal still
allows its original author or current owner, including a prior owner reassignment;
human-authored and unknown-origin legacy flags do not acquire that agent authority.
