# Agent Rulings Domain Contract

Status: `in_force`
Domain version: `1`
Owner: `agent-mesh`

Agent rulings preserve a bounded operational judgment and its material assumptions
without presenting it as a human-approved project decision. The domain is optional:
projects that never add ruling authority to a request create no ruling records.

## What a ruling means

An agent ruling is evidence of what one active, addressed agent instance concluded
while performing authorized work. It is not approval, project policy, a work request,
or permission to execute. Its disposition is exactly one of:

| Disposition | Meaning |
|---|---|
| `advice_only` | A conclusion for a consumer to consider. |
| `action_requires_separate_mandate` | Execution is blocked until a separate valid request, dispatch, or direct authorization exists. |
| `action_already_completed` | Reserved for a future execution-authority contract; native v1 writes reject it. |

The record includes its question, conclusion, bounded targets, reversibility, material
assumptions (or an explicit declaration that there are none), exact authority basis,
work reference, and immutable revision hash. A non-fully-reversible ruling also
requires a revisit condition.

Record a ruling when a bounded operational judgment should survive the current chat
or diff-review session. Do not create one for routine narration, every review comment,
or a project-policy choice. Policy, architecture, security posture, irreversible
external state, and direct-human obligations belong in a Proposed decision or Pending
Human Action. A ruling never supplies execution authority.

## First authority source: an open request

The first supported authority kind is `open_request_ruling_scope_v1`. The requester
must add a structured `ruling_scope` to a REQ and address the exact public instance
named by that scope. Free-text instructions and older requests are never interpreted
as ruling authority.

```json
{
  "schema": "agent-mesh.open-request-ruling-scope.v1",
  "instance_handle": "codex-primary",
  "allowed_dispositions": ["advice_only"],
  "targets": [
    {"kind": "repository_path", "path": "src/example.py"}
  ]
}
```

An optional `expires_utc` uses a UTC timestamp. The immutable authority revision binds
the request creation event, request-body SHA-256, structured scope, and hidden instance
identity. A native ruling write succeeds only while the request remains open, the
authority has not expired, the author is that exact active addressed instance, every
target is contained by the scope, and the disposition is allowed.

The scope is a closed object:

| Field | Required | Contract |
|---|---:|---|
| `schema` | yes | Exactly `agent-mesh.open-request-ruling-scope.v1`. |
| `instance_handle` | yes | Active public handle, 1-128 characters, matching `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`. It must also be the request's exact `--to-instance`. |
| `allowed_dispositions` | yes | Non-empty unique subset of `advice_only` and `action_requires_separate_mandate`. |
| `targets` | yes | 1-12 unique typed targets. A ruling may use only an exact subset. |
| `expires_utc` | no | RFC 3339 UTC timestamp ending in `Z`. |

A target is either `{"kind":"repository_path","path":"repo/relative/path"}` or a
`canonical_reference` with `domain`, `public_id`, and a 64-character lowercase
`revision_sha256`. Canonical target domains are `decision`, `backlog`, `request`,
`response`, `review_assurance`, `human_action`, and `agent_ruling`. The complete
canonical scope is limited to 16 KiB UTF-8; unknown fields reject.

## CLI workflow

Create the scoped request:

```console
agent-mesh request --to-instance codex-primary \
  --ruling-scope-file ruling-scope.json \
  "Assess the parser boundary" "Return a bounded judgment; do not change policy."
```

Read its exact authority revision without changing project state:

```console
agent-q rulings authority REQ-... --json
```

Record a ruling from the addressed instance:

```console
agent-mesh --instance codex-primary ruling record \
  --from codex --request REQ-... \
  --authority-revision <sha256> \
  --operation-key parser-review-1 \
  --file ruling.json
```

The content file is exactly this shape; fields marked optional may be omitted:

```json
{
  "question": "Which bounded implementation should this lane use?",
  "ruling": "Reuse the existing projection boundary.",
  "targets": [
    {"kind": "repository_path", "path": "src/example.py"}
  ],
  "reversibility": "fully_reversible",
  "disposition": "advice_only",
  "assumptions": ["The projection remains the canonical read surface."],
  "assumptions_none": false,
  "rationale": "This keeps one authoritative store.",
  "alternatives_considered": ["Add a second read path."],
  "expected_consequence": "The existing projection remains authoritative.",
  "verification": "The focused projection tests pass.",
  "evidence_refs": []
}
```

Required content fields are `question`, `ruling`, `targets`, `reversibility`,
`disposition`, and exactly one of a non-empty `assumptions` array or
`assumptions_none: true`. `reversibility` is `fully_reversible`,
`conditionally_reversible`, or `irreversible`. `revisit_condition` is optional only
for `fully_reversible`; it is required for the other two values. The v1 request scope
can allow only `advice_only` and `action_requires_separate_mandate`;
`action_already_completed` remains schema-reserved and native writes reject it.

`question` and `revisit_condition` are limited to 2,048 UTF-8 bytes; `ruling`,
`rationale`, `expected_consequence`, and `verification` to 4,096 each. There may be
at most eight assumptions (512 bytes each), eight alternatives (1,024 bytes each),
twelve targets, and twelve evidence references. Text is trimmed one-line NFC without
control characters. The complete canonical payload after CLI-supplied fields is limited
to 16 KiB UTF-8.

The content file must not set `schema`, `authority_basis`, `work_ref`, `operation_key`,
`revision_sha256`, `expected_revision_sha256`, or `revision_reason`; the CLI binds
those fields. An operation key is 1-128 characters matching
`[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}`. The generated ID is
`RUL-<26-character Crockford ULID>` and every revision is 64 lowercase hex characters.

Use `ruling revise` or `ruling withdraw` for attributed append-only correction;
neither rewrites history. `record` and `revise` accept `--output json`; both success
and refusal return versioned receipts, and an authority refusal includes safe authority
inspection or replacement-request argv arrays.

Bounded read commands are:

```console
agent-q rulings list --request REQ-... --json
agent-q rulings show RUL-... --history --json
agent-q refs resolve RUL-... --json
```

List reads default to 10 rows and 8 KiB. `--limit` is capped at 20, and `--max-bytes`
must remain between 1 KiB and 32 KiB. An incomplete result exits with status 3 and
reports whether the row or byte bound omitted content. Exact detail reads use the same
byte limit and can be deliberately widened within that cap.

## Relationship to decisions and backlog

A ruling does not attach itself to an existing decision or become part of that
decision's authority. It can point at an exact decision or backlog revision in
`targets` or `evidence_refs`. Obtain those revisions with:

```console
agent-q decisions show D101
agent-q refs resolve BKL-... --json
```

The decision command prints the backward-compatible `revision_sha` label and
the copy-ready `revision_sha256`; `--json` returns `decision.revision_sha256`.
Backlog detail returns `item.revision_sha256`. Use that digest in a
`canonical_reference` target or evidence item.
`agent-q decisions show D101` does not automatically list inbound rulings, and
`agent-q decisions preflight` deliberately does not treat non-governing rulings as
applicable rules. To make a ruling part of governance evidence, use Workbench's
**Promote to proposed decision** action; it creates a new Proposed decision whose
`agent_ruling_revision` evidence is `RUL-<ULID>@sha256:<revision>`. It does not amend
or approve D101. A backlog link remains non-normative work history.

## Request and ruling lifetime

Closing or expiring the authority REQ prevents a new ruling or revision. A ruling
already admitted remains in canonical history and can still be read, acknowledged,
challenged, promoted, or withdrawn. Withdrawal is author-only, revision-bound, clears
its attention flag, and preserves all history. A withdrawn ruling cannot be revised,
acknowledged, or challenged.

Acknowledgment records human receipt only. Challenge records human disagreement and
sets `requires_attention`; neither changes the ruling text, closes its REQ, changes
decision enforcement, approves work, or authorizes execution.

No native ruling can be written without a qualifying open scoped REQ. A chief may
create a self-addressed scoped REQ to preserve a judgment reached while reviewing a
diff or responding to externally sourced chat, because the resulting ruling is still
evidence only. The REQ should carry source-context provenance when the judgment came
from chat. Self-addressing does not manufacture an execution mandate, human approval,
or project policy. A harness-native session message may wake the chief, but it is not
the authority record.

## Human response and promotion

Workbench presents decisions and rulings in one area with visually distinct record
types. A configured human approver may append either response to the exact displayed
ruling revision:

- **Acknowledge receipt — not approval** records receipt only.
- **Challenge** records disagreement and marks the ruling as requiring attention.

Neither action approves, adopts, resolves, or authorizes the ruling. **Promote to
proposed decision** prepopulates the existing decision editor and binds evidence as
`RUL-<ULID>@sha256:<revision>`. Saving creates only a Proposed decision; normal direct
human decision approval remains required.

## Events, projection, and replay

Event kinds are `agent_ruling_recorded`, `agent_ruling_revised`,
`agent_ruling_withdrawn`, `agent_ruling_acknowledged`, and
`agent_ruling_challenged`. Derived tables are `agent_rulings`,
`agent_ruling_revisions`, and `agent_ruling_events`.

Every write has a caller-supplied or deterministic operation key. An exact retry
returns the prior result; conflicting reuse rejects. Append admission validates current
authority. Deterministic replay validates the authority against the canonical state at
the historical event sequence, so later configuration changes do not invalidate an
already-admitted record.

Payloads are closed-schema and limited to 16 KiB UTF-8, eight assumptions, twelve
targets, and twelve evidence references. Unknown fields, oversize values, stale
revisions, missing authority, scope expansion, inactive or incorrect instances, closed
requests, and expired authority reject without appending an event.

Agent ruling text is `project_private`. Reference resolution exposes a bounded excerpt,
exact revision, lifecycle, disposition, assumptions, and an explicit `evidence_only`
authority class. Imported or unmanaged agent judgments remain external evidence; they
do not impersonate a configured native instance.
