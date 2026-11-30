# Bounded handoffs

A handoff is an intentional, immutable snapshot for resuming one named work
lane. It is not a transcript summary, a new request, proof that work is done,
or proof that a provider remembers the conversation.

## Save once, resume from any provider

At a meaningful work boundary, author one checkpoint input and save it through
the matching project CLI. An agent supplies ordinary canonical IDs; Mesh binds
their current revisions, artifact hashes, identity, store cursor, and successor.
The input is a submission, not a second handoff that must be maintained.

```bash
agent-mesh --instance claude-chief handoff save --from claude \
  --operation-key chief-boundary-2026-09-11-1 \
  --file /tmp/checkpoint-input.json
agent-q --instance codex-chief handoff resume --lane chief --json
```

Use the public handles actually registered for those chats and the same project.
For example, an input can contain the following fields. Replace `BKL-...` and
`D...` with exact existing records before submission:

```json
{
  "lane": "chief",
  "objective": "Finish the reviewed continuity workflow.",
  "user_steering": ["Keep one provider-neutral checkpoint."],
  "acceptance_criteria": ["A fresh agent recovers the ordered work and its evidence."],
  "constraints": ["Only the human approves decisions and publishes."],
  "verified_completed_summary": "Nothing is claimed complete in this example.",
  "verified_completed": [],
  "stop_line": "No provider migration or publication has occurred.",
  "open_questions": ["Has an installed compaction hook been verified?"],
  "next_safe_action": "Run the scoped continuity check.",
  "next_work": [{
    "action": "Run the scoped continuity check.",
    "reason": "Verify the saved boundary before broader UX work.",
    "backlog_ref": "BKL-...",
    "unresolved_reason": ""
  }],
  "refs": ["D..."],
  "unverified_notes": ["Hook delivery has not been verified."]
}
```

`user_steering`, `acceptance_criteria`, and `constraints` are required arrays.
`next_work` has one to twelve ordered actions. Each action has either an exact
backlog reference or `backlog_ref: null` and a nonempty `unresolved_reason`.
`next_safe_action` equals the first action. This order expresses the checkpoint's
plan; it does not change canonical backlog priority, Needs You Attention, or
decision authority. At least one exact reference is required across the packet.
Add Needs You, decisions, rulings, requests, responses, or assurances by exact ID
in `refs`. A report uses `{"kind":"project_artifact","path":"docs/reviews/report.md"}`;
Mesh captures its SHA-256. Supplying `revision_sha256` additionally requires a
match. Positive completion claims still require exact evidence references.

Keep the operation key and raw input until the receipt is confirmed. Retrying
the same key, actor, and input returns the original receipt even if referenced
files or canonical records have since changed. Reusing a key for different
input fails. A new key always records a new checkpoint boundary and supersedes
the sole current checkpoint in that exact lane. `--expected-head HOF-...` adds
a compare-and-set check; `--expected-head none` requires the first checkpoint.
Multiple current lane heads stop with their exact IDs; they are never silently
merged. The low-level `handoff write` interface below remains compatible.

Resume selects an exact `HOF-...`, or the sole current checkpoint matching an
exact lane and/or linked work ID. Competing heads produce a structured ambiguity
error. Reading an exact old ID preserves that record and identifies its successor.

```bash
agent-q handoff resume HOF-... --json
agent-q handoff resume --lane chief --work BKL-...
agent-q handoff resume --lane chief > /tmp/generated-handoff.md
```

Without `--json`, resume emits a generated read-only Markdown view of the same
canonical revision used by Workbench. A harness that needs a Markdown anchor can
regenerate this view; neither the agent nor the human maintains a second source.
JSON and Markdown share the same bounded context and omission counts. Exit `3`
means unavailable or incomplete context, including omitted rows; inspect the
diagnostics and retrieve necessary records through their existing readers before
acting. Exit `1` means no matching checkpoint; exit `2` means invalid selectors
or render bounds.

For an explicit context-boundary hook, the sequence is: save one checkpoint,
confirm its receipt, then use `resume` after compaction or in the new session.
Keep the saved ID and exact project locator outside the compacted transcript.
Hook installation and successful lifecycle execution must be verified in each
harness. A CLI being available does not prove that Claude, Codex, or another
provider runs it automatically. With no verified hook, invoke the same commands
explicitly. Checkpoint content carries work context across providers; it does
not restore a provider's internal conversation or grant a runtime new tools.

## Low-level packet compatibility

Use `agent-mesh handoff write` from the project root. Supply the authored fields
as JSON or a JSON file and a stable operation key:

```bash
agent-mesh --instance agent-release handoff write --from agent \
  --operation-key release-gate-2026-09-10 \
  --capture-git \
  --json '{
    "lane":"release",
    "objective":"Finish the validated release gates.",
    "verified_completed_summary":"The focused suite passed; publication has not started.",
    "verified_completed":[{
      "summary":"The focused suite passed.",
      "evidence_refs":[{
        "kind":"project_artifact",
        "path":"reports/focused-test.txt",
        "revision_sha256":"<sha256>"
      }]
    }],
    "stop_line":"No package was published or pushed.",
    "open_questions":["Does the full suite pass outside the sandbox?"],
    "next_safe_action":"Run the exact full-suite command.",
    "refs":[{
      "kind":"canonical_reference",
      "domain":"request",
      "public_id":"REQ-...",
      "revision_sha256":"<sha256>"
    }],
    "assumptions":[],
    "risks":[],
    "unverified_notes":[],
    "supersedes":""
  }'
```

`verified_completed_summary` is always required and concisely states the verified
boundary, including "Nothing verified complete" when appropriate.
`verified_completed` is an optional list of positive claims. Every claim requires
at least one exact evidence reference. Put claims that have not been verified in
`unverified_notes`; do not blur the two. At least one context or work reference
is required for the packet itself.

`--capture-git` records a digest of the current HEAD and complete Git index. It
does not copy a diff or untracked file and is not evidence that the worktree is
clean. If Git identity cannot be captured within the bound, the write fails
instead of silently omitting a requested snapshot.

The canonical authored payload is limited to 32 KiB. It excludes message bodies,
decision bodies, file contents, diffs, logs, environment values, credentials,
provider memory, and transcripts unless an author explicitly writes bounded
text into the permitted fields. Project-artifact references are
repository-relative, content-bound, and reject symlink traversal.

## Resume safely

Read one exact packet through the compatibility interface:

```bash
agent-q handoff read HOF-... --json
```

Or find packets through an exact lane or linked-work selector:

```bash
agent-q handoff list --lane release --json
agent-q handoff list --work BKL-... --json
```

`list` requires at least one selector, returns ten rows by default, and permits
at most twenty. A missing or invalid selector never widens into a repository
dump. `read` requires an exact `HOF-…` identity.

The default resume packet is at most 12,000 UTF-8 bytes, or 3,000 estimated
tokens at the documented four-bytes-per-token estimate, and never exceeds 16
KiB. When optional rows do not fit, the packet reports exact omission counts.
It never silently removes the objective, stop line, next safe action, freshness,
or omission diagnostics. Retrieve detailed message, decision, file, or review
content separately through its existing bounded reader.

## Freshness and corrections

Every handoff binds its project key, store ID, own canonical event cursor,
author, instance attribution when applicable, and optional Git snapshot digest.
A read reports whether the canonical store advanced, history is inconsistent,
the Git snapshot changed or is unavailable, and each reference is current,
changed, missing, or unavailable. A stale packet remains readable and visibly
stale.

Artifact admission checks run only for a new write, under the canonical append
lock. Historical replay validates recorded schema, project/store bindings, and
canonical references at their original event position; it does not reopen
project artifacts. Editing, deleting, or losing access to a referenced report
therefore cannot break unrelated Mesh reads or prevent an idempotent save retry.
A new write still requires current matching artifact bytes.

CLI and Workbench refresh artifact references through the same bounded reader.
They reject symlink traversal, require a stable regular file of at most 64 MiB,
and share a five-second artifact inspection budget per operation. Duplicate
references are inspected once per operation. Missing files are labelled
`missing`; denied access, unsafe paths, changing files, and exhausted read
budgets are `unavailable`. Neither status invalidates saved history.

To correct or continue a packet, write a new handoff in the same lane and set
`supersedes` to the prior `HOF-…` ID. A packet may have only one direct
successor; competing successors fail rather than silently forking resume truth.
Idempotent retries with the same operation key and authored content reuse the
existing packet.

`handoff save` performs successor selection and revision binding for the ordinary
workflow. Historical packets without the newer structured context fields retain
their exact saved revision. Projection version 26 adds a derived context column;
readers must be aligned before they consume newly authored packets. Historical
events are never rewritten to make an older reader accept newer data.

Workbench exposes the domain under **Agent coordination → Session handoffs** as
a human-readable transparency and manual-control surface. Agents normally use
the CLI or a supported integration; a human does not need to complete a form
during ordinary agent work.

The primary **Save checkpoint** form calls the same `save_handoff` operation.
Opening a new or continued form starts a new submission; retrying that submission
reuses its operation key. **Continue checkpoint** fills the structured context
and the exact expected head. Existing completion claims and their evidence
revisions remain visible, can be deliberately removed, and are checked when
saving. An optional new claim appends to them. Missing context in an older packet
is entered explicitly; it is not inferred. The older create endpoint remains a
low-level compatibility interface.

The detail view shows ordered next work with current backlog status and priority,
Needs You Attention and human pins, and relevant decisions and agent rulings.
Record buttons open the exact item in its existing tab. The linked Backlog view
is temporary; **Return to checkpoint** restores the user's filters and origin.
Project changes invalidate that navigation context. Saved revisions and current
freshness remain distinct. Evidence shows its full location with **Copy location**;
displaying a path does not open, fetch, publish, or authorize access to that file.

Creating or reading a handoff makes no model call. It does not dispatch an
agent, run the next action, approve a decision, resolve a human action, fetch an
external artifact, synchronize devices, or restore a provider session.

## Privacy

Handoffs are `project_private`. References point to existing project data but do
not copy, publish, or grant access to it. A repository-relative path can still
reveal private project structure, and free-form summaries can contain personal
details. Keep state `local-only` unless every reader of the Git repository is
allowed to read these packets.
