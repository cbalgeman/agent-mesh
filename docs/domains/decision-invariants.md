# Structured decision invariants

Status: `in_force`
Schema: `agent-mesh.decision-invariant.v1`
Authority: the exact human-approved governing decision revision

Structured invariants let a decision carry concise, testable rules without
copying those rules into `AGENTS.md`, `CLAUDE.md`, memory files, or another
policy store. An invariant is not an independent authority object: it inherits
the exact revision, lifecycle, scope, tier, and approval of its governing
decision. They are optional for architecture and lower tiers. After the
project's one-time activation boundary, each newly approved or re-approved
`production_invariant` or `compliance_security` decision needs at least one.
Decisions approved before activation remain valid until revised.

## Authoring and approval

Workbench exposes **Structured invariants** in the existing decision editor.
The write-side CLI accepts a JSON array through `--invariants-file`. One item
contains only `invariant_id`, `rule`, `pinned_by`, and optional `rationale`.

| Kind | Exact binding |
|---|---|
| `required_check` | A required-check value on the same revision. |
| `verification_definition` | The digest of one complete argv verification definition. |
| `test` | A repository-relative regular file digest plus an exact selector present in that file. |
| `artifact_evidence` | A repository-relative regular artifact digest. |
| `canonical_reference` | A local canonical object's public ID and exact revision digest. |

Unknown fields, invalid normalized text, duplicate or reused local IDs, unsafe
paths, unresolved pins, and changed digests make the decision incomplete for
approval. Agents may author or revise these fields, but only a directly
authorized human may approve the resulting decision revision.

Activation is deliberately separate from package installation:

```bash
agent-mesh decision activate-invariants --by <human-participant>
```

The command must run interactively, shows the installed contract self-check
and prospective consequences, and requires typing the displayed confirmation.
It never amends or approves historical decisions.

## Retrieval

Use exactly one selector:

```bash
agent-q decisions rules --path src/agent_mesh/workbench.py --json
agent-q decisions rules --decision D123 --json
agent-q decisions rules --work BL-123 --json
agent-q decisions rules --lane implementation --json
```

Add `--include-proposed` only when non-enforcing draft rules are useful. They
remain visibly `status=proposed` with `effective_enforcement=none` and use an
independent 64-item, 64-KiB bound. The authoritative projection is limited to
256 items and 256 KiB; callers may request lower bounds.

The response is one closed `agent-mesh.decision-invariant-projection.v1`
envelope. Exit `0` is the only consumable result, including a valid empty set.
Invalid input returns exit `2` with empty standard output. Unavailable,
changing, corrupt, unresolved, or over-limit context returns exit `3` with an
incomplete diagnostic envelope and no consumable items.

Save `freshness.cursor` and pass the exact JSON object back with
`--changed-since`. A verified canonical advance returns additions and explicit
withdrawals. Editing a rule produces a replacement plus a tombstone for the
prior version. An unrelated event advances the cursor with
`projection_changed=false` and no repeated rule text. A divergent, rolled-back,
foreign-store, changed-selector, or invalid cursor requires complete
rehydration.

Workbench's **Agent coordination → Current Rules** view uses the same
projection. It is a human-readable transparency surface for context normally
consumed by agents and is read-only for authority; selecting a rule opens its
governing decision for revision and human re-approval.

The Workbench decision review shows the latest verification result against the
exact displayed decision revision and the current Git worktree subject. A
result recorded for another revision, store, verification definition, or
worktree subject is visibly stale rather than current. Failure to resolve the
current subject disables the approval control; it is never collapsed into an
empty or successful state.

Each current rule also carries a non-blocking `disposition`. It is
`requires_check` only when the governing current revision has a closed,
executable `agent-mesh.decision-verification.v1` definition; otherwise it is
`advisory`. Neither value is `blocks`, and Proposed rules remain non-enforcing.
The compact human digest orders `requires_check` first without executing it.

For one selected checkpoint, retrieve bounded post-resume or post-compaction
context with:

```bash
agent-q context rehydrate --handoff HOF-... --path src/example.py --pretty
agent-q context rehydrate --work BKL-... --pretty
agent-q context rehydrate --lane release --pretty
```

The packet contains the checkpoint objective and stop line, applicable in-force
rule lines, active ruling and assumption references, unresolved linked human
actions, freshness, explicit omission metadata, and inspection or verification
argv. Full authority bodies, rationale, transcripts, logs, and unrelated
history stay behind those bounded follow-up reads.

## Safe executable verification

After invariant activation, every new or revised executable verification uses
the closed `agent-mesh.decision-verification.v1` profile and must be pinned by
at least one invariant on the same decision revision. Pre-activation accepted
decisions remain replay-compatible until revised. The profile is authored as a
JSON array with `agent-mesh decision propose --verification-definitions-file`
or `agent-mesh decision amend --verification-definitions-file`; Workbench keeps
it under **Safe verification profile (advanced)** in the decision editor.

```json
[
  {
    "schema": "agent-mesh.decision-verification.v1",
    "argv": ["/absolute/pinned/python", "-m", "pytest", "-q", "tests/test_rule.py"],
    "executable": {
      "kind": "allowlisted",
      "path": "/absolute/pinned/python",
      "sha256": "64-lowercase-hex-characters"
    },
    "cwd": ".",
    "environment_allowlist": ["PATH", "TMPDIR"],
    "credential_policy": "deny_known_credentials",
    "network_policy": "unrestricted",
    "timeout_seconds": 120,
    "output_ceiling_bytes": 65536,
    "mutation_policy": "tracked_change_set_unchanged",
    "expected_exit_codes": [0]
  }
]
```

`executable.kind` is `repository` for a normalized repository-relative regular
executable or `allowlisted` for an absolute regular executable. In both cases
the exact bytes must match the approved SHA-256 and the path may not be a
symlink. `argv[0]` equals the authored executable path. The repository-relative
working directory must remain contained in the project. Arguments reject shell
operators, interpolation text, control characters, and shell invocation; the
runner always uses explicit argv with `shell=false`.

Only named, non-credential environment variables are inherited. Agent instance
bindings and names that look credential-bearing are removed or rejected.
`network_policy="deny"` is understood but execution fails closed until a
verified isolation backend exists; `unrestricted` is an explicit human-approved
choice, not an assertion that the check is offline. The tracked Git change-set
policy detects and rejects a changed bound subject but is not a filesystem
sandbox for ignored or untracked files.

Execution is time-bounded, captures stdout and stderr under the configured
ceiling, and never stores their contents in canonical state. The evaluator
captures the verified store, exact decision and invariant revisions, executable
digest, and Git change-set digest before execution, recomputes them afterward,
and records a result only if every binding is unchanged. The result's
`agent-mesh.decision-verification-result.v1` binding is exposed with the latest
verification state; it does not make an old result current after any bound
input changes.

## Runtime delivery and compaction

Agent Mesh owns a serializable provider-neutral delivery state with four
states: `inactive`, `rehydrating`, `active`, and `failed`. A new session, fresh
worker, resume, clear, fork, or completed compaction starts a new generation,
preserves only validated task scope, and clears all delivery receipts. Required
task work cannot proceed until a complete current projection has been injected
into the active provider context and that injection is acknowledged.

The delivered map binds each logical rule to its exact decision revision and
item digest. An unchanged item is emitted once per epoch. A rule change or
withdrawal is emitted once as a complete delta. A fork never inherits receipts.
These operations make no model request and append no canonical event. A receipt
proves only that an adapter emitted context, not that a model read, remembered,
or followed it.

No automatic provider integration is currently advertised as verified by this
feature. Static lifecycle mappings and recipes remain schema-level `reported`
evidence at most. CLI and Workbench retrieval continue to work without hooks.

## Optional Markdown compatibility

The default remains off. For a harness without retrieval support, configure a
bounded path selection and either a separate generated root file or one exact
managed block:

```toml
[decision_invariants]
markdown_mode = "separate_file" # off | separate_file | managed_block
selector_paths = ["src/agent_mesh/workbench.py"]
separate_path = "AGENT_RULES.generated.md"
managed_target = ""
```

For `managed_block`, set `managed_target` to an existing repository-root file.
Generation writes only between package-owned markers. It rejects symlinks,
non-UTF-8 or oversized targets, duplicate or malformed markers, and an existing
separate file it does not own. It never rewrites surrounding user prose. If the
selector and rule projection are unchanged, unrelated canonical events do not
rewrite the file, preserving stable context for caching. The recorded event
cursor is the last event at which that unchanged projection was rendered.

This file is a generated compatibility view, not authority. Set
`markdown_mode="off"` to stop future updates; disabling the mode does not
silently delete an existing generated file or managed block.

## Context budget and privacy

`agent-mesh doctor --context-budget` measures representative structured-rule
retrieval output without running a hook or contacting a model. When Markdown
compatibility is enabled, it also measures a separate generated file unless
the managed target is already counted as a configured instruction file.

Rules, canonical references, paths, hashes, and cursors remain
`project_private`. Retrieval stays inside the configured repository and store.
Agent Mesh does not inspect provider transcripts, user memory stores, data, or
files outside that boundary.
