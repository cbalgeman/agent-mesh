# Privacy and Git Sharing

Agent Mesh state can contain participant and AI-agent instance identities,
request and response text, decision records, agent rulings and their assumptions,
source paths, and uploaded
attachments. Treat `.agent-mesh/` as project data, not as harmless generated
metadata.

Instance records include the stable instance ID, label and aliases, participant,
provider, workstream, optional runtime-profile name, lifecycle timestamps, and
per-event attribution. An optional external provider session reference is stored
only as a SHA-256 digest; the raw reference is not written to canonical state.
The digest can still act as a correlator, so do not treat it as anonymous data.
Instance attribution applies only to promoted Agent Mesh records and does not
automatically copy ordinary chat transcripts.

Agent rulings are `project_private`. They can include concise assumptions,
bounded repository paths, canonical references, authority metadata, and evidence
references. Human acknowledgment or challenge does not make that content public.

Handoffs are also `project_private`. They can contain objectives, completion
claims, stop lines, assumptions, risks, next actions, and repository-relative
artifact paths. Their bounded reader omits file contents, transcripts,
credentials, and raw environment values by default, but free-form authored text
can still contain private information. A reference does not publish or copy its
target. Superseding a handoff preserves the earlier canonical bytes.

Human actions are also `project_private`. Their asks, recommendations,
consequences, local assumptions, evidence references, response text, Attention
reasons, and delegated instructions can reveal personal preferences and private
project context. The registered-project Needs You view reads explicitly adopted
local stores but does not copy them into a combined database. Disablement hides
the workflow; it does not delete or redact canonical records. Do not put secrets
or unnecessary personal information in an action or delegation.

Structured decision invariants and Current Rules projections are also
`project_private`. Concise rule text, repository paths, canonical references,
verification pointers, hashes, cursors, and optional generated Markdown can
reveal private architecture and workflow details. Retrieval remains bounded to
the configured repository and store, but a generated compatibility file follows
the target repository's Git rules if it is written outside `.agent-mesh/`.
Review that file before committing or sharing it. Disabling generation stops
future updates; it does not delete a previously generated file or managed block.

The Workbench Document Library is `sensitive_private` machine-local derived
state. Its root grants, directory cursors, paths, file identities, digests,
eligible UTF-8 Markdown or text, and omission diagnostics live under the private
per-user Workbench authority. They are not appended to a project's canonical
event log, copied into project directories, or provided by Agent Ops. Registered
project roots are enrolled automatically. A chosen folder or the entire
operating-system account home requires an exact resolved-path preview and direct
human confirmation; agent query for either external scope is a separate grant
that this authority unit does not expose or consume.

Background traversal does not follow symbolic links, admit ambiguous hard
links, cross devices, or enter configured hidden and sensitive namespaces. It
also excludes browser profiles and application-support stores under the account
Library, executables, and containers, and enforces per-file, per-refresh,
document-row, retained-text, and persistent scan-queue bounds. The exact values
and exclusion categories are included in the content-bound authorization preview.
The default document list returns titles and non-sensitive state metadata, not
physical paths or content digests. These exclusions reduce exposure; they
do not prove that admitted text is non-sensitive. Revoking an external root
purges locally indexed content and path/digest material no longer covered by an
active root. It cannot delete source files, canonical history, browser history,
backups, external copies, or content already delivered elsewhere. Human browsing,
local indexing, agent query, pinning, and canonical promotion remain separate
authorities; the current Library authority unit does not imply the later reader,
search, pin, collection, deep-link, or promotion capabilities.

## Correction, redaction, retention, and export

Agent Mesh currently supports domain-native append-only corrections. Those
corrections preserve the earlier canonical bytes. It does not currently provide
an emergency history-rewrite command, retrieval tombstones, automatic retention,
or a privacy-reviewed export command.

The development contract in
[`docs/privacy-lifecycle.md`](privacy-lifecycle.md) keeps those meanings
separate. In particular, hiding or superseding a record is not deletion;
removing a current file is not removal from Git history, backups, caches, or
clones; and a structural privacy class is not proof that free-form content is
safe to publish. Development provenance is tracked by decision `D008` in the full
development checkout. Published bundles do not contain that canonical decision
state. The current capability statement here, actual CLI help, and release notes
remain authoritative for public users.

If sensitive content enters Agent Mesh today, stop sharing and writing, rotate
or revoke exposed credentials, restrict access to every known copy, and obtain a
reviewed remediation plan. Do not hand-edit `events.jsonl` or its externalized
bodies: changing one canonical byte invalidates the downstream hash chain and
can make replay fail.

## Privacy-first default

New projects use `local-only` state sharing unless `git-shared` is selected
explicitly:

```bash
agent-mesh init \
  --participants human,agent \
  --human-approvers human \
  --default-sender human \
  --default-recipient agent
```

The generated config records the choice:

```toml
[version_control]
state_sharing = "local-only"
```

In `local-only` mode, `.agent-mesh/.gitignore` contains a deny-all rule. The rule
also ignores the generated policy file itself, so a normal `git add -A` selects no
path under `.agent-mesh/`.

This protection applies to paths under `.agent-mesh/`. If a project configures
canonical paths or compatibility views elsewhere, those outputs follow the target
repository's own Git rules and require a separate privacy review. Do not describe
such a project as fully local-only merely because this setting is present.

## Explicit Git-shared mode

Use Git-shared state only when the people with access to the Git remote should be
able to read the canonical coordination history:

```bash
agent-mesh init \
  --participants human,agent \
  --human-approvers human \
  --default-sender human \
  --default-recipient agent \
  --state-sharing git-shared
```

Git-shared mode is still deny-by-default. It allows only these paths:

- `.agent-mesh/.gitignore`
- `.agent-mesh/config.toml`
- `.agent-mesh/events.jsonl`
- `.agent-mesh/bodies/**`

Databases, generated views, archives, Workbench bookmarks, `.agent-mesh/attachments`, lock
files, recovery journals, and future unknown files remain ignored. This is an
allowlist of canonical state, not a promise that the allowed files are public.
Review their contents before committing them.

## Existing projects and upgrades

Configs created before this setting existed are interpreted as `git-shared` for
backward compatibility. This avoids silently changing an established
collaboration workflow or suggesting that already tracked data became private.

To make an existing project local-only:

1. Add the following to `.agent-mesh/config.toml`:

   ```toml
   [version_control]
   state_sharing = "local-only"
   ```

2. Run `agent-mesh init` again to refresh the generated policy.
3. Remove any previously tracked Agent Mesh paths from the Git index while
   leaving local files in place:

   ```bash
   git rm -r --cached --ignore-unmatch -- .agent-mesh
   ```

4. Commit that removal and verify the current tree:

   ```bash
   git ls-files -- .agent-mesh
   ```

The final command should print nothing for a fully local-only project.

Changing `.gitignore` does not erase prior commits, forks, caches, or clones. If
sensitive Agent Mesh data was previously published, rotate any exposed secrets
and either rewrite every affected ref or publish from a reviewed clean history.
That Git operation is separate from Agent Mesh canonical redaction and requires
explicit human authorization. It cannot establish deletion from copies outside
the operator's control.

## Before making a repository public

Run these checks from the exact branch or clean publish checkout you will share:

```bash
git status --short
git ls-files -- .agent-mesh
git log --all --oneline -- .agent-mesh
git grep -n -I -E '(BEGIN [A-Z ]*PRIVATE KEY|api[_-]?key|access[_-]?token|password)'
```

Also inspect commit authors, remote URLs, documentation examples, screenshots,
recordings, archives, environment files, and package artifacts. Secret scanners
reduce risk but do not replace a human review of identities and project context.
