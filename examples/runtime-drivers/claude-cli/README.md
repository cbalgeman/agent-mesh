# Read-only Claude Code driver recipe

This is an opt-in project-local V1 driver, not a built-in adapter or a claim of
verified live Claude support. It uses a configured Claude.ai subscription and
permits only Read, Grep and Glob. It disables customizations and provider session
persistence, supplies an empty MCP configuration, and receives prompts on stdin.
It does not provide Bash, direct Mesh writes, compaction hooks or provider resume.

Use the existing project-local driver workflow in `docs/local-runtime-drivers.md`:
scaffold a local driver, review and copy this executable as its entrypoint, then
update the entrypoint digest and the profile's manifest digest. Keep the provider
binary/version/model and subscription policy explicitly pinned in that profile.
Do not change a running profile merely because this example exists.

Invoke it through `agent-q drivers check` and managed dispatch. The Mesh host
owns the process group and cleans up its remaining descendants, including after
the driver itself exits. The recipe keeps provider children in that same group;
it must not detach them into another session. Standalone invocation is not the
supported lifecycle boundary.

Read-only preflight uses the provider's version, authentication status and help.
Claude's documented logged-out status is JSON with exit 1; it produces
`authentication_billing/authentication_required`. Other mandatory proofs remain
unverified, and the host never authorizes launch from that result. Recheck the
configured CLI's login in its actual launch environment; a working desktop chat
does not establish that the configured CLI sees the same credential.

The recipe rejects direct API credentials and known cloud, endpoint, named-profile
and federation environment overrides. Saved active profiles and administrator
gateway policy still depend on the provider's authentication-status command
accurately reporting the effective method; those configurations are not certified
by this example. All probes and the launch use the same captured environment.
It rechecks subscription authentication and version before launching. Authentication
can still change after that check; failures carry a bounded closed code, never
provider stderr or credential text. A zero-exit JSON error is a provider rejection;
its result text cannot choose the failure category. Successful output contains
only the answer, excluding provider session and billing metadata.

The transport and recipe conformance suites use local fake executables and make
no model calls. A real managed result remains necessary before claiming provider
delivery. Installation/credential access and live acceptance are separate checks.

Provider references, checked 2026-09-11:

- [CLI reference](https://code.claude.com/docs/en/cli-reference): authentication
  exit status, JSON output, tool restrictions and safe mode. The installed
  version and help must still match the selected profile.
- [Authentication](https://code.claude.com/docs/en/authentication): credential
  sources, routing precedence and platform storage.
