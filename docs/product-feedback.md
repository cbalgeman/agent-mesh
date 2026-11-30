# Optional maintainer feedback

This candidate sends account-free product feedback to a private maintainer inbox.
It is separate from project-local Workbench feedback, which creates a coordination
request in your project. The maintainer channel remains disabled until an operator
activates the reviewed receiving service and local integration. No destination is
chosen automatically, and no live GitHub service is claimed by this document.

## Send privately

Ask your agent to report a problem or suggestion, or create a report in Workbench's
maintainer-feedback panel. Review the exact category, description and optional
package version. Saved drafts are selectable in the panel; you do not have to copy
a draft ID. Editing a draft invalidates its previous preview and consent.

Choose **Send privately** once. That human action confirms the displayed revision
and starts its submission. The agent cannot supply your approval. You do not need
a GitHub account, API key or access to the maintainer repository. Preparation and
opening a draft send nothing. A duplicate click does not create another attempt.

The optional MCP interface exposes `feedback_prepare`, `feedback_submit` and
`feedback_status`. Preparation returns the exact payload, its local handle and a
typed Workbench review locator. A compatible client can select that draft directly;
other clients can use the saved-draft picker. The candidate has not yet been
verified in a live supported IDE or browser. It does not assume arbitrary MCP
clients provide trusted human-confirmation UI.

A receipt means the relay stored the report privately. GitHub delivery can still
be pending; receipt does not mean a maintainer read the report, promised a fix or
published an issue. The private relay can finish delivery to the disclosed GitHub
inbox after you disconnect. Nothing automatically publishes feedback publicly.

If delivery is unknown, explicitly check status before retrying. Client retries
reuse the original report and are capped at three attempts while its consent is
valid. A verified remote acknowledgment repairs local status without resending.
There are no autonomous client retries or remote status polls. A crash with no
remote acknowledgment remains unresolved until the previous sender's termination
is independently established; elapsed time is not permission to resend.

## Privacy and removal

The report contains category, description and optional package version, at most
16 KiB encoded. It does not automatically attach paths, project records, source,
screenshots, conversations, environment variables or credentials. Your text can
identify you. The relay host receives network metadata; GitHub receives the relay
request and report content. Account-free is not a guarantee of anonymity.

The exact operator, original destination, GitHub recipient and retention notice
are shown before Send. The source candidate has no persistent installation ID or
unique-user analytics. Feedback counts do not establish adoption or conversion.

Choose **Remove report** to authorize removal using the capability kept privately
on this device. It requires no GitHub login or contact details. The relay revokes
status access, removes primary content and schedules deletion of any matching
GitHub issue, including an issue found later after an uncertain create. A removal
receipt means the request was accepted, not that all provider copies were erased.
An uncertain response keeps the local capability for a later explicit retry.

Local deletion is separate: deleting the local draft/receipt does not remove an
already-delivered report. Losing its capability makes account-free removal
authorization unrecoverable. The activated operator must also provide an optional
sensitive-content contact channel. An in-flight send cannot be recalled.

Unsent drafts expire after seven days; local sent records expire 90 days after
initial reservation. Relay primary reports and GitHub issues, including closed
issues, have a 90-day deadline measured from relay acceptance. If deletion cannot
be confirmed by that deadline, bounded non-content cleanup evidence remains until
resolution, the operator is alerted and new intake stops. Deletion is not reported
as complete. Controlled backups
expire within 30 days after primary deletion. This is not a promise for GitHub's
backups, legal retention, notifications or third-party copies. Physical cleanup,
provider behavior and unresolved deletion must be monitored and verified before
activation. Identifying abuse-throttling state is limited to one hour.

## Operator configuration and remaining gates

The optional extra is `my-agent-mesh[mcp]`; `agent-mesh-mcp` uses stdio with SDK
2.2.0. Core CLI imports do not require the SDK. Integration enablement is separate
from per-report consent. No released default destination bundle exists yet.

The trusted local configuration remains
`~/.config/agent-mesh/product-feedback/configuration.json`, an owned mode-0600 file
under an owned mode-0700 directory. It contains schema
`agent-mesh.product-feedback.configuration.v1`, boolean `enabled`, HTTPS
`destination`, trusted `human_actor`, visible `operator` and a private random
256-bit lowercase-hex `binding_key`. Do not put the key into a project or prompt.
The GitHub privacy notice has a new revision; old consent cannot be reused.
Configuration loss can prevent a new process from resolving its trusted human
service; retain a restoration procedure without falling back to project identity.

GitHub credentials remain exclusively on the relay. The source adapter supports
narrow GitHub App installation tokens from a trusted private JWT signer, private
repository/owner/app/installation checks, bounded HTTPS responses and conservative
reconciliation. A timeout never causes a blind issue-create retry. Broader deletion
authority, if necessary, must be isolated from the create worker. The HTTP removal
surface can be kept available while new intake is disabled.

No live app, secret, repository, hosting or custom domain was created by this
implementation. Activation still requires an authorized test environment, supported
client/browser proof, exact private repository and host, creation/reconciliation/
deletion fixtures, GitHub rendering/access/notification evidence, owner-death
recovery procedures, quotas, retention/logging evidence and the maintainer's separate
deployment authorization. The operator deployment packet tracks those requirements.
