# Admin page

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

For all endpoints see [ConsoleService](../../model/console.smithy), generated into
`crates/boopie-console-server`. A second service, rather than more operations
on the phone page: both binaries serve `GET /` and `GET /healthz`, and one
Smithy service cannot bind two operations to the same method and URI. The new
session form is `GET /session/new`. It is not `/sessions/new`, because this
smithy-rs router ranks paths by segment count and would let `GET /sessions/{id}`
take that URL.

Every response goes through `src/gate.rs`, the same checks as the phone page:
`X-Approver-Email`, an exact `Origin`, `Sec-Fetch-Site: same-origin`, a
single-use CSRF token on each POST form, and on every response the security headers
and CSP. Request bodies are limited to 16 KiB and must arrive within 30
seconds. The listener is a unix socket, `http1_only`: the one systemd passes
in (`LISTEN_FDS=1`), or else one it binds at `BOOPIE_SOCKET`. It has no TCP
listener of its own. Only [passkey forms](passkeys.md) run a script.
Pages: an overview (vaults, waiting
approvals, open approval windows), the list of agent sessions, a new session,
a session (services, SSH keys, grants, approval windows, end time, end session),
the one-time token, an approval, standing **Always** permissions, and the OAuth
apps with their consent link and callback (see [OAuth apps](oauth.md)).
SSH approvals offer a window and never **Approve and remember**. `GET /healthz` needs no approver. It says
`proxy: yes` or `proxy: no`, then `audit writable: yes` or `audit writable: no`.

The approval page has **Approve once**, **Approve for N minutes**, **Approve
and remember**, and **Deny** (see [Trust model](policy.md)). The two that cover later
calls are shown only when they apply. All four post to the routes below,
with the same gate and a single-use CSRF token bound to the approval and
the approver. A window's **Revoke** form has its own token, bound to that
session, service, and tool.

| Route | Form fields |
|---|---|
| `POST /approvals/{id}/approve` | `csrf`, and `mode`: `once` (the default), `window` with `minutes` (1 to 120), or `remember`. For `step_up`, only `once` with `assertion`. |
| `POST /approvals/{id}/deny` | `csrf` |
| `POST /sessions/{id}/windows/revoke` | `csrf`, `service`, and `tool` (empty for a whole-service window) |

Optional pushes use the same [notifiers](notifications.md) as the broker.
With `BOOPIE_NOTIFIERS` unset, ntfy is on when
`BOOPIE_NTFY_URL` and `BOOPIE_NTFY_TOPIC` are both set, with a credential file
named `ntfy_token`, and the console is quiet when neither is, as before. For
Slack, set `BOOPIE_NOTIFIERS=slack` (or `ntfy,slack`) and provide a credential
file named `slack_webhook_url`. A new approval is pushed at high priority with
a link to its page. For vaults with an approver list and for two-person or step-up calls,
the push leaves request details on the gated page. Otherwise the text names
the session, method, host, path, query, service, body length, and the SHA-256
of the body. It does not include the credential.

For held requests on any proxy route, the waiting page and unrestricted pushes
show a masked preview of complete, uncompressed JSON objects or arrays
(`application/json` or `application/*+json`, UTF-8). The limits are 16 KiB,
8 levels of nesting and 128 JSON values. Malformed, unsupported or over-limit
bodies get only the byte count and digest. The proxy checks keys after JSON
unescaping. It omits the whole preview if any key is non-ASCII or if two keys
in the same object match ignoring ASCII case, at any depth. This avoids
guessing how the upstream matches keys. Unicode values still follow the usual
masking rules. The proxy does not know which command used a session.

The preview shows selected fields, such as `action`, `dryRun` and `limit`,
with only known actions, booleans and small counts. It hides free text,
unknown keys and sensitive subtrees before shortening the result to 800 bytes
on the page and 200 in the push.

For GraphQL, the preview shows only the parsed operation type and explicit
`operationName`, for example `GraphQL mutation ListItems (untrusted)`. A
name must be 1–31 ASCII letters, pass the sensitive-name filter and select a
unique operation in the document. Query source, variables and extra fields
such as `dryRun` are never shown. Bodies with `query`, `operationName`,
`variables` or `extensions` at the top level are treated as possible GraphQL,
even with different capitalization. Batches and envelopes without a clear
selection get just the byte count and digest. Names are client-chosen and
visible to notifiers: never put secrets in them. The preview is not a
policy check. It changes neither the bytes forwarded nor what a window covers,
and isn't copied to approval history, the admin CLI, metrics or audit logs.

## Activity

Open **Activity** from the overview, or **Session activity** from a session.
`GET /activity` is read-only and requires the same login gate. It lists the
newest 100 matching decisions in the console's `audit.log` and retained
rotations, in reverse append order. Only decisions for vaults you can approve
under the current trust configuration appear. When a record lacks a vault,
the console checks its retained session. Records with unknown or conflicting
vaults are hidden, even when filtered by session ID or service name.
Combine any of these filters (empty means all):

| Parameter | Match |
|---|---|
| `session` | Exact session ID (32 lowercase hex characters), **not** a token |
| `service` | Exact, case-sensitive service name |
| `outcome` | `allowed`, `blocked` (including approval timeouts), `held`, or `rate_limited` |
| `since`, `until` | UTC `YYYY-MM-DDTHH:MM` or `YYYY-MM-DDTHH:MM:SS`, inclusive start and exclusive end |

A hold and its later decision are separate records. **Allowed** means the
proxy decided to forward, not that a human approved or that the upstream
succeeded. Repeated refusals are throttled. Older refusals and those without
a service match still appear without a service filter. They never match a
service filter, even if the host matches a service today. Missing or unsafe
identifiers show as **not recorded**. The page omits request URLs, queries,
values and identities.
Use only non-secret identifiers as filters: the browser puts them in the URL.

The page flags additional matches and incomplete reads. It cannot show
records that were never written or have rotated out. It does not verify the
hash chain; use `boopie audit-verify` for that.
