# Configure the console and manage access

[Handbook](README.md) · [Run the console](install.md#run-the-services) · [Requester guide](proxy.md)

The operator defines the available APIs in `BOOPIE_CONFIG`. An approver can
then create sessions, change access and decide held calls. The proxy checks
each request; it doesn't give the requester a reusable upstream key.

## Describe a vault

Save this as `trust.json`, replacing the example host before actual use.
Only `GET` and `HEAD` on the exact path are mapped; the service rule sets a
shared ceiling. Test it before issuing sessions.

```json
{
  "vaults": [{"name": "agents", "services": [{
    "name": "example-api", "host": "api.example.com", "scheme": "https",
    "credential": {"value_file": "example-api.token", "header": "authorization", "prefix": "Bearer "},
    "permission": "approval",
    "tools": [{"name": "read", "methods": ["GET", "HEAD"], "path": "/v1/items", "permission": "approval"}],
    "rules": [{"name": "budget", "path": "*", "action": "rate_limit", "max_requests": 10, "window_secs": 60}]
  }]}]
}
```

- One session selects services from **one** vault. Within a vault use unique
  service names and distinct lowercase `host[:port]` values (`:80` is
  normalized away). Set a scheme; prefer `https`. `http` exposes the injected
  credential on the upstream hop. Keep configuration writable only by trusted
  operators: changing a host can redirect a credential.
- Normally each service needs a source and placement. A [canary](operations.md#set-a-canary)
  has neither. Always set an explicit `permission`:
  `always` skips the ordinary permission prompt, `approval` waits, `never`
  refuses **by default**. A matching service `allow` overrides even configured
  `never`. Use a `block` rule to prohibit a call. With no
  tools the permission applies to the entire service. With tools, the
  **tool permissions** apply, not a fallback to the service permission.
- For an [MCP-only service](mcp.md), set `mcp_path` and map exact tool names.
  This mode has separate connection consent and disallows `allow` rules.
- A built-in `template` can supply host, HTTPS scheme, placement and tools.
  Available: `anthropic`, `github`, `gitlab`, `home-assistant`, `openai`,
  `proxmox`, `telegram`. Set a host for `home-assistant` and `proxmox`.
  Always supply the source and permission. The service permission caps
  inherited tools. Explicit `tools` replace the list (`[]` removes the
  filter); any explicit placement field replaces the **entire** placement.
  Don't weaken HTTPS on a template's default host. Review the [template
  matrix](reference/templates.md) on upgrades or write out the fields
  to pin behavior. Inspect expanded services with `boopie config check`.

## Choose a credential

Use exactly one source per `credential`:

| Source | Preparation | When read |
| --- | --- | --- |
| `value_file` | Single file name under `CREDENTIALS_DIRECTORY`, not a path. Private regular file or [sealed counterpart](operations.md#seal-credentials). | Checked on startup/reload, read again for each request. |
| `secret` | [Configure the secret store](broker.md#connect-a-secret-store) and use a unique variable-style key. | Fetched after authorization on each call, not during validation. |
| `oauth` | Configure and [connect an app](oauth.md); name it here. | Access token from the console's cache or a refresh. |
| `mint` | [Configure a dedicated issuer](#mint-a-credential-per-call) on HTTPS. It supplies its own placement; skip the placement table. | Fresh, scoped result per authorized request. |

File and store service values must be 1–4096 visible ASCII bytes after a
trailing newline is removed. Never reuse a notifier, metrics, unseal or
collector credential for an API. Use the narrowest upstream privileges.

| `placement` | Other fields and effect |
| --- | --- |
| `header` (default) | Lowercase `header`, optional `prefix` such as `Bearer ` including its space. Replaces the caller's copy. |
| `basic` | `user` without `:`; sends Basic auth with the value as password. |
| `query` | `param`, e.g. `api_key`; replaces client copies, including encoded names. |
| `path_template` | `template`, e.g. `/bot{value}`; prefixes the client path with the substituted template. |

Use only the fields for that placement. The last two can leak via upstream
URL logs and aren't allowed with OAuth. Rules match the normalized **client**
path before insertion. See [placement constraints](reference/credentials.md).
Test against a controlled endpoint without logging the header. A 502
`credential_unavailable` means no upstream call; check the named source and
file permissions. Rotate the source, not the client session, to retire an
API key. Restart for copied credentials such as systemd `LoadCredential`.

## Mint a credential per call

Choose this when the upstream can issue limited access rather than accept
one reusable API key. Use a trusted HTTPS service, never an echo endpoint.
Replace the **whole** `credential` with one `mint` object. Choose scope,
issuer and expiry in trust JSON, not client input. Supply `key` via one
`value_file` or `secret`; keep it out of other services and requester grants.
A template can still provide host and tools, not placement.

| `kind` | Provision first | What happens on use |
| --- | --- | --- |
| `installation` | Dedicated RSA app key, app and installation IDs, 1–20 repositories and explicit permissions. | Installation bearer on the same API origin. Check the returned scope; TTL must be 3600 s. |
| `cloud` | Assume-role key pair, trusted regional issuer, role, signing service, actions and resource ARNs without wildcards. | Temporary keys sign the final request for 900–3600 s of session validity. Send unsigned calls; `Date`, signing query parameters and `X-Amz-*` except `X-Amz-Target` cause 400. The issuer must enforce scope. |
| `database` | Trusted issuer, role with server-side expiry, token allowed to read that role and revoke leases. | Basic auth to an HTTPS database API, not SQL. TTL (1–3600 s) caps accepted leases; it doesn't shorten one. Revocation after use is best effort. |
| `certificate` | Dedicated Ed25519 CA, different subject public key and 1–16 principals. Limit where that CA is trusted. | Only empty `POST /certificate` without query. Returns a public SSH user certificate locally, not a proxied API response. The matching private key can use it for 1–3600 s. This doesn't provide SSH-agent login or Git signing. |

See [key formats, fields and examples](reference/mint.md).
Validate with `config check` and a denied test before a harmless authorized
call. Verify provider scope and expiry with independent records; keep clocks
in sync. No cache, fallback or retry. Eight concurrent issuances per process
across services; saturation returns 503 immediately. Check the 10 s deadline,
128 KiB issuer response limit, key encoding, scope and lifetime on 502. A
successful mint can still fail final dispatch. To retire it, withdraw access,
remove the binding, reload and revoke bootstrap and outstanding credentials
at their sources. Ending a session cannot recall a delivered certificate.

## Predict the decision

Use `methods` and a case-sensitive `path` on tools and rules. Omitted
methods or `["*"]` match all supported methods. GET doesn't imply HEAD.
`*` spans slashes; `/admin/*` misses `/admin` and `/Admin/users`. Queries
don't select rules. Optional [body conditions](#match-a-request-body) can
narrow them. Test both sides of each boundary.

`rules` can appear globally, on a vault and on a service (up to 256 per
list, unique names in each list). The decision order below is the `step`
in `boopie check`, **not** a first-match walk down the JSON. Within one
rule action, global precedes vault, then service, in file order.

1. Require an open session, matching host in its vault and included service.
   Live canaries deny here, before any exception.
2. Missing required body evidence or a matching `block` denies.
3. An applicable `never` grant denies.
4. A spent `rate_limit` denies with `Retry-After`.
5. [Passkey and two-person services](approvals.md#who-can-vote) hold every otherwise
   eligible call for fresh verification or votes, or both. An `approval` grant can also hold a call.
6. An `approval` rule holds even with an `always` grant or open window.
7. An `allow` rule (service scope only) overrides configured service or tool
   permissions including `never`, even on a path with no matching tool. It
   does not override a `never` grant, a `block` rule or any earlier denial.
8. Otherwise the effective permission decides. Without a matching tool on
   a service that defines tools, deny. A whole-service grant alone can't
   open that path.

When tools overlap, the strictest configured match wins. A current tool
grant takes precedence over a whole-service grant for that tool. With
multiple matches, an applicable `never` still denies; if not all matches
are covered, configured permissions decide rather than a partial override.
[Approval windows](approvals.md#proxy-calls) can satisfy permission prompts,
not rule prompts. Approval triggers a recheck; it doesn't guarantee a send.

Rate rules require `max_requests` (1–1,000,000) and `window_secs` (60,
3600 or 86400). Each rule counts authorized forwards in fixed time windows
across **all** covered sessions; a global budget spans vaults. A held
request hasn't spent budget yet. A failed credential fetch after authorization
can still cost a slot. An [MCP connection](mcp.md) matching the same rule
uses a separate counter with the same scope and window. Counters are in
memory, not durable quotas.

## Test before deploying

From the repository root, with [trust](../examples/trust.json) and
[cases](../examples/policy-tests.json) from the same revision:

```sh
boopie config check --config examples/trust.json -o table
boopie config test --config examples/trust.json --require-coverage -o table examples/policy-tests.json
```

Expect six services and 20 passing cases with no gaps. These examples show
all four placements, templates, OAuth, grant overrides and rules at all
three levels. They are **not** a ready-to-run installation. No credentials,
sockets or network are needed. `--config` overrides `BOOPIE_CONFIG`.

For the smaller trust file above, save this as `cases.json` and run
`boopie config test --config trust.json --require-coverage cases.json`:

```json
{
  "session": {"vault": "agents"},
  "cases": [
    {"method": "GET", "url": "http://api.example.com/v1/items", "expect": "approval"},
    {"method": "GET", "url": "http://api.example.com/v1/items", "approved": true, "expect": "allow"},
    {"method": "POST", "url": "http://api.example.com/v1/items", "expect": "deny", "reason": "no_matching_tool"},
    {"method": "GET", "url": "http://api.example.com/v1/items", "sent_before": 10, "expect": "rate_limited", "rule": "budget"}
  ]
}
```

Each case gets fresh counters. A case `session` replaces the suite default;
list `services` to test exclusion (otherwise all) and `grants` to test
exceptions. `approved` simulates rechecking, not bypassing policy. Coverage
requires reaching each service, matching each tool and having each rule
decide a case. It isn't proof that every URL is safe. Exit 4 means mismatch
or missing required coverage; exit 1 means invalid or unreadable input.
See [limits and report fields](reference/tests.md). Keep case names,
URLs and reports non-sensitive. `check` doesn't test real files, network,
store access or saved session state.

## Match a request body

For APIs sharing one path, add `json_equals`, `graphql_operation` or both
to a rule. Method, path and **all** conditions must match. A different value
normally falls through to other rules and permissions. A conditional `allow`
is **not** a restriction on broad access. Use a `block` for a prohibition;
keep test values non-sensitive and enforce actual privileges upstream.

Try this separate offline fixture as `body-trust.json`. It also opts into
[vault voting](approvals.md#who-can-vote), [alerts](operations.md#watch-for-unusual-activity)
and a [decoy](operations.md#set-a-canary). Do not deploy it as-is.

```json
{
  "vaults": [{
    "name": "demo", "approvers": ["first@example.com", "second@example.com"],
    "anomalies": {"new_host": true, "requests_per_minute": 120, "off_hours_utc": {"start": 22, "end": 6}},
    "services": [{
      "name": "records", "host": "api.example.com", "scheme": "https",
      "credential": {"mint": {"kind": "database", "key": {"value_file": "lease.token"},
        "issuer": "https://issuer.example.com", "role": "reader", "ttl_secs": 120}},
      "permission": "approval", "two_person": true,
      "rules": [{"name": "no-export", "methods": ["POST"], "path": "/graphql", "action": "block",
        "graphql_operation": "Records", "json_equals": {"pointer": "/variables/export", "value": true}}]
    }, {
      "name": "archive", "host": "archive.example.com", "scheme": "https",
      "permission": "approval", "canary": "alert"
    }]
  }]
}
```

Save `body-cases.json` below. `body` is a **string** of raw JSON simulating
`application/json`, not an embedded object. Run `boopie config check --config body-trust.json`
then `boopie config test --config body-trust.json --require-coverage body-cases.json`.
Expect five passes, no mint or alert. `approved` simulates completed approval,
not identity checks. The offline decoy result differs from agent `check`.

```json
{
  "session": {"vault": "demo"},
  "cases": [
    {"method":"POST", "url":"http://api.example.com/graphql", "expect":"deny", "reason":"body_unavailable"},
    {"method":"POST", "url":"http://api.example.com/graphql", "expect":"deny", "rule":"no-export",
     "body":"{\"query\":\"query Records($export: Boolean!) { records(export: $export) }\",\"variables\":{\"export\":true}}"},
    {"method":"POST", "url":"http://api.example.com/graphql", "expect":"approval", "reason":"two_person",
     "body":"{\"query\":\"query Records($export: Boolean!) { records(export: $export) }\",\"variables\":{\"export\":false}}"},
    {"method":"POST", "url":"http://api.example.com/graphql", "approved":true, "expect":"allow",
     "body":"{\"query\":\"query Records($export: Boolean!) { records(export: $export) }\",\"variables\":{\"export\":false}}"},
    {"method":"GET", "url":"http://archive.example.com/", "expect":"deny"}
  ]
}
```

- **JSON:** use a nonempty `/`-prefixed JSON Pointer (256 bytes, 32 segments
  max). Compare exact strings (1–1024 bytes), booleans or safe integers.
  Missing or incomparable fields can't satisfy `allow` and deny for other
  actions. Don't inject credentials into representation headers.
- **GraphQL:** one named operation in `query` (32 KiB document), optional
  matching `operationName` and object or null `variables`. No URL query,
  batches, extra fields or persisted operations. **The caller can rename a
  mutation**; this example blocks one combination, not all exports. Names
  don't verify fields, schema, authorization or effects.
- **Either:** a candidate rule requires one `application/json` content type
  (optional UTF-8 charset), no `Content-Encoding` except a single `identity`,
  no `Content-Transfer-Encoding` and at most 256 KiB, 32 levels below root
  and 8192 values. Invalid
  input or duplicate keys even ignoring ASCII case denies before approval,
  charging or fetch. Agent `check` has no body. On a hold the proxy retains
  the original bytes and rechecks using the original rule answers, not the
  [masked preview](approvals.md#what-the-preview-leaves-out). Changed rules
  without evidence fail closed. Retest before retrying after reload.

## Issue a session

1. Sign in to the [protected console](install.md#protect-the-pages). Check
   the overview for the intended vault and rules. Open **Agent sessions** → new
   session (`/session/new`). Choose a [session template](#session-templates)
   or fill in the manual form: give it a non-sensitive label, select at least
   one service or SSH key in a single vault and set hours (1–2160, default 24).
   SSH keys are described in [SSH keys](reference/ssh.md).
2. Save the token immediately. The creator has five minutes to view the
   token page **once**; only its hash persists. Use a private channel to
   deliver it to the requester. Lost or logged? End this session and create
   another. A session ID is not the token.
3. Have the requester [preview access](proxy.md#inspect-your-access).
   On `/sessions/{id}` change services or SSH keys, move the end time, or grant and
   revoke permissions on a service or tool. [Vault lists](approvals.md#who-can-vote)
   restrict these edits. **Setting a grant also adds a missing service to an
   interactive session.** Review the other tools this enables. Revoking a
   grant returns to underlying policy, not necessarily denial. Removing a
   service drops its grants and windows. Check access again after each edit.
4. Moving the end time sets hours **from now** and can reopen an expired
   interactive session, not a machine session. **End session** is final.
   Check that `status` no longer shows open. The console retains up to 200
   sessions; closed rows age out after seven days or sooner for machines.
   Don't delete `sessions.json` to make space.

## Session templates

An operator can offer a one-click starting point for a common task. This
creates an **ordinary, editable session**, not an access ceiling. It doesn't
change manual creation, machine keys, `connect` or `run`. A service's built-in
`template` defines an API; a vault's `session_templates` select existing APIs.

For a one-hour item review, add the following `session_templates` member
alongside `services` in the `agents` vault in [the sample trust file](#describe-a-vault).
Don't replace the vault. The `read` tool there covers only GET and HEAD on
`/v1/items`. Verify that those operations really are read-only upstream.

```json
{
  "session_templates": [{
    "name": "item-review", "services": ["example-api"], "hours": 1,
    "grants": [
      {"service": "example-api", "permission": "never"},
      {"service": "example-api", "tool": "read", "permission": "always"}
    ]
  }]
}
```

The whole-service `never` grant closes other tools and unmatched paths,
even with a service `allow` rule. The explicit tool grant makes an exception
for `read`. **A read grant alone leaves other access inherited.** Review
[overlaps and rule order](#predict-the-decision). A template doesn't bypass
blocks, approval rules, two-person or passkey checks, spend caps or a pause.
Templates with an `always` grant are unavailable in break-glass mode.

- Omit `session_templates` for none. Limit: 64 across the trust file. Each
  `name` is unique in its vault and becomes the session label (1–64 ASCII
  letters, digits, `.`, `_`, `-`; start with a letter or digit). Use only
  non-sensitive names: they appear on pages, in notifications and in audit.
- List 1–32 distinct `services` in this vault and set integer `hours` from
  1 to 2160. Optional `grants` defaults to none, at most 64. Each needs a
  listed `service` and `permission` (`always`, `approval` or `never`). Omit
  `tool` for the whole service or name a tool on that service. Don't repeat
  a target or include credentials, tokens, policy fingerprints or extra fields.

1. Run `boopie config check --config trust.json` and [reload](#change-a-running-policy)
   the checked file. Unknown names or invalid templates prevent startup or
   leave the old configuration active on reload. Fix the file before restarting.
2. Sign in as a vault approver. On `GET /session/new`, verify vault, services,
   inherited access, grants and duration, then choose **Create agents/item-review**.
   Each template has its own `POST /sessions` form: only `template` (`vault/name`)
   and a single-use `csrf` bound to the approver, choice and trust revision.
   A stale or rejected form? Refresh and review again. Check the session list
   before retrying a lost response. An audit or storage error requires checking
   writability and capacity, not deleting state.
3. Follow the [one-time token instructions](#issue-a-session). Check the new ID,
   expiry and grants on the session page. `session_authorized` records intent;
   `session_create` records success. Both include `template` and the initial
   `grants`, never the token. After [configuring the requester](proxy.md#inspect-your-access),
   preview without sending a call:

   ```sh
   boopie check GET http://api.example.com/v1/items
   boopie check POST http://api.example.com/v1/items
   boopie check GET http://api.example.com/v1/other
   ```

   Expect `allow`, `deny`, `deny` with the sample and fresh counters. Denials
   exit 5. End the test session, or end it immediately if the scope is wrong.

To withdraw the preset, remove it and reload. Remove `session_templates`
before rolling back to an older binary. **Editing or removing a template
does not update or revoke issued sessions.** End those separately. Changes
to the underlying policy still trigger [grant reconciliation](#change-a-running-policy).

## Operate requested windows

Upgrade the console before the CLI; no new configuration, issuer, key or
state file is required. Keep the proxy private, protect the console with a
[login gate](install.md#protect-the-pages) and configure a notifier for phone
links. A [window request](proxy.md#request-an-approval-window) shares the
held-call queue (16 total, four per session). A disconnected request loses
its authority but still occupies capacity until its original deadline.
Use the gated `/approvals/{id}` page, not the operator approval commands.
The existing `POST /approvals/{id}/approve` form uses `mode=requested` with
no duration override; denial uses `POST /approvals/{id}/deny`. Both require
the usual origin and CSRF checks and vault access.

Check `approval_request` (`mode=request`) and its `id` against `approve`,
`deny`, `approval_timeout` or `approval_cancelled`. A failed decision audit
cannot authorize a window. Confirm `window_open` and the current window list;
`window_open`, `window_revoke` and `window_end` use `approval` for the same
ID. Expiry is enforced on use, even before housekeeping records the end.
Body checks, block and approval rules, rates and spend limits still apply.
A changed trust configuration, an affected grant edit, service removal or
session end can cancel a pending decision. A window never changes persisted
grants. Check `boopie admin windows list` and use `boopie admin windows revoke
SESSION SERVICE[/TOOL]` to end one early. Restart or rollback loses pending
requests and windows; it doesn't undo calls already sent.

## Obtain a session over HTTPS

For interactive setup without transferring a token, use `connect`. For an
unattended job with fixed ceilings, authorize a machine. Both still need a
protected route to the **separate** proxy and normal call authorization.

**Operator:** the issuance listener is off by default. Restrict network access
first: anyone who can reach it can solicit a connect prompt. Set
`BOOPIE_ISSUER_BIND` to a specific private IP and port, `BOOPIE_ISSUER_CERT_FILE`
to a leaf-first PEM chain and `BOOPIE_ISSUER_KEY_FILE` to its unencrypted
PEM key. Use absolute paths outside `CREDENTIALS_DIRECTORY`, no symlinks,
single-link console-owned `0600` files up to 128 KiB each. Use a dedicated
server identity, **not** the interception CA. Restart to enable or rotate.
For connect, also [configure a console notifier](install.md#send-notifications).

**Requester:** set a matching HTTPS origin (no trailing slash) and absolute
output path in an existing private `0700` directory you own. System trust is
the default; for a private CA set `BOOPIE_ISSUER_CA_FILE` to its trusted PEM.
Use a separate session file per job. Set both variables for either flow:

```sh
export BOOPIE_ISSUER_URL=https://issuer.example.com:8443
export BOOPIE_SESSION_FILE=/run/boopie/job.session
```

- **Interactive:** run `boopie connect`. Compare the eight-character code
  on stderr with the approver over a trusted channel. The approver opens `/connect/{id}` from the push, denies
  an unexpected or mismatched request, or selects one vault, services and
  1–2160 hours. Approval isn't delivery: only the originating poll secret
  redeems it, once. Starts expire in five minutes; reload or restart clears
  them. At most 16 pending, four per peer. Shared NAT users share limits;
  let the CLI retry transient polls, not starts. [Issuer limits](reference/sessions.md).
- **Unattended:** first use **Machines** on the gated console.
  Pick a unique non-sensitive name, services in one vault, maximum hours
  (1–2160) and key lifetime (1–365 days, default 90). Up to 200 machines.
  Transfer the once-shown key privately to a separate reader-owned `0600`
  regular file, absolute path, no links. Keep it beyond the job's reach:
  filtering variables won't isolate another process with the same UID.

  ```sh
  BOOPIE_MACHINE_KEY_FILE=/run/boopie-issuer/job.key \
    boopie sessions create --service example-api --hours 1
  ```

  Repeat `--service` for a subset. Default one hour. No extra service, vault
  override or end past the configured maximum or key expiry. Existing machine
  sessions can lose services or time but can't gain either, even via a grant.
  Limit **16 open per machine**. At 16 rows for that key or 180 stored rows
  overall, only its own inactive rows can be recycled; the final 20 of 200
  slots are reserved for interactive use. Check scope, expiry and capacity
  before retrying a refusal. For [metered services](reference/spend.md),
  set `spend.shared`: machine sessions and per-command runs cannot use
  session-only metering. Each new session starts a new personal allowance;
  the shared cap applies to all sessions using that service in the vault.

Both commands atomically replace the output file (`0600`) on success. **Check
exit status first**: failure can leave the old token intact. If delivery or
writing fails, check for and end any stranded session. On success set
`BOOPIE_PROXY_URL` explicitly and [verify access](proxy.md#inspect-your-access).
Machine **Pause** prevents issuance only; resume before key expiry. **Revoke**
permanently removes the key and all its session rows. An incomplete drain
means registered calls may still be in flight, not that the key works again.
Verify both old access
and new issuance fail. To disable the listener unset its settings and restart;
revoke unwanted keys and end outstanding sessions separately.

For a single job, [request a session for one command](reference/run.md#a-session-for-one-command)
instead of writing a token file. If end confirmation fails, check the session
on the console and end it manually. Never re-run the job just to try cleanup.

## Operator socket

For terminal administration, set `BOOPIE_ADMIN_SOCKET` before startup to
an absolute path under a `0700` directory owned by the console user. The
socket is `0600`; only that user or root passes the kernel peer check.
This is **not** `BOOPIE_SOCKET`. Never mount it into the gate or agent.

```sh
boopie admin --socket /run/boopie-admin/admin.sock sessions list
```

Set the same environment variable on the operator's terminal to omit
`--socket`. The [command list](commands.md#console-operator) includes grants,
approvals, windows and reload. Mutations are audited as `uid:<number>`.
If refused, check the caller and parent ownership, don't broaden modes.
Keep this socket available for [emergency resume](operations.md#pause-and-recover).
Unsetting it and restarting disables CLI access, including resume.

## Track secret rotation

With the [secret writer](commands.md#console-operator) enabled, open the
console overview (`GET /`) as a gate operator. **Manage secrets** lists the
allowed names in your writable scopes, their age in whole days and any
rotation limits. Being a reviewer or having socket access alone doesn't
make the table visible. The table doesn't fetch values or check existence.

- A confirmed **Set** or **Rotate** on the page (`POST /secret-changes`) or
  via `boopie admin secret set` or `rotate` starts the clock, even if the
  same value was supplied. A confirmed **Delete** clears it. Denied,
  cancelled or uncertain changes don't reset it. Verify uncertain outcomes
  in the store **before** retrying.
- **Unknown** means there's no usable date, not that the secret is new.
  Existing secrets start unknown. External changes are invisible, so ages
  can be stale. There is no version history, automatic rotation, access
  cutoff or revocation at the issuer. Check the issuer and consumers too.

### Enable reminders

Edit an existing scope in `BOOPIE_SECRET_WRITER_DIR/writer.json`. Keep the
file private (console owner, `0600`, no links, at most 64 KiB). For example,
this is **one entry** in `scopes`, not the whole file:

```json
{
  "scope": "build",
  "names": ["BUILD_KEY", "TEST_KEY"],
  "operators": ["operator@example.com"],
  "approvers": ["review@example.com"],
  "max_age_days": {"BUILD_KEY": 90}
}
```

Add only `max_age_days`; preserve your actual names, operators, UIDs and
approval requirements. Adding names grants write access. Each key must be
an exact name in that scope's `names`, once, with an integer from 1 to 3650.
Invalid settings stop startup. Omitted names (here `TEST_KEY`) still track
age but have no limit. Configure a private [console notifier](install.md#send-notifications)
and restart the console; trust reload isn't enough.

At **90 × 24 hours** in this example, the row becomes **Overdue**. Every
15 seconds the console checks for newly overdue entries and sends one
combined reminder to the configured primary destinations, independent of
approval quiet hours. It links to `/` without names, scopes or values.
Unknown ages don't trigger reminders. With no notifier, overdue rows stay
eligible. With one, the console records one attempt per confirmed change,
even across restarts. Changing a limit doesn't clear a previous attempt.
Delivery is best effort; a full queue or delivery failure can lose a push.
Check the page even if no push arrived.

**Verify safely:** in an isolated test scope, set a one-day limit on a
new disposable name. Use the masked form to set a synthetic value, complete
any approval, then refresh. Expect age `0` and **Not due**. Check that a
non-operator can't see the table. After 24 hours check the overdue row and
notification, then rotate and verify the reset. Don't advance a live host's
clock. Delete the test secret, verify **Unknown**, remove the test entry
and restart. To disable reminders or roll back to an older binary, remove
`max_age_days` and restart; that doesn't delete a secret or its age record.

### Recover missing ages

The console stores only hashed target/name identifiers, Unix timestamps
and reminder flags in `STATE_DIRECTORY/secret-ages.json` (`0600`, private
regular file, 2 MiB maximum). The store endpoint, organization and project
identify the target, not the alias or token. Remapping to another target
won't reuse the old date. Removed names can lose their history on the
next save. [State export and import](operations.md#back-up-and-restore)
don't transfer this file.

If ages look wrong, check the clock, target mapping and console stderr.
Missing, unreadable or malformed state starts unknown; zero or future
dates are ignored. If loading fails, the console preserves the file and
tracks subsequent changes only in memory until you repair it and restart.
After a successful load, a failed save leaves updates in memory and retries
**metadata only** on housekeeping. Check disk space, ownership and modes;
look for `secret-ages.json saved` after repair. **Don't repeat a store
write to fix a save error.** A crash or stale backup can lose changes or
repeat or suppress reminders. Before further writes, stop the console and
preserve suspect files privately. Restore only a verified current copy
for the same targets, or move the file aside and restart with unknown ages.
Reconcile against the store and audit outcomes, then establish dates with
planned rotations through the console.

## Change a running policy

Save the prior file, test the candidate and replace `BOOPIE_CONFIG`'s
contents atomically. Run `boopie admin reload` or send the console `SIGHUP`.
Check `config_reload` and the report for changed sessions and closed windows.
A rejected reload logs `config_reload_failed` and keeps the old policy;
restore the file too so the next restart works. Environment, new store
setup (including the first OAuth app), notifiers and copied credential
changes require restart.

- Removing a service or vault strips affected memberships and grants.
  Changing a resolved service closes its windows. Pending calls use current
  policy; an old approval can't grant standing access to a changed target.
  A changed resolved policy cancels protected prompts and invalidates
  outstanding approval proofs. A successful reload also clears connect tickets
  and pending [secret changes](reference/writer.md). With [quiet hours or backup](reference/scheduling.md),
  a changed policy cancels **all** held calls.
- Grants bind to the resolved definition (including `two_person`, `step_up`,
  service budgets, issuer settings and normalized vault approvers), **not credential values**. On
  startup or reload, changed or missing fingerprints drop stale `always`
  grants, including remembered approvals. Stale `approval` or `never`
  restrictions apply service-wide. Inspect `stale` in `grants list` JSON;
  revoke the original target or explicitly reapply a reviewed grant.
- On upgrade, equal-named service rate rules no longer share a counter;
  move a common cap to the vault if suitable. Recheck inherited tools and
  [OAuth bindings](oauth.md#disconnect-or-change-an-app).
- To roll back, validate and reload the saved configuration. Removed grants,
  memberships, windows and OAuth connections don't automatically come back.
  Reissue only what is still authorized, then retest a denied and an allowed
  path. See [reload details](reference/reload.md).
