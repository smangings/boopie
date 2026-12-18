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
- Each service needs a source, placement and explicit `permission`:
  `always` forwards without a permission prompt, `approval` waits, `never`
  refuses. With no tools this applies to the entire service. With tools, the
  **tool permissions** apply, not a fallback to the service permission.
- A built-in `template` can supply host, HTTPS scheme, placement and tools.
  Available: `anthropic`, `github`, `gitlab`, `home-assistant`, `openai`,
  `proxmox`, `telegram`. Set a host for `home-assistant` and `proxmox`.
  Always supply the source and permission. The service permission caps
  inherited tools. Explicit `tools` replace the list (`[]` removes the
  filter); any explicit placement field replaces the **entire** placement.
  Don't weaken HTTPS on a template's default host. Review the [template
  matrix](../README.md#service-templates) on upgrades or write out the fields
  to pin behavior. Inspect expanded services with `boopie config check`.

## Choose a credential

Use exactly one source per `credential`:

| Source | Preparation | When read |
| --- | --- | --- |
| `value_file` | Single file name under `CREDENTIALS_DIRECTORY`, not a path. Private regular file or [sealed counterpart](operations.md#seal-credentials). | Checked on startup/reload, read again for each request. |
| `secret` | [Configure the secret store](broker.md#connect-a-secret-store) and use a unique variable-style key. | Fetched after authorization on each call, not during validation. |
| `oauth` | Configure and [connect an app](oauth.md); name it here. | Access token from the console's cache or a refresh. |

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
path before insertion. See [placement constraints](../README.md#credentials).
Test against a controlled endpoint without logging the header. A 502
`credential_unavailable` means no upstream call; check the named source and
file permissions. Rotate the source, not the client session, to retire an
API key. Restart for copied credentials such as systemd `LoadCredential`.

## Predict the decision

Use `methods` and a case-sensitive `path` on tools and rules. Omitted
methods or `["*"]` match all supported methods. GET doesn't imply HEAD.
`*` spans slashes; `/admin/*` misses `/admin` and `/Admin/users`. Queries
and bodies do **not** narrow a rule. Test both sides of each boundary.

`rules` can appear globally, on a vault and on a service (up to 256 per
list, unique names in each list). The decision order below is the `step`
in `boopie check`, **not** a first-match walk down the JSON. Within one
rule action, global precedes vault, then service, in file order.

1. Require an open session, matching host in its vault and included service.
2. A matching `block` denies. Use this for a non-negotiable prohibition.
3. An applicable `never` grant denies.
4. A spent `rate_limit` denies with `Retry-After`.
5. An `approval` grant can hold an otherwise eligible request.
6. An `approval` rule holds even with an `always` grant or open window.
7. An `allow` rule (service scope only) can open **even a path with no
   matching tool**. Treat it as an explicit exception.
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
can still cost a slot. Counters are in memory, not durable quotas.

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
See [limits and report fields](../README.md#policy-tests). Keep case names,
URLs and reports non-sensitive. `check` doesn't test real files, network,
store access or saved session state.

## Issue a session

1. Sign in to the [protected console](install.md#protect-the-pages). Check
   the overview for the intended vault and rules. Open **Agent sessions** → new
   session (`/session/new`). Give it a non-sensitive label, select at least
   one service in a single vault and set hours (1–2160, default 24).
2. Save the token immediately. The creator has five minutes to view the
   token page **once**; only its hash persists. Use a private channel to
   deliver it to the requester. Lost or logged? End this session and create
   another. A session ID is not the token.
3. Have the requester [preview access](proxy.md#inspect-your-access).
   On `/sessions/{id}` change services, move the end time, or grant and
   revoke permissions on a service or tool. **Setting a grant also adds the
   service if missing.** Review the other tools this enables. Revoking a
   grant returns to underlying policy, not necessarily denial. Removing a
   service drops its grants and windows. Check access again after each edit.
4. Moving the end time sets hours **from now** and can reopen an expired
   session. **End session** is final. Check that `status` no longer shows
   open. The console retains up to 200 sessions; closed rows age out after
   seven days. Don't delete `sessions.json` to make space.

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
Unset the service variable and restart to disable CLI access.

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
- Grants bind to the resolved definition, **not credential values**. On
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
  path. See [reload details](../README.md#reload-the-trust-config).
