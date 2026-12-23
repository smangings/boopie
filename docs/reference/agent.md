# Agent routes

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

An origin-form request under `/.boopie/` is answered by the proxy itself. An
absolute `http://host/...` target is always a service call, and so is an
origin-form `/r/...` path, so none of them collide. Both agent routes need
the session token in the same header as a call through the proxy
(`Proxy-Authorization` or `X-Boopie-Session`, not `Authorization`). They answer only about the session that token matches. Neither one
connects to a service, reads a credential file, fetches from the secret
store, counts against a rate limit, or creates an approval. Neither returns
the token, the approver, or anything about a service's credential: its
source (file, secret name, OAuth app or issuer) or its placement (header, prefix, query
parameter, path template, or basic-auth user). They write no audit line,
except a refused token, which is a `proxy_deny` line like any other refused
token.

| Route | Answer |
|---|---|
| `GET /.boopie/v1/session` | The session's `id`, `label`, `vault`, `state` (`open`, `expired`, or `ended`), `ends_unix`, `ends`, its `services`, and its `ssh_keys` when it has any. Each service has `name`, `host`, `scheme`, `permission`, and `tools` (`name`, `methods`, `path`, `permission`). Each SSH key has `name`, `public_key`, `fingerprint`, `hosts`, and `repos`. A session that is not open lists no services and no keys. See [SSH keys](ssh.md) |
| `POST /.boopie/v1/check` | The body is `{"method": "GET", "url": "http://<service-host>/<path>"}`, at most 4096 bytes. The URL is parsed exactly as a proxied request line, so a path the proxy would refuse is refused here with 400. The answer is what the policy would do now: `outcome` (`allow`, `approval`, `deny`, or `rate_limited`), the canonical `method`, `host`, and `path`, the `step` and `reason` that decided it, and, when they apply, `service`, `rule`, `rule_scope` (`global`, `vault`, or `service`: where that rule is written), `tools`, `permission`, `retry_after`, and a `message` |

A listed `permission` is the session's: a current grant replaces the
configured value, and a current whole-service grant covers each tool without
its own current grant. Stale restrictions apply to the entire service and
can only tighten these permissions. [Passkeys and paired approval](../approvals.md#who-can-vote)
can raise `always` to `approval`. Rules still apply on top. For a service
with tools, a path no tool matches is `never` unless an allow rule matches.
`check` answers for one call.

`step` is the number in the [trust-model order](policy.md). `reason` is one of:

| `step` | `reason` |
|---|---|
| 1 | `session_ended`, `no_service`, `service_not_in_session` |
| 2 | `block_rule`, `body_unavailable` |
| 3 | `grant_never` |
| 4 | `rate_limit` |
| 5 | `step_up`, `two_person`, `grant_approval`, `approval_window` |
| 6 | `approval_rule` |
| 7 | `allow_rule` |
| 8 | `grant`, `tool_permission`, `service_permission`, `no_matching_tool`, `approval_window` |

`approval_window` means the call would wait for approval at that step, and
an open approval window lets it through, so `outcome` is `allow`.

`check` does not count approvals already waiting or requests in flight, so a
call it reports as `allow` or `approval` can still get `busy`. It doesn't
reserve [spending capacity](spend.md) or prove a call can be sent.

## Agent commands

These ask the agent routes. They use the same proxy and session settings
as `boopie run` (see [Client profiles](profiles.md)). None of them
prints the token. As a last guard, any copy of the token in text from the
proxy is replaced with `[token]` before it is printed. Control characters in a table or TSV cell become spaces.

```text
boopie status
boopie services [NAME]
boopie check <METHOD> <URL>
boopie ssh-keys
```

- `boopie status` shows whether a session is set up, whether the proxy
  answers, and the session's state, vault, and end time. Its `state` is
  `open`, `expired`, `ended`, `not_configured`, `refused`, `proxy_down`, or
  `error`. With no token, it still asks the proxy, to report whether it
  answers.
- `boopie services` lists the services in the session with their host,
  scheme, and permission, and each tool's methods, path glob, and permission.
  `boopie services NAME` lists one, and exits 3 when the session does not
  have it. `*` in the methods column means any method.
- `boopie ssh-keys` lists the session's SSH keys with their fingerprints.
  See [SSH keys](ssh.md).
- `boopie check GET http://api.example.com/v1/items` prints the outcome and
  the step, reason, rule, and rule scope that decided it. It sends nothing to the service
  and creates no approval. The method may be lower case. The URL is the one
  the agent would send to the proxy, so it is `http://` even for a service
  whose scheme is `https`.

In JSON, `status` is an object with `state`, `proxy_url`, `token_source`
(`BOOPIE_SESSION_FILE` or `BOOPIE_SESSION`), `session_file`, `proxy` (`up`,
`down`, or `unknown`), `session` (`id`, `label`, `vault`, `state`,
`ends_unix`, `ends`, and the number of `services`), and `message` when
something is wrong. `services` is an array of services, shaped as in the
session route. `check` is the check route's answer.

`-o` / `--output` is `json`, `table`, `tsv`, or `none`. The default is a
table when stdout is a terminal, and JSON when it is piped. TSV has a header
line. For `status` and `check` that is one line of keys and one line of
values. For `services` it is one line per service, with `-` in the tool
columns, and one line per tool. `none` prints nothing on stdout. Errors go
to stderr in every format.

| Exit code | Meaning |
|---|---|
| 0 | OK. For `check`, the call would be allowed or held for approval |
| 1 | An error: the proxy does not answer, or its reply cannot be read |
| 2 | A usage error, or no usable session: not set up, refused, expired, or ended |
| 3 | Not found: `services NAME` names a service that is not in the session |
| 5 | Denied: `check` reports `deny` or `rate_limited`. For `secrets`, `secret read`, `run --secret`, and `run --bundle`, the broker refused |

`run` and `exec` exit with the command's own code (see [Run a command](run.md)).
