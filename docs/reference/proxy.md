# Proxy

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

`BOOPIE_PROXY_BIND` must be a specific `ip:port`. `0.0.0.0` and `::` are
refused, and there is no default address. The listener is plain TCP, even
for the initial `CONNECT`. Bind it to loopback, or to a WireGuard
or Tailscale address. Do not put it on a bare LAN. Anyone who can open a
TCP connection can present a session token.

The agent sends an absolute-form request and exactly one of:

- `Proxy-Authorization: Bearer <64 hex characters>`
- `X-Boopie-Session: <64 hex characters>`

A tool that ignores proxy settings uses the [reverse route](#reverse-route) instead.

With an [existing session](profiles.md), curl 7.55+ and tracing off, keep
the token out of arguments. Use a harmless path on a trusted service:

```sh
boopie exec --no-inherit-env --shell /bin/sh -- '
  printf "Proxy-Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
    curl -q -fsS --proxy "$http_proxy" --proxy-header @- http://api.example.com/v1/items
'
```

`127.0.0.1:10255` is an example, not a default. The `Host` header is ignored;
the target host in the URL is the service host from the trust file. boopie
connects to that service's configured scheme and attaches the credential as
[Credentials](credentials.md) describes, dropping any client copy of it.
`X-HTTP-Method-Override`, `X-Original-URL`, and `X-Rewrite-URL` are dropped
on the way in, and an upstream `Set-Cookie` is not forwarded. Headers that a
proxy, CDN, or login gate uses to name the client, its host or scheme, or a
signed-in user are also dropped: `Forwarded`, `Via`, every `X-Forwarded-*`,
`X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
`X-Original-Host`, `X-Approver-Email`, `Remote-User`, and similar
(`is_provenance` in `src/console/proxy.rs` has the list). boopie does not set
them itself, so an upstream sees boopie's own address and no client claim.
The client's `Accept-Encoding` is replaced with `identity`, so the response
can be checked (see [Response scrubbing](scrubbing.md)). Redirects are not followed.
Headers must finish within 10 seconds and the body within 30. The proxy
stops reading the upstream body at 1 MiB. A path is refused when a segment
is `.` or `..`
after percent-encoded unreserved characters (`%2e`, `%2E`) are decoded, or
when it contains `%2f` or `%5c`. The request is not sent unless the path the
URL parser will request is the path the policy saw (with a `path_template`,
the template and the value in front of it). Query strings are forwarded.

**Keep secrets out of URLs.** All proxy forms and `boopie check` refuse a
URL containing the presented session token before policy evaluation. The
comparison ignores case and also checks the URL after one pass of decoding
percent-encoded unreserved characters. A refusal echoes no URL, sends no
push and makes no upstream request.

- The audit log omits the query. It replaces secret-shaped runs in the path
  with `[redacted]` and sets `path_redacted: true` if it changed the path.
- Pushes redact both the path and the query. A run of 32 or more characters
  from `A-Z a-z 0-9 - _ . ~ + = %` is hidden in full if it mixes letters
  and digits or contains at least 32 consecutive hex characters. This can
  also hide UUIDs, commit hashes and entire query parameters.
- The login-protected approval page shows the full normalized path and
  remaining client query verbatim: a hidden segment could change what the
  approver is authorizing. The page and push include the body length and
  SHA-256 digest, never the injected credential.

These safeguards catch copies of the presented token and reduce accidental
exposure of other opaque values. They cannot recognize every secret or stop
an agent deliberately disguising its token or sending it in the body.

A block writes `proxy_deny` and a spent rate limit writes
`proxy_rate_limited` to `audit.log`. Both include `rule` and `rule_scope`
(`global`, `vault`, or `service`) along with the session ID, method, host,
path and message. Refusals record `service` whenever policy matched a service,
regardless of rule scope. Repeated refusals on arrival for the same session and rule
write at most one line in 60 seconds, across all proxy forms. A refusal on
rechecking policy after human approval always gets a separate line with
`approved: true`. Denials without a matching rule omit the rule fields. A
policy preview spends no budget and writes no refusal for the simulated call.

Every refusal or error the proxy writes itself has an `X-Boopie-Decision`
header that says why. An upstream's copy of that header is dropped, so an
error without it came from the service. An agent can tell a policy refusal
from the service's own 403 or 502. The 200 answers of the [agent routes](agent.md)
have no decision header.

| Response | `X-Boopie-Decision` | When |
|---|---|---|
| 400 | `bad_request` | The presented session token in a URL (including `check`), a bad path, a `/r/` path that would leave its prefix, disabled or malformed `CONNECT`, an absolute `https://` target, a malformed header, unsupported cloud signing inputs, or a query or body on a certificate request |
| 404 | `not_found` | An unknown path under `/.boopie/` |
| 405 | `bad_request` | A known `/.boopie/` path with the wrong method |
| 407 | `unauthenticated` | No token, or a token that does not match a session |
| 401 | `unauthenticated` | The same, on a `/r/` request. It has `WWW-Authenticate: Bearer` instead of `Proxy-Authenticate` |
| 403 | `denied` | The policy refused the request, or the session ended while it waited |
| 403 | `approval_denied` | A person denied the approval |
| 403 | `approval_timeout` | Nobody answered the approval in time |
| 408 | `timeout` | The headers did not finish within 10 seconds, or the body within 30 |
| 429 | `rate_limited` | A rate limit is already spent (`Retry-After` is set) |
| 502 | `credential_unavailable` | The credential cannot be read, fetched, issued or placed. The service request is not sent |
| 502 | `upstream_error` | The upstream failed, its body passed 1 MiB, it sent a compressed body that Boopie cannot check, or [metered usage](spend.md) could not be established. The body does not include the upstream URL or the value |
| 503 | `busy` | Approval capacity reached (4 per session, 16 total; disconnected waits still count until their deadline), 64 requests in flight, or all eight issuer slots occupied |

## Reverse route

Some tools ignore `HTTP_PROXY` but let you set a base URL. Point one at
`http://<proxy>/r/<service-host>` and give it the session token as its
bearer token:

```sh
boopie exec --no-inherit-env --shell /bin/sh -- '
  printf "Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
    curl -q -fsS --noproxy "*" --header @- "$http_proxy/r/api.example.com/v1/items"
'
```

The request is origin-form, `GET /r/api.example.com/v1/items`, with exactly
one of:

- `Authorization: Bearer <64 hex characters>`
- `X-Boopie-Session: <64 hex characters>`

From there it is the same call as
`GET http://api.example.com/v1/items` through the proxy. It runs the same
policy and shares its rate limits. The approval page, the push, and the
audit log show it the same way. The credential is placed as
[Credentials](credentials.md) describes, and every rule in [Proxy](proxy.md) applies.

- **Service hosts only.** `<service-host>` is the first segment after `/r/`.
  It is checked as the host of an absolute URL, so a host that is not a
  service in the session's vault is refused like any other.
- **The path stays under its prefix.** Everything after the host is checked
  as an absolute-form path is. A `.` or `..` segment (encoded or not), `//`,
  `%2f`, `%5c`, a backslash, userinfo, or a scheme after `/r/` is refused
  with 400 before the policy runs, so a path cannot climb out of
  `/r/<service-host>/` to another host.
- **`Authorization` is boopie's.** It carries the session token and is never
  forwarded. A request that also sends `X-Boopie-Session` is refused rather
  than guessed at. To send the service a credential of its own, put it in
  the trust file.
- **A refused token is 401**, with `WWW-Authenticate: Bearer`, since the
  client is not using a proxy. The `X-Boopie-Decision` is still
  `unauthenticated`.
- **Redirects stay on the route.** A tool that followed a `Location` to the
  service directly would leave the proxy, and some send their
  `Authorization` header along. A `Location` that is an absolute path, or an
  absolute URL on the service's own scheme and host, is rewritten to
  `/r/<service-host>/<path>`. A relative reference is kept. Any other
  absolute URL is dropped, and the 3xx goes out without a `Location`.
  Absolute URLs elsewhere in a response, such as a `Link` header or a JSON
  field, are not rewritten. A tool that follows one leaves the proxy.

The listener is the same plain-TCP one, with the same binding advice. A
client can use `https://<proxy>/r/...` only when a TLS terminator sits in
front of it and passes the request through unchanged. The `Forwarded` and
`X-Forwarded-*` headers such a terminator adds are dropped like any client
copy, as [Proxy](proxy.md) says; boopie does not pass them on to the service.
