# Call an API through the proxy

For Streamable HTTP tool clients, use the [MCP gateway](mcp.md) instead
of the forward or reverse routes below.

[Handbook](README.md) · [Local exercise](first-request.md) · [Policy reference](console.md#predict-the-decision)

The agent needs a [console session](console.md#issue-a-session), not the
operator login, a pairing token or an upstream credential. The agent-to-proxy
hop is **plain HTTP**. Use loopback or an encrypted private route, never a
bare LAN. The upstream hop uses the scheme in the service definition.

## Select a client profile

To avoid sending a session to the wrong proxy, keep each pair together.
Profiles are optional. In a private `~/.config/boopie` directory (`0700`),
save `config.toml` (`0600`, at most 64 KiB) with **paths, not tokens**:

```toml
[profiles.demo]
proxy_url = "http://127.0.0.1:10255"
session_file = "/run/boopie/demo.session"

[profiles.releases]
relay_url = "wss://relay.example.com"
identity_file = "/run/boopie/requester.token"
```

- Use absolute paths without `..`, symlinks, `~` or variable expansion.
  Keep files private, single-link and reader-owned. Profile URLs are origins
  only. This isn't the server's `BOOPIE_CONFIG`; no project file is searched.
- `--profile demo` overrides `BOOPIE_PROFILE`, then top-level `default_profile`
  (put it before the tables). With none selected, only environment settings
  apply. A missing selected profile or unsafe config fails, even with overrides.
- Unset `BOOPIE_PROXY_URL`, `BOOPIE_SESSION_FILE` and `BOOPIE_SESSION` together
  before `boopie --profile demo status`. Check the vault and services. An
  environment session **must** have its own proxy URL; changing the URL
  requires an explicit environment session. Don't fix a mismatch by pointing
  an existing token at an unverified proxy.
- For [broker commands](broker.md#run-with-secrets), `BOOPIE_RELAY_URL` overrides
  the profile relay; `--identity-file PATH` overrides `BOOPIE_IDENTITY_FILE`,
  then the profile path. Try `boopie secrets --profile releases`. Use a
  relay-only profile **and clear proxy/session overrides** to avoid passing
  an unrelated session to a child. Removing the file and unsetting overrides
  doesn't revoke any credential.

## Inspect your access

[Connect or use a machine key](console.md#obtain-a-session-over-https), or
put the 64 lowercase hex characters in a private, single-link regular file
you own (`0600`, optional final newline). Substitute your proxy and session
path. The example port is not a binary default.

```sh
export BOOPIE_PROXY_URL=http://127.0.0.1:10255
export BOOPIE_SESSION_FILE="$HOME/.boopie/session"
boopie status
boopie services
boopie services example-api -o json
boopie check GET http://api.example.com/v1/items
```

`BOOPIE_PROXY_URL` needs `http://host:port`, no user, path or query. The
file wins over `BOOPIE_SESSION` if both are set. Expect `open`, the intended
vault, expiry and service. A closed session lists no services. `status` can
check proxy reachability even without a token. Never paste its file contents
into a report.

`services` shows permissions and tools, not credentials. `check` adds rules,
current windows and rate state for one call. Read **outcome**, not just exit
status: `allow` and `approval` both exit 0; `deny` and `rate_limited` exit 5.
A preview doesn't call the service, fetch credentials, reserve capacity,
spend budget or create an approval. It has no body: expect `body_unavailable`
for [body rules](console.md#match-a-request-body). It shows a [canary's](operations.md#set-a-canary)
advertised policy, **not** its live denial. Never use a real call to probe for decoys.

For custom clients these are origin-form `GET /.boopie/v1/session` and
`POST /.boopie/v1/check` on the proxy with forward-proxy authentication.
Send e.g. `{"method":"GET","url":"http://api.example.com/v1/items"}`
(max 4096 bytes). See [agent response fields](reference/agent.md).

## Restrict a command to the proxy

`boopie run --enforce` is opt-in. Use it when a program might ignore
proxy variables or fall back to a direct connection. It requires a **new
session for one command**, not `exec`, a saved session or a secrets-only
run. The default without `--enforce` is unchanged: proxy settings alone
**do not** restrict network access.

1. Use an unprivileged account on native 64-bit Linux (x86-64 or little-endian
   arm64). The kernel and your runtime must allow a new user and network
   namespace, single-ID mappings through `/proc`, loopback configuration
   inside that namespace and seccomp filters. Use a terminal, regular file,
   pipe or `/dev/null` for each standard stream, not a socket. Other inherited
   descriptors are closed. No host firewall change or root helper is needed.
2. Ask the operator for a [machine key and HTTPS issuer](console.md#obtain-a-session-over-https)
   and a harmless service in its scope. Use a private machine key file and a
   trusted console proxy on loopback or a protected route. The parent sends
   the bearer to that proxy **over plain HTTP**, even for HTTPS destinations.
   Use a profile without a session. Substitute your trusted addresses, path,
   service and read-only operation below. Keep shell tracing and verbose HTTP
   logging off: the local proxy URL contains a temporary Basic password.

   ```sh
   (
     unset BOOPIE_SESSION BOOPIE_SESSION_FILE BOOPIE_PROFILE
     export BOOPIE_MACHINE_KEY_FILE=/run/boopie/machine
     export BOOPIE_ISSUER_URL=https://example.com:8443
     export BOOPIE_PROXY_URL=http://127.0.0.1:10255
     boopie run --enforce --services example-api --no-inherit-env -- \
       curl -q -fsS --max-time 90 -o /dev/null http://api.example.com/v1/items
   )
   ```

   Use `BOOPIE_ISSUER_CA_FILE` for a private issuer CA. For HTTPS clients
   also configure [interception and the separate proxy CA](#use-an-https-client).
   The program must support an HTTP forward proxy with Basic authentication.
   Approvals and service policy still apply. Look for the expected decision
   in [Activity](operations.md#review-activity) and a stopped session on exit.
3. To check isolation without calling an API, replace the last two lines of
   the subshell with the following (requires Python 3). It still issues a
   short-lived session. Expect `direct UDP blocked`, not an open socket:

   ```sh
   boopie run --enforce --services example-api --no-inherit-env -- python3 -I -S -c '
   import socket
   try:
       socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
   except OSError:
       print("direct UDP blocked")
   else:
       raise SystemExit("unexpected UDP access")'
   ```

**What is isolated.** Before requesting any secret or issuing a session,
Boopie prepares a private loopback network. The parent serves its only
listener and holds the session token. The command and descendants can open
IPv4 TCP connections to this authenticated adapter, not to host loopback or
external networks. Removing proxy variables doesn't restore access. Direct
DNS, UDP, IPv6, raw sockets, new Unix socket connections and listening are
blocked. Tools that require local DNS, socket-based helpers, servers,
`io_uring` or a different executable ABI may fail. A denied socket operation
can report `Operation not permitted` even when the upstream is healthy.

**What isn't isolated.** This isn't a sandbox for hostile code. Files
(including readable key files), same-user processes, terminals, pipes and
other IPC remain trust boundaries. Another process could act on the
command's behalf. The command can still use permitted APIs and copy any
values granted by `--secret` or `--bundle`. Use separate OS identities and
stronger isolation for untrusted workloads. Stopping the direct child does
not kill every descendant; descendants retain the network restrictions and
lose the proxy when the parent stops serving.

**Recovery.** If setup is unavailable, the CLI exits 2 without starting the
command or retrying without enforcement. Check for a session in the selected
profile, socket-based stdio, missing procfs or a runtime that denies user
namespaces or seccomp. Move to a compatible runner rather than weakening
host policy. If a client cannot connect, check proxy support, service scope
and CA configuration. After issuance the parent tries to end the session on
exit or failure. If it cannot confirm cleanup, check the console and end any
open session; otherwise it expires within one hour or at machine key expiry,
whichever is sooner. Revocation cannot undo a forwarded request or recall a
released value.

## Request an approval window

If you need repeated access, ask **before** making a call. Use the same
private proxy and open session as `check`. No service is added, no call is
sent, no credential is fetched and no new token is issued. **Never put
secrets in the reason**: arguments may be visible in process listings and
shell history. The reason is shown to the approver, not logged or pushed.

For the [sample vault](console.md#describe-a-vault), with `example-api` in
the session and its `read` tool set to `approval`:

```sh
boopie services example-api
boopie check GET http://api.example.com/v1/items
boopie request --service example-api --tool read --for 30m --reason 'Review inventory'
boopie check GET http://api.example.com/v1/items
```

Expect `approval` first. Leave the command connected while the approver
[reviews the window](approvals.md#requested-windows). Success reports the
expiry in UTC (`until_unix` in JSON, seconds since the Unix epoch); the
second check should say `allow` with reason `approval_window`. After expiry
or [revocation](approvals.md#stop-standing-access), repeat the check and
expect `approval` again if policy hasn't changed. `services` still shows
the underlying permission. `check` does not reserve a future call.

- Request one assigned service with **no** `--tool` if it has no tools;
  otherwise select one named tool. Only an effective `approval` permission
  qualifies. No widening `never`, bypassing passkeys or two-person checks,
  or stacking a second request on a pending or open window for that target.
  Windows are unavailable for services with `mcp_path`.
  Machine sessions follow the same limits. A child using only the private
  loopback proxy for a command-scoped run has no token for this CLI.
- Use `--for 1m` through `--for 120m` (whole minutes) and 1–240 UTF-8 bytes
  of nonblank, single-line text. Controls, token-like values and some opaque
  identifiers are rejected; detection cannot recognize arbitrary secrets.
- The wait is at most three minutes by default; quiet hours can queue or
  deny, not extend it. CLI response deadline: 190 seconds, no automatic
  resubmission. Denial, cancellation or approval timeout exits 5. Check
  session, target, rules and active windows before asking again. For a
  lost connection or uncertain result, **check first**: the decision may
  already have committed. Ask the operator to revoke any unwanted window.

Custom clients: send one origin-form `POST /.boopie/v1/request` to the
proxy with the same session header as a forward call, `Content-Length`
and a JSON body up to 4096 bytes, for example
`{"service":"example-api","tool":"read","minutes":30,"reason":"Review inventory"}`.
Don't half-close the socket or pipeline another request. `200` returns
an integer expiry, e.g. `{"until_unix":1893456000}`. See [failures](#diagnose-a-failure):
`400` invalid input, `405` wrong method, `407` missing or invalid session,
`403` `denied`, `approval_denied` (also cancellation) or `approval_timeout`,
`503` busy. A `404` can mean the console needs upgrading.

## Send a call

The examples below **reuse an existing session**. For a machine job without
a session file, [start a session for one command](reference/run.md#a-session-for-one-command).
In that mode the parent holds the token, and the child uses an authenticated
loopback proxy instead of a session header. Keep its URL private.
If the console is local and the program supports Unix sockets, use
[`run --bind-process`](process-runs.md) to restrict new connections to
that one process instead. The example there needs no proxy password.

With an existing session, `boopie exec` and `boopie run` set `HTTP_PROXY`,
`http_proxy` and `BOOPIE_SESSION` for the child. They **don't add the HTTP
authentication header** for an arbitrary program. `exec` refuses secret
options. Neither command prevents other network access in this mode. Use a trusted
client, disable tracing and avoid verbose HTTP logs and redirect following.

**Forward proxy:** send the absolute `http://` service URL even if Boopie
dials HTTPS. Supply exactly one `Proxy-Authorization: Bearer …` or
`X-Boopie-Session: …` to the proxy. With curl 7.55+ this keeps the token
out of the argument list and uses a proxy-only header:

```sh
boopie exec --no-inherit-env --shell /bin/sh -- '
  printf "Proxy-Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
    curl -q -fsS --proxy "$http_proxy" --proxy-header @- http://api.example.com/v1/items
'
```

**Reverse route:** for a client with a configurable base URL instead of proxy
support, point directly at `http://<proxy>/r/<service-host>` and use exactly
one `Authorization: Bearer …` or `X-Boopie-Session: …`. This `/r/` is on the
agent port, **not** the broker page. With curl:

```sh
boopie exec --no-inherit-env --shell /bin/sh -- '
  printf "Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
    curl -q -fsS --noproxy "*" --header @- "$http_proxy/r/api.example.com/v1/items"
'
```

Replace the example host and path with a known harmless operation returned
by your operator. Check for an [approval](approvals.md#proxy-calls) if held,
then the expected upstream response. Both routes share policy and rate
limits. `CONNECT` is off by default. Use GET, HEAD, POST, PUT, PATCH,
DELETE or OPTIONS. For bodies send a single `Content-Length`, not chunked
encoding or `Expect`. Keep headers within 16 KiB and 40 fields, bodies
within 1 MiB (256 KiB with body rules). Avoid dot segments, encoded slashes
and backslashes.

The proxy strips session, identity/provenance and method-override headers
and replaces the configured credential field. Don't put tokens in URLs:
the presented session token is rejected, but other sensitive text can reach
the approval page, notifications and upstream logs. Audit omits the query
and redacts some opaque path values. The page shows the normalized path and
remaining query so the approver can check the actual target.

## Use an HTTPS client

For a trusted HTTP/1.1 tool that requires `https://` URLs, Boopie can
**terminate TLS and inspect the request**, not provide a general tunnel.
Skip this if the ordinary routes work. The proxy still verifies upstream TLS
separately. The session bearer goes to the proxy **before** TLS starts.

1. Operator: add top-level `"intercept_https": true` beside `vaults` and
   **restart** (reload rejects a change). The first start generates private
   `proxy-ca.key` and public `proxy-ca.pem` in `STATE_DIRECTORY`. Distribute
   **only the PEM certificate** over an authenticated channel. Keep the key
   private and the client copy protected from replacement. Never install this
   unconstrained CA system-wide or in the console's upstream trust store.
2. With the proxy/session pair above, substitute a harmless configured HTTPS
   endpoint and absolute public bundle path (PEM, at most 2 MiB):

   ```sh
   BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem \
     boopie exec --no-inherit-env -- curl -q --http1.1 -fsS https://api.example.com/v1/items
   ```

   `exec` and proxied `run` point `HTTPS_PROXY` and `https_proxy` at a
   command-lifetime loopback adapter, clear both cases of `NO_PROXY` and set
   `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`.
   Keep the adapter URL private: its Basic password is random per command.
   The adapter sends the session to Boopie. The child has `BOOPIE_SESSION` only
   when reusing a session, not with a [per-command session](reference/run.md#a-session-for-one-command).
3. Verify a matching [Activity decision](operations.md#review-activity) and
   expected approval, not just a successful response. Tools can ignore proxy
   or trust settings; restrict egress separately. Don't disable verification
   to work around pinning or a bad bundle. Check for one included, unambiguous
   HTTPS DNS service on port 443, matching CONNECT authority, Host and SNI,
   and one origin-form request per connection. No IP literals, passthrough,
   nested proxy routes or inner session overrides. Reconnect after a reload.
4. To disable, unset the client CA variable, remove trust and turn the option
   off with a restart. A stolen CA key can impersonate **any** site to trusting
   clients. For [rotation](reference/https.md), withdraw
   trust first, stop the console, retire **both** files, restart enabled and
   distribute the new PEM. An incomplete or mismatched pair blocks startup.
   Revoke exposed sessions and rotate affected credentials.

## What comes back

The proxy doesn't follow redirects or forward `Set-Cookie`. On the reverse
route it rewrites same-service absolute destinations under `/r/`, keeps
relative references and drops other absolute destinations. Links in bodies
or other headers can still leave the proxy. Never send the session along.

Boopie buffers and checks complete responses, including errors. It replaces
recognized echoes in the body and headers with `[redacted]`, drops matching
header names and removes invalidated digest headers. Check `X-Boopie-Redacted`
for a count and `response_scrubbed` in audit. Known token patterns are on by
default. A service's `"scrub_patterns": false` weakens this protection for
bodies and header values, not injected-value checks. Restore the default
and reload if unintended.

This is not a guarantee against a hostile upstream. Standalone values shorter
than eight bytes aren't searched on their own. Arbitrary transformations,
archives and split values can evade checks. Use long, scoped credentials and
trusted APIs. For [decoding limits](reference/scrubbing.md) and
refused partial or compressed responses see the detailed reference.

## Diagnose a failure

For [metered model requests](reference/spend.md), allow for approval and
up to **180 seconds upstream**, including up to 10 seconds to connect.
A lost client connection doesn't stop accounting. Missing usage on a 502
can leave the session ended and a shared budget blocked. Don't resend until
the operator reconciles charges. A competing request can get 403.

Inspect the response **status and `X-Boopie-Decision`**, not request headers.
An upstream copy of the decision header is stripped. An error without it can
come from the upstream or an intermediary. Don't automatically retry writes.

| Status / decision | Next check |
| --- | --- |
| 400 `bad_request`, 404 `not_found`, 405 `bad_request` | Check URL form, method, path normalization, token in URL, agent route, header duplication and body framing. |
| 407 or reverse 401 `unauthenticated` | Verify the right header for the route and run `status`. A proxy environment variable alone isn't enough. |
| 403 `denied` | Use `check` with the exact method and URL. Check [pause status](operations.md#pause-and-recover), body evidence, membership, block rules, stale restrictions and `changed_before_send` in audit. Ending access during fetch can still stop a call; a call already sent isn't cancelled. |
| 403 `approval_denied` or `approval_timeout` | Consult the approver. A fresh request is needed after denial or timeout. Don't loop. |
| 408 `timeout`, 429 `rate_limited`, 503 `busy` | Finish headers within 10 s and body within 30 s. Respect `Retry-After`. Check 4 waiting per session, 16 total (disconnected waits count until their original deadline), 64 in flight and the separate eight-slot mint limit. |
| 502 `credential_unavailable` | No service call; a credential issuer may already have been contacted. Operator checks file/store/placement, [issuer](console.md#mint-a-credential-per-call) or [OAuth](oauth.md#troubleshoot-renewal). |
| 502 `upstream_error` | Check connectivity and the 1 MiB response limit. `response_refused` can mean nonempty encoded content or partial content (206, `Content-Range`, multipart ranges). Request whole uncompressed data, not ranges. The API might already have acted. |

When finished, end the session with the operator and remove the local token
and environment settings. Deleting a file doesn't revoke copied tokens.
