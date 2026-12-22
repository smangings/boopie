# Security boundaries

[Handbook](../README.md) · [Reference](README.md) · [Installation](../install.md)

Keep the two access paths separate. An approver signs in through a gate;
a requester uses a pairing or session, **not** the gate credential.

```text
Approver  -- HTTPS --> login gate -- private page socket --> broker or console
Requester -- pairing via relay --> broker   --> item or approved secret to requester
Requester -- protected HTTP hop --> proxy   --> credential to trusted upstream
Operator  -- private operator socket -------> console only
```

`aac run` normally needs a keypress in an `aac listen` window on one machine.
boopie's **aac-broker** is a second listener that runs on a server. It holds a
copy of **one** vault item and releases it to a paired `aac run` only after
a page decision or an applicable approval window. [Notifications](notifications.md)
are best effort and can be delayed or suppressed by [scheduling](scheduling.md).
The broker has no vault, no `bw` and no Bitwarden login.

It does not replace `aac listen`. It adds a remote route alongside it.

The broker is packaged as a container image (`Dockerfile`). The crate root is
still a plain Cargo package, so it can also be built from source. Hostnames,
the login gate, secrets and approver policy stay in your own configuration;
the image has none of them. This repository has no Nix files. To keep the
broker's traffic off Bitwarden's public relay, run your own relay:
Bitwarden's `ap-proxy` from the agent-access repository.

## Security model

The broker relies on the following boundaries:

- **The login gate authenticates approvers.** Anyone able to open the
  page socket directly can impersonate the gate.
  - The page is served only on a unix socket. The broker opens no TCP port
    unless you enable [metrics](metrics.md), which never serves the page.
    The page is reachable only by a process that can open that socket: the broker,
    and the reverse proxy when the socket's group is the proxy's group. Another
    local user, or another container that does not have the socket mounted,
    cannot reach the page around the login gate.
  - The proxy injects `X-Approver-Email` from the session. The optional
    [OIDC gate](../self-hosting.md#oidc-forward-auth) checks the allowlist
    on each request. Its signed cookie expires one hour after login, with
    no refresh. The next request goes back through the issuer. This may be
    just a redirect, but a full login must finish before the request expires.
  - Every state change is a POST with an exact `Origin` match,
    `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to the
    request and the approver.
  - The page can't be framed and isn't cached.
- **A late tap releases nothing.** An item request expires at most 100 s after it arrives,
  which is below `aac run`'s 120 s timeout. The expiry takes the same lock as a
  tap, so an approval after expiry is a no-op. Don't rely on the requester
  disconnecting to withdraw a request.
- **Keep the credential directory private.** The item, the notifier
  credentials, the identity key and the
  PSKs are files in the credentials directory (a container mount, or systemd
  `LoadCredential`). Each can be sealed, so the copy on disk is ciphertext
  (see [Sealed credential files](sealing.md)). None of them is baked into the image or
  configured as a secret environment variable. The [wrapper](pairing.md)
  does pass the pairing token to `aac` via its environment. Service users,
  requester processes and backups are part of the trust boundary. Keep
  secrets out of free text that can reach a log, push or page.
- **One item only.** `items.json` holds exactly one item. The broker denies at
  once and reports these refusals (repeats are rate-limited; see [Pushes](notifications.md)):
  - any other item ID, or a search;
  - a request without a reason;
  - a replayed request ID;
  - a requester on the deny-list.
- **The relay is not trusted with identity.**
  - Every session needs a PSK handshake; no session is cached.
  - A requester's name comes from the PSK it proved.
  - A fingerprint that turns up under another PSK name is denied, and its
    approval windows close.
- **Your existing `aac listen` keeps working.** `aac-broker-run` gives `aac` its
  own `HOME`, so plain `aac run` still reaches your usual listener.

The OIDC gate does not contact the issuer on every request:

| Event | Effect on existing OIDC sessions |
|---|---|
| Address removed from `approvers` and `login` recreated | Denied on the next request. |
| Account disabled and new logins refused by the issuer | Access can continue until expiry, at most one hour. |
| Issuer outage | No new logins; access ends within one hour. |
| Cookie stolen | Server rejects replay after the original hour, regardless of browser expiry. |
| `cookie_secret` rotated and `login` recreated | All existing sessions invalidated immediately. |

Out of scope:

- Root on the broker host, which can read everything.
- Backups of that host. They hold the credential copy, unless the files are
  sealed and the unseal key is bound to the TPM (see [Sealed credential files](sealing.md)). Rotate the item to retire old copies.

Keep the page and the relay off the public internet: reach them over a LAN or a
VPN such as Tailscale.

## Management console

`boopie` is the second binary in this crate. An agent calls a service through
it. The proxy checks that the session may use that service, attaches the
credential (from a file, the secret store, OAuth, or a per-request issuer),
and forwards the request. [Response scrubbing](scrubbing.md) can remove
recognized echoes, not every transformation. Trust the upstream; don't use
an echo service or assume a malicious service can't leak credentials. A certificate service instead returns a public SSH user certificate.

The shape of the trust model follows [onecli](https://github.com/onecli/onecli)
(Apache-2.0): a vault of services, a session that picks services from one
vault, and permissions of always, needs approval, or never. Those three words
are the `Permission` type in `src/permission.rs`. The code is not
taken from that project. Three differences matter:

- **Fail closed.** Every service names a permission. A host that is not a
  service in the session's vault is not forwarded.
- **Session grants.** The admin page can grant a permission to one session,
  for a whole service or one tool. A grant is tied to that service definition.
  After a change it can only restrict access (see [Reload the trust config](reload.md)).
  A block rule still denies. An approval rule still holds the request even
  when the grant says always. A grant of never still denies. An `allow` rule can override configured
  service or tool permissions, **even `never`**, not a grant of `approval`
  or `never`, a block or a spent rate limit. [Policy order](policy.md).
- **No blind tunnel.** By default the agent sends `http://<service-host>/<path>`
  to the proxy, or calls `http://<proxy>/r/<service-host>/<path>` when its
  tool ignores proxy settings. boopie dials the configured service scheme,
  which may be `https`. Optional HTTPS interception terminates TLS at the
  proxy so it can still check every request.
