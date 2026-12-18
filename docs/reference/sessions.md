# Machine sessions and agent connect

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

There are two ways to get a session without an existing token. A machine
key is for unattended jobs with a fixed limit. `boopie connect` is for a
person starting an agent without a machine key. Neither command prints the
session token or gives the agent a standing grant or approval window.

**Enable the issuer on the console.** This is a separate HTTPS listener,
off unless `BOOPIE_ISSUER_BIND` is set to a specific `IP:port`. Bind it on a
private network and restrict access to intended agents. Anyone who can reach
it can ask for a connect prompt. Set `BOOPIE_ISSUER_CERT_FILE` (PEM server
certificate and chain, leaf first) and `BOOPIE_ISSUER_KEY_FILE` (matching
unencrypted PEM private key). Use absolute paths to private, single-link
regular files owned by the console user (0600, no symlinks, at most 128 KiB
each), **outside the service credentials directory**. Restart to rotate.
Use a separate server identity, not the proxy interception CA. The issuer
serves no admin pages and does not accept plaintext HTTP. This protects
issuance, not the later proxy hop: keep that hop protected too (see [Proxy](proxy.md)).

**On the agent**, set `BOOPIE_ISSUER_URL` to the HTTPS origin matching the
certificate, with no path or trailing slash. By default the client uses system
trust. For a private issuer set `BOOPIE_ISSUER_CA_FILE` to its trusted PEM CA
certificate instead. The client checks the certificate and host, ignores
proxy settings and follows no redirects. Set `BOOPIE_SESSION_FILE` to an
absolute path in an existing private directory (0700, owned by this user,
no symlinks). For example:

```sh
export BOOPIE_ISSUER_URL=https://example.com:8443
export BOOPIE_SESSION_FILE=/run/boopie/session
# For unattended use (instead, run boopie connect for interactive access):
BOOPIE_MACHINE_KEY_FILE=/run/boopie/machine boopie sessions create --service example-api --hours 2
```

Both commands replace `BOOPIE_SESSION_FILE` atomically (private 0600 file,
via a random `.boopie-*.tmp` in the same directory) only on receipt of a
valid token. A denial or error leaves the previous file in place. Check the
exit code before using it: 0 success, 1 transport/file error or rate limit,
2 usage, 5 refused or expired. A lost reply or local write failure can leave
an issued session on the console; end it on the admin page. `boopie run`,
`exec` and `status` still need `BOOPIE_PROXY_URL` to use the saved session.

## Machine keys

On the admin page, open **Machines** (`GET /machines`). Give
the machine a unique name (1–64 letters, digits, `.`, `_`, `-`, starting
with a letter or digit), pick services in one vault, set a maximum session
length (1–2160 hours) and key lifetime (1–365 days, default 90). `POST
/machines` shows a random 256-bit key **once**. Transfer it securely to the
agent as `BOOPIE_MACHINE_KEY_FILE` (absolute path, private regular file,
0600, single link, owned by the reader, no symlinks). Keep it separate from
the session file and inaccessible to untrusted children. Removing the file
variable from the child environment does not isolate files from the same UID.

The list shows each machine's immutable ID, name, status and first and last
successful session issuance in UTC. Creating a key, viewing the page, failed
requests and using an existing session don't count. **Never used** means no
session has been issued. Older keys show **unknown** for missing history;
after the next successful issuance, last seen is known but first seen stays
unknown. One-time `connect` sessions have no machine ID; manage them under
**Agent sessions**.

- `boopie sessions create --service NAME [--service NAME ...] [--hours N]`
  requests an explicit subset, default one hour. No vault override. An
  unknown service, an excessive lifetime or an end past key expiry refuses
  the whole request. Normal call policy still applies, including approvals.
  Machine sessions can be shortened or narrowed, not extended or expanded.
  Each machine can have at most 16 open sessions. At its limit or when 180
  total rows are stored, it can only reuse its own closed or expired rows.
  Machines cannot consume the final 20 slots reserved for interactive use.
- `POST /machines/{id}/pause` stops issuance but leaves existing sessions
  alone. `POST /machines/{id}/resume` only works before expiry. `POST
  /machines/{id}/revoke` ends all sessions from that machine and permanently
  removes the key and all its session rows. This cancels their pending approvals
  and closes their windows. Reusing the name creates a different identity.
  Revoke closes admission, cancels queued calls where possible, and waits up
  to five seconds for that machine's registered sends, including credential
  issuance and session-bound token exchanges. Success means those sends have
  finished through upstream response headers or certificate delivery, not that
  response bodies have finished streaming. Already transmitted requests cannot
  be recalled. If the wait times out, the page reports an incomplete drain
  and the console audits `machine_revoke_incomplete`. The key and sessions
  stay revoked, but previously registered calls may still be in flight.
- `STATE_DIRECTORY/machines.json` (version 1, 0600, at most 200 machines and
  1 MiB) stores only key SHA-256 hashes and metadata. The optional `usage`
  field preserves seen times across restarts and session pruning. Last seen
  never moves backward if the clock is corrected. Expired
  rows are pruned on creation. `sessions.json` links children by immutable
  `machine_id`.
  State export does not include machine keys or their hashes. Provision new
  machines after restoring to a fresh console.

**Upgrade and downgrade:** Existing version 1 machine files load unchanged.
Binaries from before usage tracking reject `machines.json` rows containing
`usage`; revoke those machines before downgrading and provision fresh keys
on the older console. Binaries predating machines reject `sessions.json`
while any row has `machine_id`. Revoking a machine removes its rows.
Alternatively, before downgrading, stop machine issuance, end those sessions
and let the current console purge the ended rows after seven days. Verify that
no `machine_id` rows remain before starting the older binary.

## Interactive connections

Configure a console notifier (see [Admin page](page.md)). `boopie connect`
prints an eight-character comparison code on stderr. The push links to
`GET /connect/{id}` behind the login gate. **Deny unexpected requests or a
code mismatch.** If the code matches the requesting terminal, select services
from one vault and an end time (1–2160 hours from approval). The forms post
to `/connect/{id}/approve` or `/connect/{id}/deny`. All machine and connect
admin actions require the same origin checks and single-use, action-bound
CSRF tokens as session forms.

## Issuer API

Use the CLI unless implementing a requester. Send origin-form HTTPS POSTs
with exactly `Content-Type: application/json`, no query or `Origin` header.
Replies use `application/octet-stream` and `Cache-Control: no-store`. Successful
session delivery is HTTP 200 with the **raw token**, not a JSON object. Never
log request or response bodies.

- **400**: wrong method or path, a query or authority in the request target,
  an `Origin` header, or missing or incorrect `Content-Type`.
- **403**: the operation was refused. Malformed JSON, unknown fields and
  bodies over **16 KiB** get the same empty response as a refused key. Check
  the body format and size before replacing credentials.
- **429**: the request was throttled. This can also happen to invalid requests.

### Request bodies

- `/sessions/create` takes `key`, `services` (array of names) and integer
  `hours`. The CLI supplies 1 when `--hours` is omitted.
- `/connect/start` takes exactly the two bytes `{}`. A 200 reply contains
  JSON `id`, `code` and `secret`. Show only the comparison code.
- `/connect/poll` takes `id` and `secret`. HTTP 202 means pending; a 200
  delivers the session once.

For [command-scoped sessions](run.md#a-session-for-one-command), use
`/sessions/run` and `/sessions/end` instead:

- `/sessions/run` takes `key` and `scope` (`{"services":["example-api"]}`
  or `"vault_default"`). Only the server sets the deadline.
- `/sessions/end` takes only `token`, never a session ID. It ends just the
  matching run, cancels pending approvals and closes its windows. Repeating
  the request for a retained, stopped run also returns 204. Neither route
  is served on the forwarding proxy.

### Limits and retries

The issuer accepts up to 32 concurrent connections, with a 10-second deadline
per connection including the TLS handshake.

Per rolling minute, creations (including runs) allow 60 requests overall
and 30 per peer; polls allow 600 overall and 150 per peer. Each route group
counts invalid credentials separately with the same limits. Starts allow 4
overall and 2 per peer. Failed ends allow 120 overall and 60 per peer; valid
run cleanup is independent of these limits. On 429 or transient failure the
CLI retries the same end up to three times within its five-second deadline.
At most 16 connect requests (4 per peer) wait in memory for up to five minutes, less with an [approval schedule](scheduling.md).
The issuer uses the TCP peer IP, not forwarded headers. Agents sharing a NAT
or reverse proxy share its limits. Multiple addresses can still exhaust global
capacity, so restrict network access even with these limits.

The CLI polls every two seconds. After HTTP 429 or a transient connection
failure it retries only the same poll, waiting 2, 4, then at most 8 seconds
between attempts. A pending reply resets the delay. Retries never extend the
five-minute deadline or repeat a start or machine creation. Denial, certificate
validation failure and malformed responses stop the command.

The ID and code cannot redeem a request. A separate random polling
secret (only its hash held by the console) claims the approved session once.
The token is issued at redemption, not on the page. Denial, timeout, trust
reload or restart invalidates the request. The audit log records machine
changes, session creation, connection requests, decisions, expiry, redemption
and refusals without keys, polling secrets or session tokens.
