# boopie

boopie is a one-stop host for homelab services that let agents do work
without holding credentials.

- **Notify, then approve.** Send a notification so you can approve or deny
  from your phone, the same remote approval as today.
- **Run commands with secrets.** Pull secrets from Bitwarden Secrets
  Manager (`bws`) and run a command with those credentials after approval.
- **Host MCP servers.** Create and host MCP servers that inject credentials
  themselves. An agent connecting still raises a phone notification, so
  access stays fine-grained and the secret stays on the host.

Secret-backed commands and MCP hosting are the direction. This repository
today is the approval broker for
[Bitwarden Agent Access](https://github.com/bitwarden/agent-access).

`aac run` normally needs a keypress in an `aac listen` window on one machine.
boopie's **aac-broker** is a second listener that runs on a server. It holds a
copy of **one** vault item and releases it to a paired `aac run` only after
someone approves the request on a web page behind your login gate. Each request
is pushed to [ntfy](https://ntfy.sh) with a link to that page. The broker has no
vault, no `bw` and no Bitwarden login.

It does not replace `aac listen`. It adds a remote route alongside it.

This repository holds:

| Path | What |
|---|---|
| `Cargo.toml`, `src/`, `tests/` | `aac-broker`, the listener and its approval page (MIT; Rust `>= 1.94.1`, on `ap-client` 0.11.0 and `smithy-rs`) |
| `model/approval.smithy`, `smithy-build.json` | Smithy model and codegen config for the approval HTTP service |
| `crates/aac-broker-server/` | Committed `smithy-rs` generated server SDK crate (`Apache-2.0`) |
| `scripts/regen-server` | Regenerates `crates/aac-broker-server/` with Smithy CLI 1.74.1 and refreshes `Cargo.lock` |
| `scripts/aac-broker-run` | A wrapper for requesters: `aac run` against the broker with a pairing token |

Packaging and deployment (systemd units, secrets, reverse proxy) belong in your
own configuration. This repository has no Nix files, and its root is a plain
Cargo crate, so a packager can use it directly as the source. To keep the
broker's traffic off Bitwarden's public relay, you can run your own relay:
Bitwarden's `ap-proxy` from the agent-access repository.

## Security model

What it is built to prevent:

- **Only your login session can approve.**
  - The page is served on a unix socket that only root, the reverse proxy's
    group and the broker can open. The broker opens no TCP port, so no other
    local user can reach the page around the login gate.
  - The proxy injects `X-Approver-Email` from the session.
  - Every state change is a POST with an exact `Origin` match,
    `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to the
    request and the approver.
  - The page can't be framed and isn't cached.
- **A late tap releases nothing.** A request expires 100 s after it arrives,
  which is below `aac run`'s 120 s timeout. The expiry takes the same lock as a
  tap, so an approval after the requester gave up is a no-op.
- **No secret at rest outside its credential files.** The item, the ntfy token,
  the identity key and the PSKs reach the service through systemd
  `LoadCredential`. None of them appears in the journal, the audit log or a
  push, and neither the broker nor `aac-broker-run` prints a PSK, token or key.
- **One item only.** `items.json` holds exactly one item. The broker denies at
  once, pushes and logs each of these:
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

Out of scope:

- Root on the broker host, which can read everything.
- Backups of that host. They hold the credential copy; rotate the item to retire
  old copies.

Keep the page and the relay off the public internet: reach them over a LAN or a
VPN such as Tailscale.

## Build and test

```sh
cargo test --locked
cargo clippy --no-deps --all-targets -- -D warnings
cargo build --release --locked      # target/release/aac-broker
```

The tests and build need only Rust (`>= 1.94.1`) and no network, so a packager's
check phase can run them directly. Smithy CLI 1.74.1 is needed only when
regenerating `crates/aac-broker-server/` after changing `model/approval.smithy`
or `smithy-build.json`:

```sh
scripts/regen-server
```

## How to run it

The broker runs only under systemd, with socket activation. A minimal pair of
units follows. Adjust the names, user and paths to suit; the details of each
input are under *Running* below.

```ini
# aac-broker.socket
[Socket]
ListenStream=/run/aac-broker/web.sock
SocketUser=aac-broker
# your reverse proxy's group
SocketGroup=caddy
SocketMode=0660
# the folder is root's; the socket's own mode is the gate
DirectoryMode=0755

[Install]
WantedBy=sockets.target
```

```ini
# aac-broker.service
[Unit]
Requires=aac-broker.socket
After=aac-broker.socket network-online.target
Wants=network-online.target
# skipped, not failed, until every credential exists
ConditionPathExists=/var/lib/aac-broker-secrets/items.json
ConditionPathExists=/var/lib/aac-broker-secrets/ntfy_token
ConditionPathExists=/run/secrets/aac-broker-identity
ConditionPathExists=/run/secrets/aac-broker-psks

[Service]
ExecStart=/usr/local/bin/aac-broker
Environment=AAC_BROKER_ORIGIN=https://aac.example.com
Environment=AAC_BROKER_NTFY_URL=https://ntfy.example.com
Environment=AAC_BROKER_NTFY_TOPIC=approvals
Environment=AAC_BROKER_RELAY_URL=wss://aac-relay.example.com
User=aac-broker
Group=aac-broker
Restart=on-failure
LoadCredential=items.json:/var/lib/aac-broker-secrets/items.json
LoadCredential=ntfy_token:/var/lib/aac-broker-secrets/ntfy_token
LoadCredential=identity:/run/secrets/aac-broker-identity
LoadCredential=psks.json:/run/secrets/aac-broker-psks
StateDirectory=aac-broker
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true

[Install]
# Started at boot too: it has to hold the relay connection to receive requests.
WantedBy=multi-user.target
```

Don't set `RuntimeDirectory=`: stopping the service would delete the socket.

**Reverse proxy:** serve the socket at `AAC_BROKER_ORIGIN` behind a login gate.
The gate must inject `X-Approver-Email` from its session and strip any copy a
client sends. `/healthz` may be left open for monitoring; it only says whether
the relay is connected.

**Relay (optional):** run `ap-proxy` with `BIND_ADDR=127.0.0.1:<port>`. It has
no TLS, so serve it through your proxy as `wss://` and point both
`AAC_BROKER_RELAY_URL` and the requesters at it. The relay has no auth and no
size limits, so cap its memory, for example with `MemoryMax=` and
`MemorySwapMax=0`. A port under 1024, with `CAP_NET_BIND_SERVICE` granted to
the relay alone, stops other local users from taking the port while the relay
is down.

### Pairing

There is no pairing step on the broker. For each requester, make 32 random
bytes as its PSK, put every PSK into the broker's `psks.json`, and give the
requester its token, `<psk hex>_<broker fingerprint>`. The fingerprint comes
from `aac-broker init-identity` (see below). Deliver each token to its own
host only, for example with sops or agenix encrypted to that host's key.
Rotating a PSK is the real revoke.

### Requesting

```sh
aac-broker-run --id "<item id>::<reason>" --env VAR=password -- <command>
```

- The reason is required and shown on the page.
- `aac-broker-run` runs `aac run` with its own `HOME` (`~/.aac-broker`) and
  `AAC_TOKEN` taken from the pairing token, so every run does a fresh PSK
  handshake.
- It then starts the command with `AAC_TOKEN` removed and your real `HOME`.
- It refuses `--timeout` under 100, `--token` and `--session`.

| Variable | |
|---|---|
| `AAC_BROKER_PROXY_URL` | The broker's relay, `wss://`. Required unless `--proxy-url` is given. |
| `AAC_BROKER_HOME` | HOME for `aac` (default `~/.aac-broker`) |
| `AAC_BROKER_TOKEN_FILE` | The pairing token, mode 600 or stricter (default `$AAC_BROKER_HOME/pair-token`) |
| `AAC_BIN` | The `aac` binary (default: `aac` on `PATH`) |

On a workstation, a small wrapper on your `PATH` can set
`AAC_BROKER_PROXY_URL` and exec this checkout's `scripts/aac-broker-run`. A
server can do the same with its own defaults.

## Reference

### Running

Only under systemd. The broker refuses to start unless all of this holds:

| Input | What |
|---|---|
| `LISTEN_FDS` | Exactly one listening unix stream socket, passed by socket activation. The broker never opens a socket itself and has no TCP listener. |
| `$CREDENTIALS_DIRECTORY` | The four files below (`LoadCredential=`). Any missing or malformed file stops it. |
| `$STATE_DIRECTORY` | One directory, no group or other access (mode 0700). |
| `AAC_BROKER_ORIGIN` | Required. The page's public origin, exactly as a browser sends it in `Origin`: `https://` + lowercase host (and `:port`), no path, no trailing `/`. Every POST must carry it, and push links start with it. |
| `AAC_BROKER_NTFY_URL` | Required. The ntfy server, `https://` only, no trailing `/` (a path is allowed, e.g. `https://example.com/ntfy`). |
| `AAC_BROKER_NTFY_TOPIC` | Required. The topic approval pushes go to: 1-64 of `A-Z a-z 0-9 _ -`. |
| `AAC_BROKER_RELAY_URL` | Optional, must start with `wss://`. Default `wss://ap.lesspassword.dev`, the same relay `aac` uses. |

There are no built-in defaults for the page or ntfy: a missing or malformed
value stops the broker with an error naming the variable.

Startup and errors go to stderr (the journal) without secrets or long hex runs.

### Credential files

All read once at start. Errors name the file, never its content.

#### `items.json`

Exactly one item. The ID is 1-64 letters, digits or `-`; the label 1-128
characters; field names are any of `username`, `password`, `totp`, `uri`,
`notes`, each non-empty.

```json
{"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37": {"label": "example item (agent token)", "fields": {"password": "<token>"}}}
```

#### `ntfy_token`

The raw ntfy access token, one line (a trailing newline is fine), 1-256 visible
ASCII characters. Sent as `Authorization: Bearer <token>`.

#### `identity`

The broker's identity key: lowercase hex of the key's COSE encoding (an Ed25519
key from `ap-proxy-protocol`'s `IdentityKeyPair::to_cose()`). Surrounding
whitespace is ignored. Make one with `init-identity` (below).

#### `psks.json`

A JSON object of requester name to PSK, each PSK 64 hex characters (32 random
bytes):

```json
{"mac": "<64 hex>", "alpha": "<64 hex>", "beta": "<64 hex>"}
```

Names are 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. No name
or PSK twice, at least one entry. The name is what the page and pushes call the
requester. The broker never adds or removes a PSK; the page can't mint one.

A requester's token is `<psk hex>_<broker fingerprint>` (129 characters), the PSK
token format `aac run --token` / `AAC_TOKEN` takes. The SDK finds the PSK by its
ID, `hex(SHA256(psk)[0..8])` (`Psk::id()`), so PSKs made outside the broker work
as long as both sides hold the same 32 bytes.

### `aac-broker init-identity`

Makes a new identity offline (no relay, no files written):

- **stdout:** the key, in the `identity` format above, then a newline.
- **stderr:** only the broker fingerprint, 64 lowercase hex characters, then a
  newline. This is the fingerprint that goes after `_` in every PSK token, and
  the one `aac connections list` shows for the broker.
- Exit 0 on success; exit 2 if stdout is a terminal (it won't print a private
  key to a screen).

Build first so cargo's own output doesn't mix into stderr:

```sh
cargo build --release --locked --quiet
target/release/aac-broker init-identity > key.hex 2> fingerprint
```

### Requests

Requesters call `aac run --id "<item id>::<reason>" …`. The broker splits on the
first `::`. It denies at once, pushes and audits when:

- the ID part isn't the item in `items.json`, or the request is `--domain`/search;
- the reason is missing or blank (control characters are removed; it's cut to
  200 characters);
- the request ID was seen in the last 24 hours (kept across restarts);
- the requester's fingerprint, or the PSK name its request decrypted under, is
  on the deny-list;
- the fingerprint proved a different PSK name before (see *Pairing*);
- 16 requests are already waiting.

Otherwise it pushes (priority high) and waits. Each request runs in its own task:

- **45 s** after receipt, a reminder push if nobody answered.
- **100 s** after receipt, a hard expiry: the reply is dropped (the SDK sends
  "Request denied") and the request is marked expired under the same lock a tap
  takes, so a later tap does nothing and the page shows it expired. Callers must
  not pass `aac run --timeout` under 100.

On the page: **Approve once**, **Approve for N minutes** (1-120), or **Deny**.
A window is keyed by (requester fingerprint, PSK name, item); while it's open,
requests from that fingerprint that decrypt under that same PSK are released at
once, each one pushed (default priority) and audited. The fingerprint is only
the relay's word, the PSK name is not, so another PSK holder sending under the
same fingerprint can't ride the window. Windows are listed and closable on the
page and are not kept across a restart.

#### How a request is matched to its request ID

The SDK hands the app each request without the protocol's `request_id`; the ID
only reaches the `AuditLog` hook. Both come from the SDK's event loop, a single
task that handles one message at a time: for each request it first awaits
`AuditLog::write(CredentialRequested)` and then sends the request on a FIFO
channel. The hook appends to a FIFO queue and the consumer pops one entry per
request, so the n-th entry belongs to the n-th request. The entry's fingerprint
and query must also equal the request's; if not, or if the queue is empty, the
request is denied and the queue cleared. The queue is cleared whenever a new SDK
client starts. See `src/broker.rs`.

### How pairings are tracked

There is no pairing step on the broker: a requester holding a PSK from
`psks.json` pairs on its first `aac run`. The broker treats a fingerprint as
paired once a request from it decrypts (only then has the requester proved it
holds the PSK; the handshake alone doesn't prove it). Every new pairing is pushed
(high) and audited with name and fingerprint. A fingerprint that turns up under a
different PSK name is a sign that the relay, or another PSK holder, is posing as it:
that request is denied at once, the fingerprint's windows are closed, and it is
pushed (high) and audited with the old and new name. Its next request under the
new name is asked as usual.

The page lists pairings. **Deny-list** on a pairing lists the fingerprint *and*
the PSK name it proved (a request under it decrypted, so the name is not the
relay's word): requests under that PSK are then denied from any fingerprint, so
re-pairing under a new fingerprint doesn't get around it. **Allow again** takes
both off; a PSK name can also be allowed again on its own. The deny-list is kept
across restarts. It is a brake, not a revoke: **rotating the PSK in
`psks.json` is the real revoke.**

The SDK's connection cache is replaced by a store that never returns a cached
session. With the normal cache, a requester seen before may re-handshake with no
PSK, and only the relay's word says who it is. Here every session needs a PSK
handshake, so a relay can't pose as a paired requester, and no session keys are
written to disk. `aac run` with `AAC_TOKEN` set does a PSK handshake on every
run, so requesters notice no difference.

### The page

Served over the activation socket to a reverse proxy (Caddy, for example), which
must add `X-Approver-Email` from its login session and strip any copy a client sends.

| Route | |
|---|---|
| `GET /healthz` | `relay connected: yes` or `no`. The only route without `X-Approver-Email`. |
| `GET /` | Relay state, requests of the last hour, open windows, pairings, deny-list. |
| `GET /r/<id>` | One request: requester, fingerprint, item, reason, status, buttons. |
| `POST /r/<id>/approve` | `csrf`, `mode=once` or `mode=window` with `minutes`. |
| `POST /r/<id>/deny` | `csrf`. |
| `POST /windows/revoke` | `csrf`, `fp`, `item`. |
| `POST /deny-list/add`, `/deny-list/remove` | `csrf`, `fp`. Adds or removes the fingerprint and the PSK name it proved. |
| `POST /deny-list/remove-psk` | `csrf`, `psk`. Takes a PSK name alone off the deny-list. |

- Every route but `/healthz` needs exactly one non-empty `X-Approver-Email`.
- Only GET, HEAD and POST. Every POST needs `Origin:` equal to `AAC_BROKER_ORIGIN`
  exactly and `Sec-Fetch-Site: same-origin`, and a CSRF token issued with the page,
  bound to the request, fingerprint or PSK name it acts on and to the approver's
  email, and spent on first use. At most 2000 tokens are held; past that the
  oldest go first, a waiting request's tokens last, so a flood of page loads
  can't break a pending tap.
- Every response has `Content-Security-Policy` (with `frame-ancestors 'none'`, no
  scripts), `X-Frame-Options: DENY`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` (not `no-referrer`, which makes browsers send `Origin: null` on the page's own POSTs).

### Pushes

Plain text to `$AAC_BROKER_NTFY_URL/$AAC_BROKER_NTFY_TOPIC`, with `X-Click`
and a `view` action to the request's page. The text names the requester, the
item label and the reason, never a value. High priority for new requests,
reminders, denials made by the broker and new pairings; default for approvals,
releases under a window, expiries and page actions.

### State and audit log

In `$STATE_DIRECTORY`, each file mode 0600:

| File | Holds |
|---|---|
| `audit.log` | JSON lines, below |
| `replay.json` | Request IDs of the last 24 h, with the time seen |
| `deny-list.json` | Deny-listed fingerprints and PSK names, when and by whom |
| `pairings.json` | Paired fingerprints with their PSK name, first and last seen |

A missing file starts empty; a damaged one stops the broker rather than, say,
emptying the deny-list.

Each audit line has `ts` (UTC), `unix`, `event` and the event's fields: `start`,
`stop`, `relay_up`, `relay_down`, `pairing`, `request`, `approve`, `deny`,
`auto_release`, `release` (the SDK sent the item), `deny_sent`, `expire`,
`window_open`, `window_revoke`, `window_end`, `deny_list_add`,
`deny_list_remove`, `throttled`. Fingerprints are written as four 16-character
groups joined by `:`, so the log holds no 64-hex run. No credential value, PSK,
identity key, token or environment is ever logged, pushed or shown.

Refusals (`deny` lines the broker writes without anyone deciding, and
`deny_sent`) are rate-limited per (fingerprint, reason): the first is written,
then at most one `throttled` line a minute with `of`, `why`, `count`, `first` and
`last`; a count still owed when a flood stops is written by the 15 s
housekeeping. Past 64 such keys at once, refusals share one key per reason.
Requests, decisions, releases, expiries, windows, pairings and deny-list changes
are never throttled.

The log rotates by size: `audit.log` and `audit.log.1` to `.10`, 16 MiB each,
176 MiB in all. A request that is asked, approved and released writes about
0.9 KB (a 200-character reason makes it 1 KB), so at 300 requests a day the log
holds about 600 days. A requester looping on refused requests adds at most one
line a minute per reason. The most one requester can write is about 10 MB a day,
mostly `request` and `expire` lines (16 waiting at a time, 100 s each); even
then the log still holds the last 18 days or so, and every one of those requests
is pushed at high priority. A requester that mints a new fingerprint for each
request also writes one `pairing` line per fingerprint, which is not throttled;
how fast that goes depends on how fast the relay delivers handshakes.

## License

MIT. See [LICENSE](LICENSE).
