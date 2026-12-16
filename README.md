# boopie

boopie is a one-stop host for homelab services that let agents do work
without holding credentials.

- **Notify, then approve.** Send a notification so you can approve or deny
  from your phone, the same remote approval as today.
- **Run commands with secrets.** Pull a named secret from the secret store
  and run a command with it after approval. Bitwarden Secrets Manager
  (`bws`) is the current secret-store implementation.
- **Host MCP servers.** Create and host MCP servers that inject credentials
  themselves. An agent connecting still raises a phone notification, so
  access stays fine-grained and the secret stays on the host.

MCP hosting is still the direction, not in this repository yet. What is
here: the approval broker for
[Bitwarden Agent Access](https://github.com/bitwarden/agent-access), the
`boopie` management console (sessions, a trust model, and a proxy that
attaches credentials), and `boopie run`, which starts a command with a
session and, when asked, one secret fetched from the secret store after
approval. Bitwarden Secrets Manager (`bws`) is the current implementation
of that role. The console is under *Management console*. `boopie run` is
under *Run a command*.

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
| `Cargo.toml`, `src/`, `tests/` | `aac-broker`, the listener and its approval page, and `boopie`, the management console and injecting proxy (MIT; Rust `>= 1.94.1`, on `ap-client` 0.11.0 and `smithy-rs`) |
| `model/approval.smithy`, `model/console.smithy`, `smithy-build.json` | Smithy models and codegen config. The console is a second service so it can have its own `/` and `/healthz`. |
| `crates/aac-broker-server/`, `crates/boopie-console-server/` | Committed `smithy-rs` generated server SDK crates (`Apache-2.0`) |
| `scripts/regen-server` | Regenerates both crates with Smithy CLI 1.74.1 and refreshes `Cargo.lock` |
| `examples/trust.json` | A documented trust-model example for `boopie`. The host and token name are fake. |
| `scripts/aac-broker-run` | A wrapper for requesters: `aac run` against the broker with a pairing token |
| `Dockerfile`, `compose.yaml`, `docker/` | The container image and an example compose file. No lab hostnames. |
| `docs/self-hosting.md`, `.env.example`, `caddy.env.example`, `deploy/` | How to run that compose file, including the Caddy login gate. |

The broker is packaged as a container image (`Dockerfile`). The crate root is
still a plain Cargo package, so it can also be built from source. Hostnames,
the login gate, secrets and approver policy stay in your own configuration;
the image has none of them. This repository has no Nix files. To keep the
broker's traffic off Bitwarden's public relay, run your own relay:
Bitwarden's `ap-proxy` from the agent-access repository.

## Security model

This section is the approval broker. The management console is further down.

What the broker is built to prevent:

- **Only your login session can approve.**
  - The page is served on a unix socket. The broker opens no TCP port, so the
    page is reachable only by a process that can open that socket: the broker,
    and the reverse proxy when the socket's group is the proxy's group. Another
    local user, or another container that does not have the socket mounted,
    cannot reach the page around the login gate.
  - The proxy injects `X-Approver-Email` from the session.
  - Every state change is a POST with an exact `Origin` match,
    `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to the
    request and the approver.
  - The page can't be framed and isn't cached.
- **A late tap releases nothing.** A request expires 100 s after it arrives,
  which is below `aac run`'s 120 s timeout. The expiry takes the same lock as a
  tap, so an approval after the requester gave up is a no-op.
- **No secret at rest outside its credential files.** The item, the ntfy token,
  the identity key and the PSKs are files in the credentials directory (a
  container mount, or systemd `LoadCredential`). None of them is baked into
  the image or passed as an environment variable. None of them appears in the
  journal, the audit log or a push, and neither the broker nor
  `aac-broker-run` prints a PSK, token or key. An identity token is an
  exception only at the moment it is minted: stdout of `aac-broker identity
  mint` or `rotate` (which refuses a terminal), or one page view. It is not
  stored, not logged, and not shown again.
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
cargo clippy --all-targets -- -D warnings
cargo build --release --locked      # target/release/aac-broker and target/release/boopie
```

The tests and build need only Rust (`>= 1.94.1`) and no network, so a packager's
check phase can run them directly. Smithy CLI 1.74.1 is needed only when
regenerating `crates/aac-broker-server/` and `crates/boopie-console-server/`
after changing `model/approval.smithy`, `model/console.smithy`, or
`smithy-build.json`:

```sh
scripts/regen-server
```

## How to run it

The broker listens on a unix socket and never opens a TCP port. Run the image
below, or the systemd units further down. Either way it needs the four
credential files, a state directory of mode 0700, and the environment under
*Running*.

### Container

The image runs the broker as uid 65532 (`aac-broker`). It may start as root
only to lock down the state directory, then it drops to that user and clears
its capabilities. Nothing in the image is specific to a lab.

```sh
docker build -t aac-broker .
docker compose up -d --build
```

`compose.yaml` is an example. Hostnames come from `.env`. The approver
email and password hash come from `caddy.env` (copy `.env.example` and
`caddy.env.example`; the steps are in
[docs/self-hosting.md](docs/self-hosting.md)). Create `./secrets` (mode
0700, and not committed) with the four files from *Credential files*:
`items.json`, `ntfy_token`, `identity`, `psks.json`. The directory is mounted
read-only at `/credentials`. Also put `postgres_password` in that directory:
one line, the database password, mode 0400. The entrypoint copies only the
four broker files, so that password is not one of them.

| Mount | In the container | Purpose |
|---|---|---|
| `./secrets` (read-only) | `/credentials` | The four credential files. The image does not change their ownership. |
| `aac-broker-state` | `/var/lib/aac-broker` | Audit log and state. Mode 0700. Not shared with the proxy. |
| `aac-broker-sock` | `/run/aac-broker` | `web.sock`. Share this volume with the reverse proxy and nothing else. |

The same file starts Postgres 19 next to the broker. No host port is
published. Another container in this compose file reaches it at
`postgres:5432`, user `boopie`, database `boopie`. Postgres reads
`./secrets/postgres_password` at `/run/secrets/postgres_password`. Data is
the `postgres-data` volume at `/var/lib/postgresql`. `aac-broker` does not
connect to Postgres. Its audit log and state stay in `aac-broker-state`.

The image sets `CREDENTIALS_DIRECTORY`, `STATE_DIRECTORY` and
`AAC_BROKER_SOCKET` to those paths. You still set `AAC_BROKER_ORIGIN`,
`AAC_BROKER_NTFY_URL`, `AAC_BROKER_NTFY_TOPIC` and, to use your own relay,
`AAC_BROKER_RELAY_URL`.

The entrypoint copies the four broker files to `/run/aac-broker-private`
only when that path is a tmpfs. It empties the directory first, then
installs each file mode 0400, owned by uid 65532. The mount at
`/credentials` is not modified. The copy lives in that tmpfs, so it is not
a file on disk, and it is gone when the container stops. `compose.yaml`
mounts a tmpfs there. If the path is not a tmpfs, nothing is copied and the
broker reads `/credentials` directly: those files have to be readable by
uid 65532, and they stay where you put them, including on disk. A
`docker run` without compose should pass `--read-only` and
`--tmpfs /run/aac-broker-private` when you want the copy.

The socket is created mode 0660. The proxy must use `AAC_BROKER_SOCKET_GID`:
set it to the proxy's numeric group id, the same number inside both
containers. The socket directory is then mode 2710 and setgid to that group,
so the proxy can open the socket and other users cannot.

Serve that socket at `AAC_BROKER_ORIGIN` behind the login gate. The gate must
inject `X-Approver-Email` from the session and replace any copy a client sends.
This compose file's gate is Caddy: basic auth, group id 1000, and the socket
volume. [docs/self-hosting.md](docs/self-hosting.md) is the walkthrough.
Do not publish the socket as a TCP port. `/healthz` may stay open for
monitoring; it only says whether the relay is connected. The image health
check treats any HTTP 200 as healthy, including `relay connected: no`, so a
relay outage does not restart the process and drop approvals that are still
waiting.

A new identity. The key is stdout and the fingerprint is stderr. Do not pass
`-t`: stdout must not be a terminal, or the broker refuses to print the key.

```sh
docker run --rm --log-driver none -i aac-broker init-identity > key.hex 2> fingerprint
```

`--log-driver none` keeps the key out of Docker's log.

`scripts/aac-broker-run` stays on the machine that runs commands. It is not in
the image.

If you set a container `user` of `65532:65532`, the entrypoint cannot fix
ownership. The state directory then has to already be mode 0700 and owned by
that uid, and the socket directory has to be writable by it.

### systemd socket activation

The same binary accepts one inherited unix socket (`LISTEN_FDS=1`) and then
ignores `AAC_BROKER_SOCKET`. A minimal pair of units follows. Adjust the
names, user and paths to suit; the details of each input are under *Running*
below.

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

The broker refuses to start unless all of this holds. Paths are absolute, must
not contain `..`, and must not be symlinks.

| Input | What |
|---|---|
| Socket | Either `LISTEN_FDS=1` (one inherited unix stream socket; `AAC_BROKER_SOCKET` is then ignored) or `AAC_BROKER_SOCKET` (an absolute path this process binds). Any other `LISTEN_FDS` count is an error. A leftover socket is replaced only when nothing is listening on it. A socket that accepts a connection stops startup. A symlink or any other file is left alone and startup fails. The parent directory must already exist. There is no TCP listener. |
| `AAC_BROKER_SOCKET_MODE` | Optional octal mode for a socket this process binds, from 600 to 666, no execute bit. Default 660. Ignored when a socket is inherited. The proxy must use `AAC_BROKER_SOCKET_GID` rather than a mode that lets other users connect. |
| `AAC_BROKER_SOCKET_GID` | Optional. Read by the container entrypoint, not by the binary: the proxy's numeric group id. The socket directory becomes setgid to that group. |
| `$CREDENTIALS_DIRECTORY` | One directory with the four files below. Any missing or malformed file stops startup. The image mounts this at `/credentials`. |
| `$STATE_DIRECTORY` | One directory, no group or other access (mode 0700). The image uses `/var/lib/aac-broker`. `require_dir` refuses a symlinked `STATE_DIRECTORY`, so a `DynamicUser=` unit won't start. |
| `AAC_BROKER_ORIGIN` | Required. The page's public origin, exactly as a browser sends it in `Origin`: `https://` + lowercase host (and `:port`), no path, no trailing `/`. Every POST must carry it, and push links start with it. |
| `AAC_BROKER_NTFY_URL` | Required. The ntfy server, `https://` only, no trailing `/` (a path is allowed, e.g. `https://example.com/ntfy`). |
| `AAC_BROKER_NTFY_TOPIC` | Required. The topic approval pushes go to: 1-64 of `A-Z a-z 0-9 _ -`. |
| `AAC_BROKER_RELAY_URL` | Optional, must start with `wss://`. Default `wss://ap.lesspassword.dev`, the same relay `aac` uses. |

There are no built-in defaults for the page or ntfy: a missing or malformed
value stops the broker with an error naming the variable.

Startup and errors go to stderr (the container log, or the journal) without
secrets or long hex runs.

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

Secret release is off unless `BOOPIE_IDENTITIES_FILE` is set. When it is set,
`bws_token` is required even if the identities file is still empty, so the
page can mint the first identity. The broker also loads a public channel
key, named `identity-channel`, into the relay PSK list only. That key is
SHA-256 of the UTF-8 string `boopie-identity-channel-v1`. It is not an
identity secret, it is not written to `psks.json`, and it is not a requester.
The relay implements Noise NNpsk2, which needs a shared key and has no
static-key handshake. Identity clients open NNpsk2 with this public key,
addressed only at the broker fingerprint pinned in the token, then present
the token's secret inside that channel. A relay that already has the public
key can read the channel. The pin stops the client from sending the token to
any other fingerprint. `psks.json` must not use the name `identity-channel`.

#### `BOOPIE_IDENTITIES_FILE`

An absolute path to JSON, version 2. Each identity has a `name`, a
`credential_hash` (SHA-256 of the 64-character token secret, lowercase hex),
`created_unix`, optional `expires_unix`, `revoked`, and `grants`. A grant
names a secret and a permission: `always`, `approval`, or `never`. An omitted
permission is `approval`. `always` is standing access: anyone who holds that
token can take the named secret from any machine, with no phone prompt. The
file stores hashes and grants only. The token is never written.

The token is `boopie_pat_<64 lowercase hex secret>_<64 lowercase hex broker fingerprint>`.
The prefix is there so a secret scanner can find a leak. The client keeps
the whole token in `BOOPIE_IDENTITY_FILE` (mode 0600) and sends only the
secret half.

Mint, list, revoke and rotate from the broker host:

```sh
aac-broker identity mint --name ci --grant API_TOKEN=approval --expires-days 30 > token
aac-broker identity list
aac-broker identity rotate --name ci > token
aac-broker identity revoke --name ci
```

`mint` and `rotate` print the token once on stdout and refuse a terminal.
Redirect stdout. The same actions are on the broker page. Revoke takes
effect on the next request. Rotate keeps the grants and expiry, replaces
the hash, and the previous token no longer matches. Every mint, revoke,
rotate and use is an audit event, and the line never contains the token.

An empty or missing file is allowed, so the first mint can create it. The
file is replaced atomically and written mode 0600. Names follow the same
rules as PSK names and must not collide with `psks.json` or
`identity-channel`. An identity needs at least one grant.

##### Moving off version 1

Version 1 stored hashes of pairing secrets, and `identity_psks.json` held
those secrets so the Noise handshake could use them. Those hashes cannot
authenticate a minted token. Mint new tokens, point
`BOOPIE_IDENTITIES_FILE` at a version 2 file, and delete
`identity_psks.json`. The broker refuses to start while that file is still
in `CREDENTIALS_DIRECTORY`, including when it is a symlink.

#### `bws_token`

In `CREDENTIALS_DIRECTORY`, one line, required only when identities are
configured. It is the access token for the current secret store,
Bitwarden Secrets Manager. The broker puts it in the environment of a
`bws` child and nowhere else: not in a grant file,
a push, a page, or the value returned to the client. `BOOPIE_BWS_PROJECT`
(a project id) is required when identities are configured. The broker
refuses to start without it, and a fetch lists only that project, so it
does not decrypt every secret the token can read. `BWS_SERVER_URL` (`http`
or `https`, no user info, no trailing slash) selects the server.
`BOOPIE_BWS_BIN` overrides the `bws` binary. A secret is fetched only after
a decision, and it is not cached.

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

Or, from the image:

```sh
docker run --rm --log-driver none -i aac-broker init-identity > key.hex 2> fingerprint
```

`--log-driver none` keeps stdout out of Docker's log. The key is only the
redirected file.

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
holds the PSK; the handshake alone doesn't prove it). Every new pairing of a
requester PSK is pushed (high) and audited with name and fingerprint. An
identity credential is different: `boopie run --secret` opens the public
identity channel and pins the broker fingerprint in the token, then derives
a stable client key from the token secret, so one token is one fingerprint and
one pairing row. The row is recorded, and it does not send a pairing push,
because that name is already configured. A later fingerprint under the same
identity name is recorded the same way, still without a push. The list keeps
the 256 most recently seen rows. A fingerprint that turns up under a
different PSK name is a sign that the relay, or another PSK holder, is posing as it:
that request is denied at once and the fingerprint's windows are closed. For a
requester PSK it is pushed (high) and audited with the old and new name. An
identity name is audited and not pushed. Its next request under the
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
| `POST /identities/mint` | `csrf`, `name`, `secret` (an environment name), `permission` (`always`, `approval` or `never`), optional `days` (1 to 3650). One grant. Redirects to a one-time token page. The token is not in the redirect. |
| `POST /identities/revoke` | `csrf`, `name`. |
| `POST /identities/rotate` | `csrf`, `name`. Same grants and expiry, new token. |
| `GET /identities/token/<id>` | The token, once, for the approver who minted it. A later read does not include it. |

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
| `broker.lock` | Empty. An exclusive `flock` is held for the life of the process, so a second broker cannot use this directory. |
| `replay.json` | Request IDs of the last 24 h, with the time seen |
| `deny-list.json` | Deny-listed fingerprints and PSK names, when and by whom |
| `pairings.json` | Paired fingerprints with their PSK name, first and last seen. The newest 256 rows are kept. |

A missing file starts empty; a damaged one stops the broker rather than, say,
emptying the deny-list.

Each audit line has `ts` (UTC), `unix`, `event` and the event's fields: `start`,
`stop`, `relay_up`, `relay_down`, `pairing`, `request`, `approve`, `deny`,
`auto_release`, `release` (the SDK sent the item), `deny_sent`, `expire`,
`window_open`, `window_revoke`, `window_end`, `deny_list_add`,
`deny_list_remove`, `throttled`, `identity_mint`, `identity_revoke`,
`identity_rotate`, `identity_use`. A line that contains an identity token is
refused rather than written. Fingerprints are written as four 16-character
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

## Run a command

`boopie run` starts a command. With no `--secret`, the command receives a
boopie session token and `HTTP_PROXY` / `http_proxy` pointed at the console
proxy. It does not receive an upstream credential. That proxy path is the
one where the command never holds the secret.

```sh
BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
BOOPIE_SESSION_FILE=/run/boopie/session \
  boopie run -- curl -fsS http://example.internal/health
```

`BOOPIE_PROXY_URL` is `http://host:port` with no user, path, or query.
`BOOPIE_SESSION_FILE` is 64 lowercase hex characters, mode 0600, owned by the
reader. The session is placed in `BOOPIE_SESSION`.

```sh
BOOPIE_RELAY_URL=wss://relay.example/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --secret API_TOKEN -- my-tool --once
```

`--secret NAME` asks central boopie for that one value. `NAME` becomes an
environment variable on the command. The client's only credential is the
identity token in `BOOPIE_IDENTITY_FILE`
(`boopie_pat_<64 hex secret>_<broker fingerprint>`). The client refuses any
broker fingerprint other than the one in the token, opens the public
identity channel to that fingerprint, and presents the secret half inside
the channel. The client key is derived from that secret, so each run of the
same token presents the same fingerprint. It sends the secret, the names,
and a SHA-256 of the command line (arguments joined by NUL). Central boopie
hashes the secret and compares that to the stored hash. It does not accept
the hash in place of the secret. It applies the grants, and only then
fetches those names from the secret store. An unknown, revoked or expired
token is refused and opens no approval window. A replayed nonce is refused.
Bitwarden Secrets Manager
is the current implementation of that role. `always` releases.
`approval` pushes the page URL (`/g/{id}`) and waits. `never`, or a name
with no grant, refuses the whole request and fetches nothing. The approval
is bound to that identity, those exact names, and that command digest. It
expires, and it is single use. The client writes the value only into the
command's environment.

A value given with `--secret` can be leaked by the command: it is in that
process's environment. Prefer a short-lived, narrow secret. Prefer the proxy
path when the command should not hold the secret at all.

A stolen identity credential works from another machine, and only within
that identity's grants. `approval` still needs a phone approval.
`always` does not.

The command's environment does not include `BWS_ACCESS_TOKEN`,
`BOOPIE_IDENTITY_FILE`, `BOOPIE_IDENTITIES_FILE`, `BOOPIE_SESSION_FILE`, or
`AAC_TOKEN`.

There is no Postgres secret store. A released secret is fetched from the
secret store for that one request. Bitwarden Secrets Manager is the current
implementation of that role.

## Management console

`boopie` is the second binary in this crate. An agent calls a service through
it. The proxy checks that the session may use that service, attaches the
credential from a file, and forwards the request. The agent does not receive
the credential.

The shape of the trust model follows [onecli](https://github.com/onecli/onecli)
(Apache-2.0): a vault of services, a session that picks services from one
vault, and permissions of always, needs approval, or never. Those three words
are the `Permission` type in `src/permission.rs`. The code is not
taken from that project. Three differences matter:

- **Fail closed.** Every service names a permission. A host that is not a
  service in the session's vault is not forwarded.
- **Session grants.** The admin page can grant a permission to one session,
  for a whole service or one tool. A block rule still denies. An approval
  rule still holds the request even when the grant says always. A grant of
  never still denies. An allow rule can skip the service's own approval, but
  not a grant of approval or never, and not a block or a spent rate limit.
- **No TLS interception and no tunnel.** The agent sends
  `http://<service-host>/<path>` to the proxy. `CONNECT` and `https://`
  targets are refused. boopie dials the scheme configured for that service,
  which may be `https`.

### Trust model

`BOOPIE_CONFIG` is the path to a JSON file. There is no built-in path.
`examples/trust.json` is a complete example with a fake host.

A vault is a box of services. A service is one host, a scheme (`http` or
`https`), one credential file, and a permission. Tools narrow that by method
and a path glob (`*` matches across slashes). If a service has tools and none
match, the configured permission is never, unless an allow rule matches.
Rules on a service are checked in this order:

1. The session is open, the vault has the host, and the session lists the service.
2. A block rule denies. A grant cannot override it.
3. A session grant of never denies.
4. A matching rate limit that is already spent denies, before anyone is asked.
   The counter is the vault's, one per rule, shared by every session. A window
   is 60, 3600, or 86400 seconds.
5. A session grant of approval holds the request.
6. An approval rule holds it, even when a grant says always.
7. An allow rule forwards, even when the service permission is approval.
8. Otherwise the effective permission decides: never denies, approval holds,
   always forwards.

Approval waits up to 3 minutes, then the request is not sent. A person
approving does not ask again for that same call. Block, never, and the rate
limit are checked again before it is sent.

One session belongs to one vault and lists services from that vault. Creating
one requires at least one service. The token is 32 random bytes, shown once
as 64 hex characters, and only its SHA-256 is stored. It is kept in memory
for the person who created it, for 5 minutes, and the create form redirects
to the page that shows it so a refresh does not create another session.
Ending a session is final. Moving the end time (1 to 2160 hours) reopens a
session that only expired. At most 200 sessions are stored. Closed sessions
are removed after 7 days. A damaged or inconsistent `sessions.json` stops
startup.

### Proxy

`BOOPIE_PROXY_BIND` must be a specific `ip:port`. `0.0.0.0` and `::` are
refused, and there is no default address. The proxy is plain TCP: the
connection to the agent is not TLS. Bind it to loopback, or to a WireGuard
or Tailscale address. Do not put it on a bare LAN. Anyone who can open a
TCP connection can present a session token.

The agent sends an absolute-form request and exactly one of:

- `Proxy-Authorization: Bearer <64 hex characters>`
- `X-Boopie-Session: <64 hex characters>`

```sh
curl -x http://127.0.0.1:10255 \
  -H "Proxy-Authorization: Bearer $TOKEN" \
  http://api.example.com/v1/items
```

`127.0.0.1:10255` is an example, not a default. The `Host` header is ignored;
the target host in the URL is the service host from the trust file. boopie
connects to that service's configured scheme and replaces any client copy of
the credential header. `X-HTTP-Method-Override`, `X-Original-URL`, and
`X-Rewrite-URL` are dropped on the way in, and an upstream `Set-Cookie` is
not forwarded. Redirects are not followed. Headers must finish within 10
seconds and the body within 30. The upstream body is read with a running
count and stopped at 1 MiB. A path is refused when a segment is `.` or `..`
after percent-encoded unreserved characters (`%2e`, `%2E`) are decoded, or
when it contains `%2f` or `%5c`. The request is not sent unless the path the
URL parser will request is the path the policy saw. Query strings are
forwarded. The approval page and the push show the query, the body length,
and the SHA-256 of the body. The audit log does not record the query.

| Response | When |
|---|---|
| 407 | No token, or a token that does not match a session |
| 403 | Policy denied the request, or approval was denied or timed out |
| 408 | The headers did not finish within 10 seconds, or the body within 30 |
| 429 | A rate limit is already spent (`Retry-After` is set) |
| 502 | The credential file cannot be read, the upstream failed, or its body passed 1 MiB. The body does not include the upstream URL |
| 503 | More than 4 approvals are waiting for this session, more than 16 are waiting in total, or more than 64 requests are in flight |

### Admin page

The routes are `ConsoleService` in `model/console.smithy`, generated into
`crates/boopie-console-server`. A second service, rather than more operations
on the phone page: both binaries serve `GET /` and `GET /healthz`, and one
Smithy service cannot bind two operations to the same method and URI. The new
session form is `GET /session/new`. It is not `/sessions/new`, because this
smithy-rs router ranks paths by segment count and would let `GET /sessions/{id}`
take that URL.

Every response goes through `src/gate.rs`, the same checks as the phone page:
`X-Approver-Email`, an exact `Origin`, `Sec-Fetch-Site: same-origin`, a
single-use CSRF token on each form, and on every response the security headers
and CSP. Request bodies are limited to 16 KiB and must arrive within 30
seconds. The listener is a systemd unix socket, `http1_only`, with no TCP
listener of its own. There is no script. Pages: an overview, the list of agent
sessions, a new session, a session (services, grants, end time, end session),
the one-time token, and an approval. `GET /healthz` needs no approver. It says
`proxy: yes` or `proxy: no`.

Optional ntfy: set both `BOOPIE_NTFY_URL` and `BOOPIE_NTFY_TOPIC`, and provide
a credential file named `ntfy_token`. A new approval is pushed at high
priority with a link to its page. The text names the session, method, host,
path, query, service, body length, and the SHA-256 of the body. It does not
include the credential.

### Files and environment

Credential files are the names in the trust file, plus `ntfy_token` when ntfy
is on. They are separate from the broker's item, identity, and PSK files. A
name is a file name, not a path. The file must not be readable by group or
other, and holds 1 to 4096 bytes of visible ASCII. It is read again on each
request, then dropped.

| Variable | |
|---|---|
| `BOOPIE_ORIGIN` | Exact origin of the admin page, for example `https://boopie.example.com` |
| `BOOPIE_PROXY_BIND` | Specific `ip:port` for the proxy |
| `BOOPIE_CONFIG` | Path to the trust JSON |
| `STATE_DIRECTORY` | One directory, mode 0700. Holds `sessions.json` and `audit.log` |
| `CREDENTIALS_DIRECTORY` | One directory of credential files (`LoadCredential`) |
| `BOOPIE_NTFY_URL`, `BOOPIE_NTFY_TOPIC` | Both, or neither |
| `LISTEN_FDS` | `1`, the admin unix socket from systemd |

Audit events include session create, grant, revoke, service changes, expiry,
end, approve, deny, approval timeout, approval request, proxy forward, and
proxy deny. Proxy denials are at most one line per key per minute. A token
or a credential value is not written.

```ini
# boopie.socket
[Socket]
ListenStream=/run/boopie/web.sock
SocketUser=boopie
SocketGroup=caddy
SocketMode=0660
DirectoryMode=0755

[Install]
WantedBy=sockets.target
```

```ini
# boopie.service
[Unit]
Requires=boopie.socket
After=boopie.socket network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/boopie
Environment=BOOPIE_ORIGIN=https://boopie.example.com
Environment=BOOPIE_PROXY_BIND=127.0.0.1:10255
Environment=BOOPIE_CONFIG=/etc/boopie/trust.json
User=boopie
Group=boopie
Restart=on-failure
LoadCredential=example-api.token:/var/lib/boopie-secrets/example-api.token
StateDirectory=boopie
StateDirectoryMode=0700
UMask=0077
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

`BOOPIE_PROXY_BIND=127.0.0.1:10255` is documentation. The binary has no
default bind address. Serve the unix socket at `BOOPIE_ORIGIN` behind a login
gate that injects `X-Approver-Email` and strips any copy a client sends.
Point agents at the proxy on loopback, WireGuard, or Tailscale. The proxy is
plain TCP, so a bare LAN is not a place for it. Keep both off the public
internet.

## License

MIT. See [LICENSE](LICENSE).
