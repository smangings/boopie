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
under *Run a command*. `boopie status`, `services`, `check`, and `exec`, which
let an agent see its own access before it calls, are under *Agent commands*.
Credential files can be kept encrypted on disk: *Sealed credential files*.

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
| `src/console/config/templates/` | Built-in service templates for common APIs (see *Service templates*). No deployment details. |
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
  container mount, or systemd `LoadCredential`). Each can be sealed, so the
  copy on disk is ciphertext (see *Sealed credential files*). None of them is
  baked into the image or passed as an environment variable. None of them
  appears in the journal, the audit log or a push, and neither the broker nor
  `aac-broker-run` prints a PSK, token or key.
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
- Backups of that host. They hold the credential copy, unless the files are
  sealed and the unseal key is bound to the TPM (see *Sealed credential
  files*). Rotate the item to retire old copies.

Keep the page and the relay off the public internet: reach them over a LAN or a
VPN such as Tailscale.

## Download a release

Each [release](https://github.com/smangings/boopie/releases) carries one
archive per platform. It holds `aac-broker`, `boopie`, `aac-broker-run`,
this README, and the license.

| Platform | Archive suffix | Needs |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| Linux arm64 | `aarch64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| macOS Intel | `x86_64-apple-darwin` | Nothing extra |
| macOS Apple silicon | `aarch64-apple-darwin` | Nothing extra |

Debian 12 and Ubuntu 22.04 or later meet the Linux needs. Check the archive
before you install it:

```sh
v=0.1.0 target=x86_64-unknown-linux-gnu
gh release download "v$v" --repo smangings/boopie \
  --pattern "boopie-v$v-$target.tar.gz" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS      # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify "boopie-v$v-$target.tar.gz" --repo smangings/boopie
tar -xzf "boopie-v$v-$target.tar.gz"
sudo install -m 0755 "boopie-v$v-$target/aac-broker" "boopie-v$v-$target/boopie" /usr/local/bin/
```

`gh attestation verify` checks that the archive was built by this
repository's release workflow from the tagged commit.

The macOS binaries are not signed or notarized. A file downloaded with a
browser is quarantined and Gatekeeper refuses it. `gh release download` and
`curl` do not set the quarantine flag; for a browser download, run
`xattr -d com.apple.quarantine` on each binary.

Maintainers cut releases as described in [docs/releasing.md](docs/releasing.md).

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

Each file may be sealed instead (`<name>.sealed`, see *Sealed credential
files*). The entrypoint copies the sealed form, and `seal_key` when the
mount has one. To keep the key off the credentials mount, set
`AAC_BROKER_SEAL_KEY_FILE` to its path inside the container, for example a
compose secret at `/run/secrets/seal_key`. The entrypoint copies it into the
tmpfs as `seal_key`, and stops with an error when there is no tmpfs to copy
it into or the mount has a `seal_key` too.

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
| `AAC_BROKER_SEAL_KEY_FILE` | Optional. Read by the container entrypoint, not by the binary: an absolute path to the unseal key, copied into the private tmpfs as `seal_key`. |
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

All read once at start. Errors name the file, never its content. Any of them
can be supplied sealed as `<name>.sealed` (see *Sealed credential files*).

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
two more files are required. Neither is a copy of a secret value.

#### `BOOPIE_IDENTITIES_FILE`

JSON, version 1. Each identity has a `name`, a `credential_hash` (SHA-256 of
the 64-character pairing secret, lowercase hex), and `grants`. A grant names
a secret and a permission: `always`, `approval`, or `never`. An omitted
permission is `approval`. `always` is standing access: anyone who holds that
identity credential can take the named secret from any machine, with no phone
prompt. The file stores hashes and grants only. A field carrying the pairing
secret is rejected.

The directory that holds this file does not have to be mode 0700. The file
itself must be a regular file, owned by the broker, with no group or other
permission.

#### `identity_psks.json`

In `CREDENTIALS_DIRECTORY`. A JSON object of identity name to the 64-character
pairing secret. The Noise handshake needs that secret on both sides, the same
way `psks.json` does, so a hash alone cannot complete it. Names must match
`BOOPIE_IDENTITIES_FILE`. A name that is already in `psks.json` is refused at
startup. The client token is the usual `<64 hex>_<broker fingerprint>` (129
characters), mode 0600, in `BOOPIE_IDENTITY_FILE`.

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
a decision, and it is not cached. The `boopie` console reads the same file
and variables when a service in its trust file names a `secret`.

### Sealed credential files

Any credential file in `CREDENTIALS_DIRECTORY` can be kept sealed: encrypted
on disk, and opened in memory each time it is read. Put `<name>.sealed` in
place of `<name>`. That covers all six broker files, and the console's
`value_file` names, `ntfy_token`, and `bws_token`. Nothing else changes: the
trust file still names `value_file: "example-api.token"`, and the directory
holds `example-api.token.sealed`.

A sealed file is opened with `seal_key`, a private key in the same
directory. Sealing needs only its public key, so it can happen on another
machine, and nothing that seals can read a value back. That key is the one
secret that opens the rest, so keep it encrypted as well: with systemd-creds,
bound to the TPM, as below.

The rules:

- A directory holds `<name>` or `<name>.sealed`, not both. Both is a startup
  error, so a stale plain copy is never used by mistake.
- `seal_key` is needed only when some file is sealed. A sealed file without
  it is an error that names the file.
- A sealed file and `seal_key` must be regular files, not symlinks, with one
  link, owned by the service user, with no group or other access.
  systemd's credential files and the image's tmpfs copies already are.
- A file opens only under the name it was sealed for. A renamed copy, a
  changed byte, or a file sealed for another key does not open, and nothing
  is sent.
- A plain file that holds sealed text is refused, so ciphertext is never
  sent upstream as a credential. `seal_key` cannot be a `value_file`, and a
  `value_file` name cannot end in `.sealed`.
- No route, page, push, audit line, or command shows a value. There is no
  unseal command. Errors name the file and, for a key mismatch, the two key
  IDs (taken from public keys), never the content.

Both binaries have the same commands. Values come only from stdin, never
from an argument, and a value is not read from a terminal.

| Command | Does |
|---|---|
| `seal-key` | Makes an unseal key. The private key (`boopie-seal-key-v1:…`) goes to stdout, which must not be a terminal. The public key (`boopie-seal-pub-v1:…`) goes to stderr |
| `seal-pub` | Prints the public key of the private key on stdin |
| `seal --to PUBLIC NAME` | Seals the value on stdin (1 byte to 64 KiB) as `NAME`. The sealed file is stdout |
| `reseal --to PUBLIC NAME` | Opens `NAME.sealed` from stdin with `seal_key` in `CREDENTIALS_DIRECTORY` and seals it again for `PUBLIC`, for a key rotation. Stdout is the new sealed file |

Exit codes: 0 ok, 1 error, 2 usage. The value is checked when it is read, by
the rules of the file it replaces: a sealed `ntfy_token` still has to be one
line of visible ASCII.

**Set up, on a systemd host with a TPM.** Make the key and encrypt it in one
pipe, so the private key never reaches a file in the clear:

```sh
aac-broker seal-key 2> seal.pub \
  | systemd-creds encrypt --with-key=tpm2 --name=seal_key - /etc/credstore.encrypted/boopie.seal_key
printf '%s\n' "$TOKEN" | aac-broker seal --to "$(cat seal.pub)" ntfy_token > ntfy_token.sealed
```

`seal.pub` is not a secret. Keep it with your configuration. Each unit then
loads the key encrypted and the sealed files as plain credentials:

```ini
LoadCredentialEncrypted=seal_key:/etc/credstore.encrypted/boopie.seal_key
LoadCredential=ntfy_token.sealed:/var/lib/aac-broker-secrets/ntfy_token.sealed
```

`--with-key=tpm2` ties the key to this machine's TPM: a copy of the disk or
a backup cannot open it. `host+tpm2` also needs
`/var/lib/systemd/credential.secret`. `host` alone uses that file only, which
sits on the same disk, so it does not protect a full-disk backup. For the
container, see [docs/self-hosting.md](docs/self-hosting.md):
`AAC_BROKER_SEAL_KEY_FILE` gives the key its own mount.

On systemd you can also skip sealed files and change each `LoadCredential=`
to `LoadCredentialEncrypted=`. systemd then decrypts every file and boopie
reads the result as plain files. Sealed files add three things: sealing
needs no TPM, root, or private key; one TPM-bound key covers every file; and
the container image can use them.

**What it protects.** A copy of the disk, a backup, or a credentials mount
read on its own holds ciphertext. What it does not: root on the running
host, the memory of the running process, or anyone who can act as the
service user, who can read `seal_key` from the credentials directory. Anyone
with the public key can seal a value, so who may write the directory still
matters, as it does for plain files.

**Rotate a credential.** Seal the new value and replace `<name>.sealed`. The
broker reads its files once at start, so restart it. The console reads
value files on each request, so a replaced file is used on the next request
when it reads that directory directly. A systemd credentials directory is a
copy made when the unit starts, so restart the unit.

**Rotate the unseal key.** Make a new key, reseal each file with the old key
loaded, install the new key and the new files together, then restart. For
example, with the old key loaded by systemd for one command:

```sh
aac-broker seal-key 2> new.pub \
  | systemd-creds encrypt --with-key=tpm2 --name=seal_key - /etc/credstore.encrypted/boopie.seal_key.new
systemd-run --pipe --quiet -p LoadCredentialEncrypted=seal_key:/etc/credstore.encrypted/boopie.seal_key \
  aac-broker reseal --to "$(cat new.pub)" ntfy_token < ntfy_token.sealed > ntfy_token.sealed.new
```

Backups made before the rotation stay sealed to the old key. Destroy the old
encrypted key. If a backup and the old key could both have been copied,
rotate the values themselves too.

**Recovery.** If `seal_key` is lost (the TPM was cleared, the board was
replaced, or the encrypted key is gone), no one can open the sealed files,
including you. There is no escrow and no way around it. Make a new key and
seal each value again from where it comes from: its issuer, the secret
store, or a password manager. Keep those sources; sealed files are not a
backup. If you would rather keep a way back, store a second copy of the
private key offline, for example encrypted with `--with-key=host` on
removable media, and treat that copy as the key itself. A lost public key is
not a problem: `seal-pub` prints it from the private key.

**Format.** One line, `boopie-sealed-v1:<key id>:<base64>`. The key ID is
the first 8 bytes of the SHA-256 of the public key, in hex. The payload is
an ephemeral X25519 public key and the ciphertext. X25519 with the unseal
key, then HKDF-SHA256, gives a ChaCha20-Poly1305 key and nonce. The version,
key ID, and credential name are authenticated with the ciphertext.
ChaCha20-Poly1305 is the cipher the relay handshake already uses, so this
adds no new crypto library. systemd-creds itself uses AES-256-GCM.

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
identity credential is different: `boopie run --secret` derives a stable
client key from that credential, so one credential is one fingerprint and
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

Instead of `BOOPIE_SESSION_FILE`, the token may be in `BOOPIE_SESSION`, the
variable `boopie run` sets on its command, so a nested `boopie run` or
`boopie exec` works. The file wins when both are set.

`boopie exec -- <command>` is `boopie run` with no `--secret`, and refuses
`--secret`. It is kept as its own word because it promises something `run`
does not: the command gets the proxy and the session token, and never a
secret value. An agent's configuration can be limited to `exec`. It is the
same word as OneCLI's.

Once the command starts, `run` and `exec` exit with its code. A command
killed by a signal exits 128 plus the signal number. A command that does
not exist exits 127, and one that cannot be run exits 126. Before the command
starts, `boopie` exits 2 for a usage error or a missing session, and 1 for
other errors.

```sh
BOOPIE_RELAY_URL=wss://relay.example/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --secret API_TOKEN -- my-tool --once
```

`--secret NAME` asks central boopie for that one value. `NAME` becomes an
environment variable on the command. The client's only credential is the
identity pairing token. The client key is derived from that token, so each
run of the same credential presents the same fingerprint. It sends that, the
names, and a SHA-256 of the
command line (arguments joined by NUL) over the same relay as `aac run`.
Central boopie compares the credential hash, applies the grants, and only
then fetches those names from the secret store. Bitwarden Secrets Manager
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
credential (from a file, or fetched from the secret store), and forwards the
request. The agent does not receive the credential.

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
  `http://<service-host>/<path>` to the proxy, or calls
  `http://<proxy>/r/<service-host>/<path>` when its tool ignores proxy
  settings. `CONNECT` and `https://` targets are refused. boopie dials the
  scheme configured for that service, which may be `https`.

### Trust model

`BOOPIE_CONFIG` is the path to a JSON file. There is no built-in path.
`examples/trust.json` is a complete example with a fake host.

A vault is a box of services. A service is one host, a scheme (`http` or
`https`), one credential (see *Credentials*), and a permission. A service can
take its host, scheme, credential placement, and tools from a built-in
template (see *Service templates*). Tools narrow
that by method and a path glob (`*` matches across slashes). If a service has
tools and none match, the configured permission is never, unless an allow
rule matches.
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

One session belongs to one vault and lists services and SSH keys (see *SSH
keys*) from that vault. Creating one requires at least one service or key. The token is 32 random bytes, shown once
as 64 hex characters, and only its SHA-256 is stored. It is kept in memory
for the person who created it, for 5 minutes, and the create form redirects
to the page that shows it so a refresh does not create another session.
Ending a session is final. Moving the end time (1 to 2160 hours) reopens a
session that only expired. At most 200 sessions are stored. Closed sessions
are removed after 7 days. A damaged or inconsistent `sessions.json` stops
startup.

### Credentials

A service's `credential` says where the value comes from and where it goes on
the upstream request. Set exactly one source:

| Field | Source |
|---|---|
| `value_file` | A file in `CREDENTIALS_DIRECTORY`, read again on each request |
| `secret` | A secret name in the secret store, fetched again on each request. Bitwarden Secrets Manager is the current implementation of that role |

`placement` says where the value goes. It defaults to `header`, so a trust
file written before placements existed still loads.

| `placement` | Fields | The upstream request gets |
|---|---|---|
| `header` | `header` (lowercase name), optional `prefix` (at most 64 visible ASCII characters) | `header: prefix + value`. A client copy of that header is dropped |
| `query` | `param` (1-64 of `A-Z a-z 0-9 - . _ ~`) | `param=value` at the end of the query, percent-encoded. Every client copy of `param` is dropped, even one with a percent-encoded name |
| `path_template` | `template`, for example `/bot{value}` | The template, with the percent-encoded value in place of `{value}`, before the request path. `GET /getMe` goes upstream as `GET /bot<value>/getMe` |
| `basic` | `user` (at most 64 visible ASCII characters, no `:`) | `Authorization: Basic` of `user:value`. A client `Authorization` header is dropped |

```json
{"placement": "query", "param": "api_key", "secret": "EXAMPLE_SEARCH_KEY"}
{"placement": "path_template", "template": "/bot{value}", "secret": "EXAMPLE_BOT_TOKEN"}
{"placement": "basic", "user": "reports", "value_file": "example-reports.password"}
```

A field for another placement (a `prefix` on `basic`, say) stops startup, as
does a missing one. A `template` starts with `/`, holds `{value}` once, uses
only `A-Z a-z 0-9 / - . _ ~` around it, does not end with `/`, and has no
`//`, `.` or `..` segment. A value placed in a URL keeps `A-Z a-z 0-9 - . _ ~ :` and
percent-encodes every other byte, so it cannot add a path segment or a query
parameter. A value that would still make a `.` or `..` segment is not sent.

Tools and rules match the path the client sent, not the templated one. The
approval page, the push and the audit log show that same path. The page and
the push show the client's query, with any client copy of a `query`
parameter already dropped. The template and the injected value are added only
to the upstream request.

A value from the secret store is held to the credential file rules: one
trailing newline is dropped, and the rest must be 1 to 4096 bytes of visible
ASCII. It is fetched after the policy says to send the request (and after an
approval, when one is needed), used for that one request, and not cached.
Nothing is fetched at startup, so a secret that is missing from the store
shows up on its first request: the proxy answers 502 `credential unavailable`,
makes no upstream call, and writes a `credential_unavailable` audit line that
names the session, the service, and the source, not the value.

### Service templates

A service can name a built-in `template` for a common API instead of writing
out its host, scheme, credential placement, and tools. The trust file still
names the credential source (`value_file` or `secret`) and the `permission`.
A template never supplies either.

```json
{"name": "code", "template": "github", "credential": {"secret": "EXAMPLE_CODE_TOKEN"}, "permission": "approval"}
{"name": "example-git", "template": "gitlab", "host": "git.example.com", "credential": {"secret": "EXAMPLE_GIT_TOKEN"}, "permission": "approval"}
```

A field the service sets wins over the template:

| The service sets | Result |
|---|---|
| `host`, `scheme` | Used instead of the template's |
| Any placement field in `credential`: `placement`, `header`, `prefix`, `param`, `template`, or `user` | The whole placement is the service's, and none of it comes from the template. A `prefix` alone is missing its `header` and stops startup |
| `tools` | Replaces the template's list. `[]` means no tools, so the service `permission` decides every call |
| `rules` | Applied as usual. Templates have no rules |

The tools decide each call, as any tools do: the service `permission`
applies only when the list is empty, and a path that no tool matches is never
(unless an allow rule matches). Each template lets reads and the calls an
agent makes all the time through (`always`), holds writes for approval, and
leaves the rest at never. Every template's scheme is `https`.

| `template` | Host | The upstream request gets | Tools |
|---|---|---|---|
| `anthropic` | `api.anthropic.com` | `x-api-key: value` | always: `models` (GET, HEAD `/v1/models*`), `messages` (POST `/v1/messages`), `count-tokens` (POST `/v1/messages/count_tokens`). approval: `batches` (GET, POST, DELETE `/v1/messages/batches*`) |
| `github` | `api.github.com` | `authorization: Bearer value` | always: `read` (GET, HEAD `*`). approval: `write` (POST, PUT, PATCH, DELETE `*`), which includes GraphQL queries |
| `gitlab` | `gitlab.com` | `private-token: value` | always: `read` (GET, HEAD `/api/v4/*`). approval: `write` (POST, PUT, PATCH, DELETE `/api/v4/*`), `graphql` (POST `/api/graphql`) |
| `home-assistant` | None: set `host` | `authorization: Bearer value`, a long-lived access token | always: `read` (GET `/api/*`). approval: `write` (POST, DELETE `/api/*`) |
| `openai` | `api.openai.com` | `authorization: Bearer value` | always: `models` (GET, HEAD `/v1/models*`), `responses` (POST `/v1/responses`), `chat` (POST `/v1/chat/completions`), `embeddings` (POST `/v1/embeddings`) |
| `proxmox` | None: set `host` | `authorization: PVEAPIToken=value`, where the value is `<user>@<realm>!<token id>=<secret>` | always: `read` (GET `/api2/json/*`). approval: `write` (POST, PUT, DELETE `/api2/json/*`) |
| `telegram` | `api.telegram.org` | `path_template` `/bot{value}` | always: `read` (GET, POST `/get*`). approval: `send` (POST `/send*`) |

A self-hosted API often listens on its own port: put the port in `host`
(`app.example.com:8443`). Set `"scheme": "http"` only for a service that is
reached over plain HTTP.

A `template` that is not one of these names stops startup. The error lists
the known names and does not repeat the value. The templates are JSON files
in `src/console/config/templates/`, built into the binary. Each one is shaped
like a service in the trust file, without `name`, `permission`, `rules`, or a
credential source. The agent routes and `boopie services` do not say whether
a service came from a template.

### SSH keys

A vault can also hold SSH keys. boopie signs SSH logins and git commits with
them, and the private key stays with the console: the agent gets a signature,
never the key. A session lists the keys it may use, as it lists services, and
the same three permissions decide each signature. Only `ssh-ed25519` keys are
supported, for both the key and the hosts.

```json
"ssh_keys": [
  {
    "name": "deploy",
    "value_file": "deploy.key",
    "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGc4WybAY1b/ahRVyquK0yhk98MR3GF3v2qMzaWzHfrK",
    "hosts": [
      {"name": "build", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKTjGxSufsWmNg1kvJVk0iIorbiQKube3DEZ5Mk6xEFp", "users": ["deploy"], "permission": "approval"}
    ],
    "repos": [
      {"repo": "git.example.com/team/release", "permission": "never"},
      {"repo": "git.example.com/team/*", "permission": "always"}
    ]
  }
]
```

| Field | |
|---|---|
| `name` | 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. Unique in the vault |
| `value_file` or `secret` | Exactly one. The private key, as an unencrypted OpenSSH key file (`ssh-keygen -t ed25519 -N ''`), in a credential file or the secret store. A file can be sealed as `<name>.sealed`. At most 4096 bytes |
| `public_key` | The key's public line, `ssh-ed25519 <base64> [comment]`. Unique in the vault |
| `hosts` | Where the key signs in. Each entry has a `name` (a label for the approval page, unique for the key), the host's own `host_key`, optional `users` (1-64 of `A-Z a-z 0-9 . _ - @`; missing or empty means any user), and a `permission` |
| `repos` | What the key signs git commits and tags for. Each entry has a `repo` pattern and a `permission`. The first entry that matches decides, so put narrow entries first |

A key lists at least one host or repo, and at most 64 of each. A `repo`
pattern is `*` or `host/path`, where `*` stands for any run of characters,
across slashes too (`git.example.com/team/*`). The host is lower case.

Every `value_file` key is read at startup, and the console does not start if
one is missing, encrypted, not ed25519, or not the key `public_key` names.
A key from the secret store is checked the same way on each signature, and a
mismatch is a `credential_unavailable` refusal. Like a credential, the key is
read for one signature, then dropped, and not cached.

A login is signed only when all of these hold, in this order:

1. The session is open and lists the key.
2. The data is an SSH public-key login for that key. Other data, such as a
   git signature sent through the agent, is refused (`use_git_sign`).
3. The SSH client sent `session-bind@openssh.com` (OpenSSH 8.9 or later).
   The chain has at most 16 distinct session IDs. Only the last binding is
   a login; ending on a forwarding hop is refused (`forwarding_hop`).
4. Each host's signature over its session ID verifies. The login matches
   the last session ID and, for a hostbound login, its host key too.
5. Every forwarding host key is in the signing key's `hosts` with a
   permission other than `never`. Otherwise the console refuses with
   `hop_not_allowed`. A hop names no user and does not prompt separately.
6. The final host key is listed and allows the login user. Its permission
   decides: `always` signs, `approval` asks, `never` refuses.

The agent keeps the bindings in order on each socket connection. Repeating
an identical binding is harmless. The agent refuses the binding and closes
the connection if a key or forwarding flag changes for the same session ID,
a new binding follows a login, a signature fails, or the chain is too long.

A git signature is signed when the session lists the key, the namespace is
`git`, and the first matching `repos` entry allows it. The console builds
the SSH signature over the commit or tag itself, so the approval page shows
what is signed: the object (commit, tag, or push certificate), its first
line, and its author. The repository name is the requester's word, because
a commit does not say which repository it is for. A `repos` entry limits
what an honest agent signs. It cannot stop an agent that lies about the
repository.

Session grants do not apply to SSH keys. An approval waits as long as a
proxied request does. The console checks the session and key again after
approval and immediately before signing, so ending a session
or removing a key during a slow key fetch stops the signature.

### Proxy

`BOOPIE_PROXY_BIND` must be a specific `ip:port`. `0.0.0.0` and `::` are
refused, and there is no default address. The proxy is plain TCP: the
connection to the agent is not TLS. Bind it to loopback, or to a WireGuard
or Tailscale address. Do not put it on a bare LAN. Anyone who can open a
TCP connection can present a session token.

The agent sends an absolute-form request and exactly one of:

- `Proxy-Authorization: Bearer <64 hex characters>`
- `X-Boopie-Session: <64 hex characters>`

A tool that ignores proxy settings uses the *Reverse route* below instead.

```sh
curl -x http://127.0.0.1:10255 \
  -H "Proxy-Authorization: Bearer $TOKEN" \
  http://api.example.com/v1/items
```

`127.0.0.1:10255` is an example, not a default. The `Host` header is ignored;
the target host in the URL is the service host from the trust file. boopie
connects to that service's configured scheme and attaches the credential as
*Credentials* describes, dropping any client copy of it.
`X-HTTP-Method-Override`, `X-Original-URL`, and `X-Rewrite-URL` are dropped
on the way in, and an upstream `Set-Cookie` is not forwarded. Headers that a
proxy, CDN, or login gate uses to name the client, its host or scheme, or a
signed-in user are also dropped: `Forwarded`, `Via`, every `X-Forwarded-*`,
`X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
`X-Original-Host`, `X-Approver-Email`, `Remote-User`, and similar
(`is_provenance` in `src/console/proxy.rs` has the list). boopie does not set
them itself, so an upstream sees boopie's own address and no client claim.
Redirects are not followed. Headers must finish within 10
seconds and the body within 30. The upstream body is read with a running
count and stopped at 1 MiB. A path is refused when a segment is `.` or `..`
after percent-encoded unreserved characters (`%2e`, `%2E`) are decoded, or
when it contains `%2f` or `%5c`. The request is not sent unless the path the
URL parser will request is the path the policy saw (with a `path_template`,
the template and the value in front of it). Query strings are forwarded. The
approval page and the push show the query, the body length, and the SHA-256
of the body. They never show an injected parameter or path value. The audit
log does not record the query.

Every refusal or error the proxy writes itself has an `X-Boopie-Decision`
header that says why. An upstream's copy of that header is dropped, so an
error without it came from the service. An agent can tell a policy refusal
from the service's own 403 or 502. The 200 answers of the agent routes below
have no decision header.

| Response | `X-Boopie-Decision` | When |
|---|---|---|
| 400 | `bad_request` | The request was not accepted as sent: a bad path, a `/r/` path that would leave its prefix, `CONNECT`, an `https://` target, or a malformed header |
| 404 | `not_found` | An unknown path under `/.boopie/` |
| 405 | `bad_request` | A known `/.boopie/` path with the wrong method |
| 407 | `unauthenticated` | No token, or a token that does not match a session |
| 401 | `unauthenticated` | The same, on a `/r/` request. It has `WWW-Authenticate: Bearer` instead of `Proxy-Authenticate` |
| 403 | `denied` | The policy refused the request, or the session ended while it waited |
| 403 | `approval_denied` | A person denied the approval |
| 403 | `approval_timeout` | Nobody answered the approval in time |
| 408 | `timeout` | The headers did not finish within 10 seconds, or the body within 30 |
| 429 | `rate_limited` | A rate limit is already spent (`Retry-After` is set) |
| 502 | `credential_unavailable` | The credential cannot be read, fetched from the secret store, or placed. Nothing is sent |
| 502 | `upstream_error` | The upstream failed, or its body passed 1 MiB. The body does not include the upstream URL or the value |
| 503 | `busy` | More than 4 approvals are waiting for this session, more than 16 are waiting in total, or more than 64 requests are in flight |

### Reverse route

Some tools ignore `HTTP_PROXY` but let you set a base URL. Point one at
`http://<proxy>/r/<service-host>` and give it the session token as its
bearer token:

```sh
curl -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:10255/r/api.example.com/v1/items
```

The request is origin-form, `GET /r/api.example.com/v1/items`, with exactly
one of:

- `Authorization: Bearer <64 hex characters>`
- `X-Boopie-Session: <64 hex characters>`

From there it is the same call as
`GET http://api.example.com/v1/items` through the proxy. It runs the same
policy and shares its rate limits. The approval page, the push, and the
audit log show it the same way. The credential is placed as
*Credentials* describes, and every rule in *Proxy* applies.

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
copy, as *Proxy* says; boopie does not pass them on to the service.

### Agent routes

An origin-form request under `/.boopie/` is answered by the proxy itself. An
absolute `http://host/...` target is always a service call, and so is an
origin-form `/r/...` path, so none of them collide. Both agent routes need
the session token in the same header as a call through the proxy
(`Proxy-Authorization` or `X-Boopie-Session`, not `Authorization`). They answer only about the session that token matches. The session and check
routes do not connect to a service, read a credential file, fetch from the
secret store, count against a rate limit, or create an approval. No route
returns the token, the approver, a private key, or anything about a
credential's source (file or secret name) or its placement (header, prefix,
query parameter, path template, or basic-auth user). The session and check
routes write no audit line, except a refused token, which is a `proxy_deny`
line like any other refused token.

| Route | Answer |
|---|---|
| `GET /.boopie/v1/session` | The session's `id`, `label`, `vault`, `state` (`open`, `expired`, or `ended`), `ends_unix`, `ends`, its `services`, and its `ssh_keys` when it has any. Each service has `name`, `host`, `scheme`, `permission`, and `tools` (`name`, `methods`, `path`, `permission`). Each SSH key has `name`, `public_key`, `fingerprint` (`SHA256:...`), `hosts` (`name`, `host_key_fingerprint`, `users`, `permission`), and `repos` (`repo`, `permission`). A session that is not open lists no services and no keys |
| `POST /.boopie/v1/check` | The body is `{"method": "GET", "url": "http://<service-host>/<path>"}`, at most 4096 bytes. The URL is parsed exactly as a proxied request line, so a path the proxy would refuse is refused here with 400. The answer is what the policy would do now: `outcome` (`allow`, `approval`, `deny`, or `rate_limited`), the canonical `method`, `host`, and `path`, the `step` and `reason` that decided it, and, when they apply, `service`, `rule`, `tools`, `permission`, `retry_after`, and a `message` |

A listed `permission` is the session's: a session grant replaces the
configured value, and a grant for the whole service covers each tool without
its own grant. Rules still apply on top. A service with tools, called on a
path no tool matches, is `never` unless an allow rule matches. `check`
answers for one call.

`step` is the number in the trust-model order above. `reason` is one of:

| `step` | `reason` |
|---|---|
| 1 | `session_ended`, `no_service`, `service_not_in_session` |
| 2 | `block_rule` |
| 3 | `grant_never` |
| 4 | `rate_limit` |
| 5 | `grant_approval` |
| 6 | `approval_rule` |
| 7 | `allow_rule` |
| 8 | `grant`, `tool_permission`, `service_permission`, `no_matching_tool` |

`check` does not count approvals already waiting or requests in flight, so a
call it reports as `allow` or `approval` can still get `busy`.

Two more routes sign with the session's SSH keys. `boopie ssh-agent` and
`boopie -Y sign` call them (see *SSH agent and git signing*). Byte fields
are standard base64. A refusal is a proxy refusal with an
`X-Boopie-Decision` header, and an `ssh_deny` audit line names its reason.

| Route | Body | Answer |
|---|---|---|
| `POST /.boopie/v1/ssh/sign` | `public_key` (the key blob), `data` (what the SSH client asked the agent to sign), and `binds`: an ordered array of up to 16 bindings, each with `host_key`, `session_id`, `signature`, and `forwarding` (true for hops, false for the final login). At most 64 KiB | `{"signature": ...}`, the SSH signature blob |
| `POST /.boopie/v1/git/sign` | `public_key`, `namespace` (`git`), `repo` (`host/path`), and `payload`, the commit or tag (at most 256 KiB before encoding) | `{"signature": ...}`, the armored `SSH SIGNATURE` that git stores |

A signing refusal's `reason` in the audit log is one of `session_ended`,
`key_not_in_session`, `use_git_sign`, `no_host_binding`, `forwarding_hop`,
`session_mismatch`, `host_unverified`, `hop_not_allowed`, `host_not_allowed`,
`user_not_allowed`, `repo_not_allowed`, or `never`. An empty chain gives
`no_host_binding`. A repeated session ID, a non-final login binding, too
many bindings, a login for a different key, another namespace, or a
repository that is not `host/path` gives 400 `bad_request`.

### Agent commands

These ask the agent routes. They read `BOOPIE_PROXY_URL`, and the token from
`BOOPIE_SESSION_FILE` or, when that is not set, `BOOPIE_SESSION`, as
`boopie run` does. None of them prints the token. As a last guard, any copy
of the token in text from the proxy is replaced with `[token]` before it is
printed. Control characters in a table or TSV cell become spaces.

```sh
boopie status
boopie services [NAME]
boopie ssh-keys
boopie check <METHOD> <URL>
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
- `boopie ssh-keys` lists the session's SSH keys with their fingerprints,
  one line for each host (`SIGNS` is `login`) and each repo (`git`), with
  the users and the permission. `*` in the users column means any user.
- `boopie check GET http://api.example.com/v1/items` prints the outcome and
  the step, reason, and rule that decided it. It sends nothing to the service
  and creates no approval. The method may be lower case. The URL is the one
  the agent would send to the proxy, so it is `http://` even for a service
  whose scheme is `https`.

In JSON, `status` is an object with `state`, `proxy_url`, `token_source`
(`BOOPIE_SESSION_FILE` or `BOOPIE_SESSION`), `session_file`, `proxy` (`up`,
`down`, or `unknown`), `session` (`id`, `label`, `vault`, `state`,
`ends_unix`, `ends`, the number of `services`, and the number of
`ssh_keys`), and `message` when something is wrong. `services` and
`ssh-keys` are arrays, shaped as in the session route. `check` is the check
route's answer.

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
| 5 | Denied: `check` reports `deny` or `rate_limited` |

`run` and `exec` exit with the command's own code (see *Run a command*).

### SSH agent and git signing

```sh
boopie ssh-agent -- <command> [args...]
boopie ssh-agent --socket <PATH>
boopie -Y sign -n git -f <public key file> <file>
```

`boopie ssh-agent` is an SSH agent whose keys stay with the console. It
reads the session as the agent commands do. `ssh-add -L` lists the session's
keys, and a sign request goes to the console, which applies the checks in
*SSH keys*. Adding, removing, and locking keys are refused, as there are no
keys in the agent.

- `boopie ssh-agent -- ssh deploy@build.example.com` runs the command with
  `SSH_AUTH_SOCK` set to a new socket in a private directory (mode 0700,
  under `XDG_RUNTIME_DIR` when it is set), and removes it when the command
  ends. The command's exit code is boopie's. As with `boopie exec`, the
  command gets the token as `BOOPIE_SESSION` instead of the session file, so
  a `git commit -S` inside it signs too. `HTTP_PROXY` is not set.
- `boopie ssh-agent --socket PATH` serves on `PATH` (mode 0600) until it is
  stopped, and says so on stderr. Handing on just the socket keeps the
  session token out of the recipient's environment. Anyone who can open it
  can request SSH logins under the session's policy.

Use OpenSSH 8.9 or later and ed25519 host keys throughout the chain
(`HostKeyAlgorithms ssh-ed25519`). **Prefer `ssh -A` to `ssh -R`.** With
`ssh -A`, the trusted local SSH client records the first forwarding hop
before handing over each connection. The recipient can request onward
logins, but cannot erase that hop. The approval page, push and audit log
name the recorded hops in order (`via`).

Host signatures cover session IDs, not the forwarding flags or the chain.
A raw socket mount or `ssh -R` does not record a hop. A session token holder
can call `POST /.boopie/v1/ssh/sign` directly and choose which bindings to
supply. The console still checks signatures and the destination, but cannot
know about omitted hops. Only forward to hosts you trust.

The agent serves 32 simultaneous connections and logs a line to stderr when
it drops an extra one. It closes idle connections after 30 seconds. Once a
message starts, the rest must arrive within 10 seconds. These limits do not
cut short an approval wait.

To sign git commits, point git at boopie and give it the public key:

```sh
git config gpg.format ssh
git config gpg.ssh.program boopie
git config user.signingkey "key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGc4WybAY1b/ahRVyquK0yhk98MR3GF3v2qMzaWzHfrK"
git config commit.gpgsign true
```

`user.signingkey` may also be the path of a `.pub` file. boopie refuses a
private key file there. git runs `boopie -Y sign -n git -f <key> <file>`,
and boopie sends the public key, the repository name, and the payload to
the console, then writes the armored signature to `<file>.sig`, mode 0644.
Every other `-Y` operation, such as `verify` for `git log --show-signature`,
runs `ssh-keygen` with the same arguments.

The repository name is `BOOPIE_GIT_REPO` when it is set, otherwise the
`origin` remote turned into `host/path`: `git@git.example.com:team/app.git`
and `https://git.example.com/team/app` are both `git.example.com/team/app`.
A user name, password, or token in the remote URL is dropped before anything
is sent. A local path or `file://` remote has no name, so set
`BOOPIE_GIT_REPO`.

| Variable | |
|---|---|
| `BOOPIE_GIT_REPO` | The repository name to sign for, `host/path` |
| `BOOPIE_SSH_KEYGEN` | The `ssh-keygen` that other `-Y` operations run. Default `ssh-keygen` |
| `SSH_AUTH_SOCK` | Set by `boopie ssh-agent -- <command>` for the command |

Both exit 2 without a usable session and 1 when the proxy does not answer.
On a policy refusal, `boopie -Y sign` checks the session again: it exits 2
if the session has expired or ended. It exits 5 for a policy denial in an
open session, a denied approval or an approval timeout. It prints the
console's reason and waits up to 4 minutes for an approval.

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
sessions, a new session, a session (services, SSH keys, grants, end time,
end session), the one-time token, and an approval. The overview lists each
vault's SSH keys with their fingerprints, hosts, and repos. An SSH approval
names the key and its fingerprint, and the host, its host key fingerprint,
and the user for a login, or the repository, object, first line, and author
for a git signature. `GET /healthz` needs no approver. It says
`proxy: yes` or `proxy: no`.

Optional ntfy: set both `BOOPIE_NTFY_URL` and `BOOPIE_NTFY_TOPIC`, and provide
a credential file named `ntfy_token`. A new approval is pushed at high
priority with a link to its page. The text names the session, method, host,
path, query, service, body length, and the SHA-256 of the body. For an SSH
signature it names the session, the key and its fingerprint, and the host and
user, or the repository and commit line. It does not include the credential
or the private key.

### Files and environment

**Upgrades and rollback.** Older `sessions.json` files load without changes.
Once a session lists SSH keys, even an ended session can have an `ssh_keys`
field that prevents an older console from starting. To roll back, stop boopie
and restore a compatible trust file. Remove the `ssh_keys` fields from
`sessions.json` or move the file aside before restarting. Moving it aside
ends every session.

Credential files are the `value_file` names in the trust file (services and
SSH keys), plus
`ntfy_token` when ntfy is on, and `bws_token` when a service names a
`secret`. They are separate from the broker's item, identity, and PSK files.
Each can be sealed as `<name>.sealed` and opened with `seal_key` (see
*Sealed credential files*). A sealed value file is opened again on each
request, and all of them are opened once at startup, so a missing key or a
file that does not open stops the console.
A name is a file name, not a path. The file must not be readable by group or
other, and holds 1 to 4096 bytes of visible ASCII. It is read again on each
request, then dropped. Every `value_file` is read once at startup, and a
missing one stops it.

When any service or SSH key names a `secret`, the console needs the secret store, set
up the same way as for the broker (see `bws_token` under *Credential files*):
`bws_token` in `CREDENTIALS_DIRECTORY` and `BOOPIE_BWS_PROJECT`. Without
them it does not start. A trust file with no `secret` does not read either.

| Variable | |
|---|---|
| `BOOPIE_ORIGIN` | Exact origin of the admin page, for example `https://boopie.example.com` |
| `BOOPIE_PROXY_BIND` | Specific `ip:port` for the proxy |
| `BOOPIE_CONFIG` | Path to the trust JSON |
| `STATE_DIRECTORY` | One directory, mode 0700. Holds `sessions.json` and `audit.log` |
| `CREDENTIALS_DIRECTORY` | One directory of credential files (`LoadCredential`) |
| `BOOPIE_NTFY_URL`, `BOOPIE_NTFY_TOPIC` | Both, or neither |
| `BOOPIE_BWS_PROJECT` | Secret-store project id. Required when a service names a `secret`; a fetch lists only that project |
| `BWS_SERVER_URL`, `BOOPIE_BWS_BIN` | Optional, as for the broker: the secret-store server, and the `bws` binary |
| `LISTEN_FDS` | `1`, the admin unix socket from systemd |

Audit events include session create, grant, revoke, service changes, expiry,
end, approve, deny, approval timeout, approval request, proxy forward, proxy
deny, `ssh_sign`, `ssh_deny`, and credential unavailable (after a proxy
forward, when the value could not be read, fetched, or placed, so nothing
was sent, or when an SSH key could not be read). An SSH line names the key,
its fingerprint, and the host, host key fingerprint, forwarding hops and
user, or the repository and object. It does not record the commit message.
Repeated denials are logged at most once per minute per session and message
(and reason for SSH), so different refused destinations remain visible.
A token, a credential value, or a private key is not written.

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
LoadCredential=example-reports.password:/var/lib/boopie-secrets/example-reports.password
LoadCredential=deploy.key:/var/lib/boopie-secrets/deploy.key
# Only when a service names a secret:
LoadCredential=bws_token:/var/lib/boopie-secrets/bws_token
Environment=BOOPIE_BWS_PROJECT=5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37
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
