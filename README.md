# boopie

[Handbook](docs/README.md) · [Try a first request](docs/first-request.md)

boopie is a one-stop host for homelab services that let agents do work
without holding credentials.

- **Notify, then approve.** Send a notification so you can approve or deny
  from your phone, the same remote approval as today.
- **Run commands with secrets.** Pull a named secret from the secret store
  and run a command with it after approval. Bitwarden Secrets Manager
  (`bws`) is the default. [Other readers](#choosing-secret-store-readers) can be selected per scope.
- **Host MCP servers.** Create and host MCP servers that inject credentials
  themselves. An agent connecting still raises a phone notification, so
  access stays fine-grained and the secret stays on the host.

MCP hosting is still the direction, not in this repository yet. What is
here: the approval broker for
[Bitwarden Agent Access](https://github.com/bitwarden/agent-access), the
`boopie` management console (sessions, a trust model, a proxy that
attaches credentials, and OAuth apps whose refresh token boopie holds), and
`boopie run`, which starts a command with a session and, when asked,
secrets fetched from the secret store after approval: named ones, or a
bundle under one approval. Bitwarden Secrets Manager (`bws`) is the default
implementation of that role. The console is under *Management console*.
`boopie run`, `boopie secrets` (what an identity may ask for), and
`boopie secret read` (an approved value on stdout) are under *Run a command*.
`boopie status`, `services`, `check`, and `exec`, which
let an agent see its own access before it calls, are under *Agent commands*.
`boopie admin`, the operator's commands for the console from a terminal, is
under *Admin CLI*, and reloading the trust config without a restart under
*Reload the trust config*.
Credential files can be kept encrypted on disk: *Sealed credential files*.
TypeScript and Python clients for both pages, generated from the Smithy
models, are under *Client SDKs*.

`aac run` normally needs a keypress in an `aac listen` window on one machine.
boopie's **aac-broker** is a second listener that runs on a server. It holds a
copy of **one** vault item and releases it to a paired `aac run` only after
someone approves the request on a web page behind your login gate. Each request
is pushed through one or more [notifiers](#pushes), with a link to that page.
The broker has no vault, no `bw` and no Bitwarden login.

It does not replace `aac listen`. It adds a remote route alongside it.

This repository holds:

| Path | What |
|---|---|
| `Cargo.toml`, `src/`, `tests/` | `aac-broker`, the listener and its approval page, and `boopie`, the management console and injecting proxy (MIT; Rust `>= 1.94.1`, on `ap-client` 0.11.0 and `smithy-rs`) |
| `model/approval.smithy`, `model/console.smithy`, `smithy-build.json` | Smithy models and codegen config. The console is a second service so it can have its own `/` and `/healthz`. |
| `crates/aac-broker-server/`, `crates/boopie-console-server/` | Committed `smithy-rs` generated server SDK crates (`Apache-2.0`) |
| `scripts/regen-server` | Regenerates both crates and the client SDKs with Smithy CLI 1.74.1, and refreshes `Cargo.lock` |
| `clients/typescript/`, `clients/python/` | TypeScript and Python clients for the phone page and the admin page (MIT; no runtime dependencies). See *Client SDKs*. |
| `scripts/clientgen` | Writes the clients' service modules from the Smithy models. `smithy build` runs it. |
| `examples/trust.json` | A documented trust-model example for `boopie`. The host and token name are fake. |
| `src/console/config/templates/` | Built-in service templates for common APIs (see *Service templates*). No deployment details. |
| `scripts/aac-broker-run` | A wrapper for requesters: `aac run` against the broker with a pairing token |
| `Dockerfile`, `compose.yaml`, `docker/` | The container image and an example compose file. No lab hostnames. |
| `deploy/helm/boopie/` | A Helm chart for the broker and the console, each behind a login gate. Its own `README.md` lists the values. |
| `scripts/release-assets` | Checks the release directory against the signed checksum list and prints each upload path once. |
| `install.sh`, `release/public-key.pem`, `scripts/release-keygen` | The installer for release binaries, the release public key, and the script that makes that key. See *Download a release* and [docs/releasing.md](docs/releasing.md). |
| `docs/self-hosting.md`, `.env.example`, `caddy.env.example`, `deploy/` | How to run that compose file, including the Caddy login gate. |
| `deploy/login-gates/` | Optional [login gates](docs/self-hosting.md#login-gate): OIDC forward-auth or Tailscale Serve instead of basic auth. |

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
  - The page is served only on a unix socket. The broker opens no TCP port
    unless you enable [metrics](#metrics), which never serves the page.
    The page is reachable only by a process that can open that socket: the broker,
    and the reverse proxy when the socket's group is the proxy's group. Another
    local user, or another container that does not have the socket mounted,
    cannot reach the page around the login gate.
  - The proxy injects `X-Approver-Email` from the session. The optional
    [OIDC gate](docs/self-hosting.md#oidc-forward-auth) checks the allowlist
    on each request. Its signed cookie expires one hour after login, with
    no refresh. The next request goes back through the issuer. This may be
    just a redirect, but a full login must finish before the request expires.
  - Every state change is a POST with an exact `Origin` match,
    `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to the
    request and the approver.
  - The page can't be framed and isn't cached.
- **A late tap releases nothing.** A request expires 100 s after it arrives,
  which is below `aac run`'s 120 s timeout. The expiry takes the same lock as a
  tap, so an approval after the requester gave up is a no-op.
- **No secret at rest outside its credential files.** The item, the notifier
  credentials (including destinations and tokens), the identity key and the
  PSKs are files in the credentials directory (a container mount, or systemd
  `LoadCredential`). Each can be sealed, so the copy on disk is ciphertext
  (see *Sealed credential files*). None of them is baked into the image or
  passed as an environment variable. None of them appears in the journal,
  the audit log or a push, and neither the broker nor
  `aac-broker-run` prints a PSK, token or key.
- **One item only.** `items.json` holds exactly one item. The broker denies at
  once and reports these refusals (repeats are rate-limited; see *Pushes*):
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
  sealed and the unseal key is bound to the TPM (see *Sealed credential
  files*). Rotate the item to retire old copies.

Keep the page and the relay off the public internet: reach them over a LAN or a
VPN such as Tailscale.

## Download a release

Each [release](https://github.com/smangings/boopie/releases) carries one
archive per platform. It holds `aac-broker`, `boopie`, `aac-broker-run`,
this README, and the license. Each binary is also published on its own, as
`aac-broker-v<version>-<target>` and `boopie-v<version>-<target>`.
`SHA256SUMS` covers every archive and binary, and `SHA256SUMS.sig` is an
Ed25519 signature over `SHA256SUMS` by the release key in
`release/public-key.pem`. The image `ghcr.io/smangings/boopie:<version>`
(amd64 and arm64) holds the same Linux binaries.

| Platform | Archive suffix | Needs |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| Linux arm64 | `aarch64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| macOS Intel | `x86_64-apple-darwin` | Nothing extra |
| macOS Apple silicon | `aarch64-apple-darwin` | Nothing extra |

Debian 12 and Ubuntu 22.04 or later meet the Linux needs.

### With `install.sh`

```sh
curl -fsSL https://raw.githubusercontent.com/smangings/boopie/main/install.sh | sh
```

`install.sh` needs `awk`, `curl` and OpenSSL 3 (on macOS, Homebrew's `openssl@3`
first on `PATH`; the system `openssl` is LibreSSL). Before it installs anything, the
signature must check out against the key written into the script, each binary
must match its line in `SHA256SUMS`, and each must print its name and the
release version when run with `--version`. The new files are written beside
the old ones and renamed over them, so a running binary is never half
written. It never asks for a password or a token.

Use a trusted script and install directory. By default the installer runs each
existing requested binary with `--version` and an empty environment. It
rejects an unreadable version or a signed release older than **any** of them,
and changes nothing if all are current. Pin `BOOPIE_VERSION` to reinstall or
intentionally downgrade. A fresh install has no local version to compare:
pin a known release if the mirror might serve stale data. Targets must be
regular files, not directories or symlinks. Redirects must use HTTPS, even
from a local HTTP mirror.

| Variable | |
|---|---|
| `BOOPIE_VERSION` | A release such as `0.2.0` (a leading `v` is fine). Default: the latest. The signed file names must be for that version |
| `BOOPIE_INSTALL_DIR` | Default `/usr/local/bin` as root, else `~/.local/bin` |
| `BOOPIE_BINARIES` | `boopie`, `aac-broker`, or both (the default), space separated |
| `BOOPIE_RELEASE_URL` | Default `https://github.com/smangings/boopie/releases`. A mirror with the same layout: `https`, or `http` to a loopback address. The signature is still checked |
| `BOOPIE_RELEASE_KEY_FILE` | A PEM public key to trust instead of the one in the script |
| `BOOPIE_VERIFY_ATTESTATION` | `1` also runs `gh attestation verify` on each binary, which must name this repository and `release.yml` |

### By hand

Check the signature, then the archive, before you install it:

```sh
v=0.1.0 target=x86_64-unknown-linux-gnu
gh release download "v$v" --repo smangings/boopie \
  --pattern "boopie-v$v-$target.tar.gz" --pattern SHA256SUMS --pattern SHA256SUMS.sig
openssl pkeyutl -verify -pubin -inkey release/public-key.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --check --ignore-missing SHA256SUMS      # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify "boopie-v$v-$target.tar.gz" --repo smangings/boopie
tar -xzf "boopie-v$v-$target.tar.gz"
sudo install -m 0755 "boopie-v$v-$target/aac-broker" "boopie-v$v-$target/boopie" /usr/local/bin/
```

`gh attestation verify` checks that the archive was built by this
repository's release workflow from the tagged commit. The same works for
each binary on its own, and for the image:
`gh attestation verify oci://ghcr.io/smangings/boopie:$v --repo smangings/boopie`.

The macOS binaries are not signed or notarized. A file downloaded with a
browser is quarantined and Gatekeeper refuses it. `gh release download` and
`curl` do not set the quarantine flag; for a browser download, run
`xattr -d com.apple.quarantine` on each binary.

### `boopie update`

```sh
boopie update [--check] [--version VERSION] [--key FILE] [--from URL]
```

Replaces the running `boopie`, and the `aac-broker` in the same directory when
there is one, with the latest release. A symlink is followed to the file it
points to. Nothing is replaced unless all of this holds:

1. `SHA256SUMS.sig` is a valid signature over `SHA256SUMS` by the release key
   built into this binary (or `--key FILE`). Nothing else is downloaded until
   it is.
2. Every binary `SHA256SUMS` names has the same version. Without `--version`
   that version must be newer than this one; an equal one prints `up to date`
   and an older one changes nothing. With `--version` it must be that
   version, which may be older.
3. Each binary matches its line, is written beside the file it replaces
   (keeping that file's mode), and prints `<name> <version>` when run with
   `--version`.

Then `aac-broker` is renamed into place, then `boopie`. A running service
keeps the old file open; restart it to use the new one. HTTP redirects are
allowed only within the original loopback HTTP origin, never from HTTPS.

Both installation methods make hard-link backups before replacing files and
roll back earlier renames if a later rename fails. If recovery fails, check
the reported backup location before retrying. Renames are atomic per file,
not across a crash. Run only one installer or updater at a time.

| Flag | |
|---|---|
| `--check` | Download and verify `SHA256SUMS` and say whether a newer release exists. Replaces nothing |
| `--version VERSION` | That release rather than the latest |
| `--key FILE` | A PEM public key to trust instead of the one built in. A private key is refused |
| `--from URL` | A release base other than this repository's releases: `<URL>/latest/download/<file>` and `<URL>/download/v<version>/<file>`. `https`, or `http` to a loopback address. No user name, password, or query |

A build with no key in `release/public-key.pem` (any build before a
maintainer runs `scripts/release-keygen`) needs `--key`. Exit codes: 0 done or
up to date, 1 a download, signature, checksum, or file error, 2 a usage error
or no key. Containers update by pulling a new image, and the chart by
`helm upgrade`, not with this command.

Maintainers cut releases as described in [docs/releasing.md](docs/releasing.md).

## Build and test

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked      # target/release/aac-broker and target/release/boopie
```

The tests and build need only Rust (`>= 1.94.1`) and no network, so a packager's
check phase can run them directly. The tests of `install.sh` also need `curl`
and OpenSSL 3, and the tests of the Helm chart need `helm` (`HELM` names
another binary). Each of those tests is skipped, with a note on stderr, when
its tool is missing; CI has all three. Smithy CLI 1.74.1 and `python3` are
needed only when regenerating `crates/aac-broker-server/`,
`crates/boopie-console-server/` and the client SDKs after changing
`model/approval.smithy`, `model/console.smithy`, `smithy-build.json`, or
`scripts/clientgen`:

```sh
scripts/regen-server
```

`cargo test` fails if the committed clients are older than those inputs. The
client tests are separate; see *Client SDKs*.

## How to run it

The broker listens on a unix socket. Only optional metrics use TCP. Run the
image below, the Helm chart, or the release binaries under the systemd units
further down. Either way it needs its credential files (three, plus one for
each notifier), a state directory of mode 0700, and the environment under
*Running*.

### Container

The image runs the broker as uid 65532 (`aac-broker`). It may start as root
only to lock down the state directory, then it drops to that user and clears
its capabilities. Nothing in the image is specific to a lab. The image also
holds `boopie`, the console, at `/usr/local/bin/boopie`; the entrypoint runs
the broker.

```sh
docker build -t aac-broker .
docker compose up -d --build
```

`compose.yaml` is an example. Hostnames come from `.env`. The approver
email and password hash come from `caddy.env` (copy `.env.example` and
`caddy.env.example`; the steps are in
[docs/self-hosting.md](docs/self-hosting.md)). Create `./secrets` (mode
0700, and not committed) with the files from *Credential files*:
`items.json`, `identity`, `psks.json`, and the credential of each notifier
(`ntfy_token`, `slack_webhook_url` or `<name>.json`, see [Pushes](#pushes)).
The directory is mounted read-only at `/credentials`. Also put
`postgres_password` in that directory: one line, the
database password, mode 0400. The entrypoint copies broker credentials
(including `metrics_token` when enabled), not that password.

| Mount | In the container | Purpose |
|---|---|---|
| `./secrets` (read-only) | `/credentials` | The broker's credential files. The image does not change their ownership. |
| `aac-broker-state` | `/var/lib/aac-broker` | Audit log and state. Mode 0700. Not shared with the proxy. |
| `aac-broker-sock` | `/run/aac-broker` | `web.sock`. Share this volume with the reverse proxy and nothing else. |

The same file starts Postgres 19 next to the broker. No host port is
published. Another container in this compose file reaches it at
`postgres:5432`, user `boopie`, database `boopie`. Postgres reads
`./secrets/postgres_password` at `/run/secrets/postgres_password`. Data is
the `postgres-data` volume at `/var/lib/postgresql`. `aac-broker` does not
connect to Postgres. Its audit log and state stay in `aac-broker-state`.

The image sets `CREDENTIALS_DIRECTORY`, `STATE_DIRECTORY` and
`AAC_BROKER_SOCKET` to those paths. You still set `AAC_BROKER_ORIGIN`, the
notifier settings (`AAC_BROKER_NOTIFIERS`, and `AAC_BROKER_NTFY_URL` and
`AAC_BROKER_NTFY_TOPIC` for ntfy) and, to use your own relay,
`AAC_BROKER_RELAY_URL`.

The entrypoint copies the broker files and optional broker credentials
(including `metrics_token` when enabled, and `audit_otlp_headers`) to
`/run/aac-broker-private` only on tmpfs. It empties the directory first, then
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
monitoring. The image runs `aac-broker healthcheck` on `AAC_BROKER_SOCKET`.
It requires HTTP 200 and `audit writable: yes` (exit 0); `audit writable: no`
or a failed probe gives exit 1. Relay downtime alone is not unhealthy.

### Alternative login gates

Choose one `Caddyfile` and `compose.yaml` pair under `deploy/login-gates/`.
Prepare the files and approver list in the [login gate walkthrough](docs/self-hosting.md#login-gate)
first. Use `docker compose -f compose.yaml -f deploy/login-gates/oidc/compose.yaml up -d --build`
(or substitute `tailscale` for `oidc`). Both replace the default `caddy.env`
setup. Keep gate keys in `gate-secrets/`, never in `.env` or broker credentials.

- `oidc/`: set `AAC_LOGIN_ISSUER` and `AAC_LOGIN_CLIENT_ID`. The `login`
  service reads `gate-secrets/approvers`, `client_secret` and `cookie_secret`.
  `/oauth2/start`, `/oauth2/callback` and `/oauth2/sign_out` are gate routes;
  `/oauth2/auth` is the internal session check, not a broker endpoint.
- `tailscale/`: set `AAC_LOGIN_NODE`, `AAC_APPROVER_LOGINS` and the full
  MagicDNS name as `AAC_BROKER_HOST`. The override maps the node name to
  `TS_HOSTNAME`, points `TS_AUTHKEY` at `gate-secrets/auth_key` by file
  reference and `TS_SERVE_CONFIG` at `serve/serve.json` (`TS_CERT_DOMAIN`
  is filled by Serve). `TS_USERSPACE`, `TS_AUTH_ONCE` and `TS_NO_LOGS_NO_SUPPORT`
  are enabled. `TS_STATE_DIR` is on `gate-state` and holds node keys;
  `gate-sock` shares only `gate.sock` with Caddy. No host ports.

Run `tests/login-gates/run` on Linux with Docker Compose, Python 3 and OpenSSL.
Its `config.py` checks the shipped settings and generates a test override
that shortens OIDC expiry to 12 seconds. The test `compose.yaml` and `check.py`
use a disposable project, a local issuer and a recording broker socket. They
simulate Serve at the socket and separately check failed enrollment logs with
networking disabled, a synthetic key and a short `TS_EXTRA_ARGS` timeout.

### Broker identity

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

### Kubernetes (Helm)

`deploy/helm/boopie/` runs the broker, and optionally the console, from the
release image. Each is one pod with one replica: an init container, the
binary, and a login gate sidecar. The gate is the only thing that reaches the
unix socket, and an Ingress (or anything else that ends TLS) reaches the gate.

```sh
# Verify the image index first as described in deploy/helm/boopie/README.md.
helm install boopie deploy/helm/boopie -f my-values.yaml \
  --set-string image.digest="$digest" \
  --set broker.origin=https://aac.example.com \
  --set broker.notifier.url=https://ntfy.example.com \
  --set broker.notifier.topic=approvals \
  --set broker.credentialsSecret=boopie-broker-credentials \
  --set loginGate.envSecret=boopie-approver
```

- **Pin the image.** Set `image.digest` to the verified release digest.
  Only development installs should use `image.allowUnpinnedTag: true`.
  Configure notifications with `broker.notifier` and `console.notifier`
  (`url` and `topic`), not provider-specific chart keys.
- **No secret in values.** Credentials are Secrets you create; the chart
  names them and renders none. The init container copies each key to a
  memory volume as a regular file, mode 0400, owned by the pod's user, because
  both binaries refuse the symlinks a Secret volume holds. After rotating
  credentials, restart each affected Deployment with `kubectl rollout restart`
  and check `kubectl rollout status`. Old credentials may work until then.
- **Locked-down pods.** Every container is non-root, has a read-only root
  filesystem, drops all capabilities, and cannot gain privileges. There is
  no service account token. The gate's admin API is off.
- **State is kept.** The state directory and audit log are on a volume claim
  that `helm uninstall` leaves in place.
- **Restrict access.** In `my-values.yaml`, set `networkPolicy.gateFrom`
  for your TLS ingress and `networkPolicy.proxyFrom` for trusted agents.
  `networkPolicy.enabled` defaults to true and both lists default to deny all.
  Use a CNI that enforces policies and protect the plain TCP hops separately.
  With `ingress.enabled`, supply `ingress.brokerTlsSecret` and, for the console,
  `ingress.consoleTlsSecret`. Only set `ingress.tlsTerminatedUpstream: true`
  when an upstream already enforces HTTPS.

`deploy/helm/boopie/README.md` lists every value and the Secrets' keys.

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
# Environment=AAC_BROKER_METRICS_BIND=127.0.0.1:9465
# LoadCredential=metrics_token:/var/lib/aac-broker-secrets/metrics_token
LoadCredential=identity:/run/secrets/aac-broker-identity
LoadCredential=psks.json:/run/secrets/aac-broker-psks
# For Slack as well as ntfy (or AAC_BROKER_NOTIFIERS=slack for Slack alone):
#Environment=AAC_BROKER_NOTIFIERS=ntfy,slack
#LoadCredential=slack_webhook_url:/var/lib/aac-broker-secrets/slack_webhook_url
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

For Slack alone, set `AAC_BROKER_NOTIFIERS=slack`, load `slack_webhook_url`,
and remove the ntfy `ConditionPathExists`, `LoadCredential` and environment lines.
Don't set `RuntimeDirectory=`: stopping the service would delete the socket.

**Reverse proxy:** serve the socket at `AAC_BROKER_ORIGIN` behind a login gate.
The gate must inject `X-Approver-Email` from its session and strip any copy a
client sends. `/healthz` may be left open for monitoring; it reports relay
connectivity and local audit writability.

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
| Socket | Either `LISTEN_FDS=1` (one inherited unix stream socket; `AAC_BROKER_SOCKET` is then ignored) or `AAC_BROKER_SOCKET` (an absolute path this process binds). Any other `LISTEN_FDS` count is an error. A leftover socket is replaced only when nothing is listening on it. A socket that accepts a connection stops startup. A symlink or any other file is left alone and startup fails. The parent directory must already exist. This listener never serves TCP. |
| `AAC_BROKER_METRICS_BIND` | Optional separate `ip:port` for [metrics](#metrics). Requires `metrics_token`. |
| `AAC_BROKER_SOCKET_MODE` | Optional octal mode for a socket this process binds, from 600 to 666, no execute bit. Default 660. Ignored when a socket is inherited. The proxy must use `AAC_BROKER_SOCKET_GID` rather than a mode that lets other users connect. |
| `AAC_BROKER_SOCKET_GID` | Optional. Read by the container entrypoint, not by the binary: the proxy's numeric group id. The socket directory becomes setgid to that group. |
| `AAC_BROKER_SEAL_KEY_FILE` | Optional. Read by the container entrypoint, not by the binary: an absolute path to the unseal key, copied into the private tmpfs as `seal_key`. |
| `$CREDENTIALS_DIRECTORY` | One directory with the files below: `items.json`, `identity`, `psks.json`, and the credential of each notifier in use. Any missing or malformed file stops startup. The image mounts this at `/credentials`. |
| `AAC_BROKER_AUDIT_SYSLOG`, `AAC_BROKER_AUDIT_SYSLOG_CA` | Optional syslog destination and private CA. See *Audit verification and shipping*. |
| `AAC_BROKER_AUDIT_OTLP_URL` | Optional HTTPS logs endpoint. See *Audit verification and shipping*. |
| `BOOPIE_CONTROL_DIRECTORY` | Optional absolute private directory shared with the console for the [kill switch](#emergency-kill-switch). Contains `kill-switch.json`, `kill-switch.commit`, `kill-switch.writer` and optionally `kill-switch.staged`. Never share the state directories. |
| `$STATE_DIRECTORY` | One directory, no group or other access (mode 0700). Holds `kill-switch.binding` when using shared control. The image uses `/var/lib/aac-broker`. `require_dir` refuses a symlinked `STATE_DIRECTORY`, so a `DynamicUser=` unit won't start. |
| `AAC_BROKER_ORIGIN` | Required. The page's public origin, exactly as a browser sends it in `Origin`: `https://` + lowercase host (and `:port`), no path, no trailing `/`. Every POST must carry it, and push links start with it. |
| `AAC_BROKER_APPROVAL_SCHEDULE` | Optional JSON [approval schedule](#approval-scheduling) for items and secret grants. |
| `AAC_BROKER_NOTIFIERS` | Optional. The primary notifiers pushes go to, comma-separated, lowercase: `ntfy`, `slack`, `gotify`, `pushover`, `matrix`, `signal`, `email`, `webhook`. Default `ntfy`, so a setup from before this setting works unchanged. Only these and an optional scheduled backup are started. Other settings and files are ignored. See *Pushes*. |
| `AAC_BROKER_NTFY_URL` | Required when ntfy is a notifier. The ntfy server, `https://` only, no trailing `/` (a path is allowed, e.g. `https://example.com/ntfy`). |
| `AAC_BROKER_NTFY_TOPIC` | Required when ntfy is a notifier. The topic approval pushes go to: 1-64 of `A-Z a-z 0-9 _ -`. |
| `AAC_BROKER_SLACK_MENTION` | Optional, Slack only. `here` adds `@here` to high-priority pushes. Unset or empty, nobody is mentioned. |
| `AAC_BROKER_RELAY_URL` | Optional, must start with `wss://`. Default `wss://ap.lesspassword.dev`, the same relay `aac` uses. |

There are no built-in defaults for the page or a notifier: a missing or
malformed value stops the broker with an error naming the variable.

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

When ntfy is a notifier. The raw ntfy access token, one line (a trailing
newline is fine), 1-256 visible ASCII characters. Sent as
`Authorization: Bearer <token>`.

#### `slack_webhook_url`

When Slack is a notifier. The incoming webhook's URL, one line (a trailing
newline is fine), 1-2048 visible ASCII characters. It must start with
`https://`, and must not carry a user name, a password or a `#fragment`. The
host is not fixed. Expect the `hooks` subdomain of Slack's public domain
and a `/services/` path, for example `https://hooks.example.com/services/...`.
Anyone holding the URL can post to that channel, so it is a credential: it is
never an environment variable, and it is not logged, pushed or shown. Errors
about it say what is wrong without quoting it.

#### JSON notifier credentials (both binaries)

Use one file per selected destination in `CREDENTIALS_DIRECTORY`. Each example
is a complete one-line JSON object. Replace the example URLs with the provider's
actual HTTPS endpoints and replace all placeholders. Never put these settings
in the notifier list, the trust file or the environment.

| File | Example content |
|---|---|
| `gotify.json` | `{"url":"https://example.com/message","token":"<application-token>"}` |
| `pushover.json` | `{"url":"https://example.com/1/messages.json","token":"<application-token>","user":"<user-key>"}` |
| `matrix.json` | `{"url":"https://example.com","room":"!approvals:example.com","token":"<access-token>"}` |
| `signal.json` | `{"url":"https://example.com/v2/send","number":"<sender>","recipients":["<recipient>"],"token":"<bridge-token>"}` |
| `email.json` | `{"host":"mail.example.com","port":465,"username":"<login>","password":"<password>","from":"sender@example.com","to":"approver@example.com"}` |
| `webhook.json` | `{"url":"https://example.com/hooks/<secret>"}` |

Use a private regular file owned by the service user (mode `600`, no links),
1–4096 bytes of visible ASCII including an optional final LF or CRLF. You can
supply `webhook.json.sealed` instead of `webhook.json`, for example. Never
keep both. Invalid selected files, unknown fields, unknown notifiers,
duplicate names and empty list entries stop startup. Only the selected files
are read. Rotate by replacing the file, restarting every service that uses it
and revoking the old credential. See [Pushes](#pushes) for the transport,
routing and privacy requirements.

#### `audit_otlp_headers` (optional, both binaries)

Collector authorization for OTLP only, read at startup. One to eight distinct
`Name: value` lines, visible ASCII, LF separators, optional final LF, at most
4096 bytes total. For example `Authorization: Bearer <collector token>`.
No blank lines, CR, folded values, host or framing overrides. Give the service
user a private regular file (mode 0400 or 0600), or use
`audit_otlp_headers.sealed` and `seal_key`. Do not use it as a service credential.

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
permission is `approval`. For `run`, `always` is standing access: anyone
who holds that identity credential can take the named secret from any
machine, with no phone prompt unless `two_person` or `step_up` applies.
The file stores hashes and grants only. A field carrying the pairing
secret is rejected. For a decoy grant that always denies and alerts, see
[Canary grants and services](#canary-grants-and-services).

To require **two different people** for selected secrets, add a top-level
`"two_person": ["DEPLOY_KEY"]` beside `version` and `identities`. Use unique,
case-sensitive secret names that appear in at least one grant. The default is
an empty list. Restart the broker after editing the file. This applies across
all identities, including `always` grants, renamed variables and bundles:
one protected member requires two approvals for the whole request. `never`
and missing grants still deny. `boopie secrets` lists protected access as
`approval`. The broker uses the login gate's audience, not console vaults.
Protect console services separately if they use the same credential.

To require a [passkey](#passkey-step-up) instead of relying on login alone,
add `"step_up": ["DEPLOY_KEY"]` at the same level. The same name, bundle and
restart rules apply, including to `secret read`. The lists are independent:
if one member requires two people and another requires a passkey, **both**
voters must verify.

Only a grant with `"readable": true` lets the identity request that value
on stdout with `boopie secret read NAME`. The default is `false`. Both
`always` and `approval` require fresh approval for each read; `never` still
denies it. This flag does not change `run`, bundles or the permissions
shown by `boopie secrets`. **Before downgrading**, remove `readable` from
all grants, even where it is `false`. Older brokers reject the field and
will not start.

An identity may also have `bundles`: named sets of its granted secrets that
`boopie run --bundle NAME` asks for under one approval. A member is a secret
name, set as a variable of the same name, or `{"env": "VAR", "secret":
"NAME"}` to set it as `VAR`.

```json
{"version": 1, "identities": [{
  "name": "ci",
  "credential_hash": "<sha-256 of the pairing secret>",
  "grants": [
    {"secret": "NPM_TOKEN", "permission": "always"},
    {"secret": "DEPLOY_KEY", "permission": "approval", "readable": true}
  ],
  "bundles": [
    {"name": "deploy", "secrets": [{"env": "NPM_CONFIG_TOKEN", "secret": "NPM_TOKEN"}, "DEPLOY_KEY"]}
  ]
}]}
```

- A bundle's permission is the strictest of its members' grants: one
  `approval` member makes it `approval`, and one `never` member makes it
  `never`. An optional `permission` on the bundle can make it stricter still,
  never looser. `deploy` above needs approval.
- Every member must be a secret the identity has a grant for. A bundle names
  each variable once, and has 1 to 16 members. An identity has at most 16
  bundles. Bundle names are 1-64 of `A-Z a-z 0-9 . _ -` and start with a
  letter or digit.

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

In `CREDENTIALS_DIRECTORY`, one line. With the default settings, a broker with
identities needs this Bitwarden Secrets Manager access token. The broker
puts it in the environment of a
`bws` child and nowhere else: not in a grant file,
a push, a page, or the value returned to the client. `BWS_SERVER_URL` (`http`
or `https`, no user info, no trailing slash) selects the server.
`BOOPIE_BWS_BIN` overrides the `bws` binary.

#### Secret-store scopes

Existing grants need no change: `BOOPIE_BWS_PROJECT` is the default project
UUID for grants without a `scope`. To add projects, set `BOOPIE_BWS_PROJECTS`
on the broker to a comma-separated list of `alias=UUID` pairs without spaces:

```sh
BOOPIE_BWS_PROJECTS=build=11111111-1111-4111-8111-111111111111,publish=22222222-2222-4222-8222-222222222222
```

Use the aliases in `BOOPIE_IDENTITIES_FILE`. For example, replace the two
`grants` entries above with:

```json
[
  {"secret": "NPM_TOKEN", "scope": "build", "permission": "always"},
  {"secret": "DEPLOY_KEY", "scope": "publish", "permission": "approval"}
]
```

- The broker accepts up to 64 distinct, case-sensitive aliases (1–32 of
  `A-Z a-z 0-9 . _ -`, starting with a letter or digit). Invalid UUIDs,
  duplicate aliases, unknown scopes and unscoped grants without a default
  stop startup. Restart the broker after changes. If every grant names a
  scope, the broker needs no default. Console services still use only
  `BOOPIE_BWS_PROJECT` when configured with a `secret`.
- Each identity can grant a secret name only once. Different identities can
  bind that name to different scopes. Clients still request names, not scopes;
  the broker uses the authenticated identity's grant, including for bundles.
  The `deploy` bundle above still requires one approval for both members.
- Give `bws_token` read access only to the required projects. After authorization,
  each fetch lists just its selected project. There is no fallback to another
  project and no cache across requests. A missing or ambiguous key or a store
  error fails the whole release.

#### Choosing secret-store readers

Leave `BOOPIE_SECRET_STORES_FILE` unset to keep the Bitwarden setup above.
To use different readers, set it to the absolute path of a private JSON file
(up to 1 MiB) on the broker or console. Unset `BOOPIE_BWS_PROJECT`,
`BOOPIE_BWS_PROJECTS` and `BWS_SERVER_URL` first; the two configurations
cannot be combined. No `bws_token` is needed in file mode.

Keep only the readers you use. The optional `default` serves unscoped grants
and console services; `named` maps up to 64 aliases to readers. The broker
loads all configured readers when identities are enabled. The console loads
only `default`, and only when its trust config uses a `secret`. Missing scopes,
a missing required default, duplicate keys and unknown fields stop startup.
The client cannot select a reader or path. An authorized bundle can span
readers; one failed lookup refuses the entire release, without fallback.

```json
{
  "default": {
    "type": "bws", "project": "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37",
    "token_file": "store-token-default"
  },
  "named": {
    "build": {
      "type": "kv_v2", "origin": "https://example.com",
      "token_file": "store-token-build", "mount": "kv", "path": "apps/build"
    },
    "publish": {
      "type": "connect", "origin": "https://example.com",
      "token_file": "store-token-publish", "vault": "VAULT_ID",
      "fields": {"DEPLOY_KEY": {"item": "ITEM_ID", "field": "FIELD_ID"}}
    },
    "shared": {
      "type": "infisical", "origin": "https://example.com",
      "token_file": "store-token-shared", "project": "PROJECT_ID",
      "environment": "dev", "folder": "/apps"
    },
    "encrypted": {
      "type": "sops", "file": "/etc/boopie/secrets.enc.json",
      "age_key_file": "store-age-reader"
    },
    "local": {
      "type": "systemd", "credentials": {"API_KEY": "store-value-api"}
    }
  }
}
```

Use separate read-only credentials. `token_file`, `age_key_file` and mapped
credential names are **file names in `CREDENTIALS_DIRECTORY`**, never inline
values or paths. Use the prefixes `store-token-`, `store-age-` and
`store-value-` respectively, followed by a name (64 characters total at most).
The first two prefixes are reserved, not console `value_file` sources in file
mode. These files may be [sealed](#sealed-credential-files). Keep all files,
including the reader config and encrypted JSON, regular, single-link, owned by
the service user and mode 0600 or 0400. No symlinks, including in parent paths.
With the broker image's private tmpfs and a reader file configured, the
root entrypoint copies these three credential prefixes (including sealed
forms) from the read-only credentials mount. Mount the JSON config and
any encrypted data separately at their configured paths, readable by the
broker user. Recreate the container after changing the source credentials.

- `bws`: install `bws` (or set `BOOPIE_BWS_BIN`); allow only the specified
  project UUID. Optional `server_url` is an HTTPS origin in file mode.
- `kv_v2`: for OpenBao or Vault, allow read on just
  `<mount>/data/<path>`. Boopie sends `X-Vault-Token` to
  `GET /v1/<mount>/data/<path>` and looks up the exact key in `data.data`.
- `connect`: give a 1Password Connect bearer token access to the target vault.
  Map each name to IDs, not titles or labels. Boopie reads
  `GET /v1/vaults/<vault>/items/<item>` and checks the item, vault and unique field ID.
- `infisical`: use a machine identity access token restricted to the project,
  environment and folder. `GET /api/v4/secrets/<name>` requests a shared
  secret with imports and reference expansion disabled. The v4 response must
  confirm the scope, name and visible value. Use `/` for the root folder.
- `sops`: install SOPS with stdin decryption support (tested with 3.13.3) at
  `/usr/bin/sops`. Encrypt a flat JSON object of environment names to strings
  with native age recipients and default metadata. Give this reader only the
  corresponding age identity file. Boopie runs `sops decrypt --input-type json
  --output-type json` with the encrypted file on stdin, `SOPS_AGE_KEY` in the
  isolated child environment and no plaintext temporary file. Input and output
  are each limited to 1 MiB. Other key services and plugins are not supported.
- `systemd`: use `systemd-creds` to encrypt a value under its dedicated name,
  then `LoadCredentialEncrypted=store-value-api:/path/to/encrypted-credential`
  in the service unit. systemd decrypts at startup; Boopie reads the mapped
  file, not an arbitrary credential chosen by the client. A trailing newline
  is part of the value for `boopie run`.

For the three HTTP readers use `https://` origins with a trusted certificate,
optional port and no path, user info, query or fragment. No redirects or
ambient proxies. Use 1–64 letters, digits, dots, underscores or hyphens per
ID or path segment, starting with a letter or digit. Tokens are one line of
visible ASCII. Requests and SOPS have a 20-second deadline; HTTP bodies are
limited to 1 MiB. Failures never forward provider diagnostics.

Values are fetched after authorization, not cached across requests. Use
1–4096 bytes of UTF-8 without NUL; console injection additionally requires
visible ASCII after removing one final line ending. Rotate values at the
source (replace local files atomically). Restart after changing the config,
reader tokens or age keys, and after rotating any systemd-loaded credential.
Boopie does not renew provider tokens.

### Sealed credential files

Any credential file in `CREDENTIALS_DIRECTORY` can be kept sealed: encrypted
on disk, and opened in memory each time it is read. Put `<name>.sealed` in
place of `<name>`. That covers all broker files, and the console's
`value_file` names, notifier credentials and `bws_token`. Nothing else changes: the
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

**Rotate the unseal key.** If the console uses OAuth, disconnect each app
while the old key is loaded. The last disconnect removes `oauth.json`;
`reseal` cannot migrate this file. Keep the old key until that step is done.
Make a new key, reseal each credential file with the old key loaded, install
the new key and the new files together, then restart and reconnect the apps.
For example, with the old key loaded by systemd for one command:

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

For `oauth.json`, first check the public key ID in the startup error and
load the matching `seal_key` if available. If the key is lost, revoke the
old grants at the providers, stop the console, remove `oauth.json` from
`STATE_DIRECTORY`, then start with the new key and connect each app again.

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
first `::`. It denies at once and reports the refusal (see *Pushes*) when:

- the ID part isn't the item in `items.json`, or the request is `--domain`/search;
- the reason is missing or blank (control characters are removed; it's cut to
  200 characters);
- the request ID was seen in the last 24 hours (kept across restarts);
- the requester's fingerprint, or the PSK name its request decrypted under, is
  on the deny-list;
- the fingerprint proved a different PSK name before (see *Pairing*);
- 16 requests are already waiting.

Otherwise it pushes (priority high) and waits. Each request runs in its own task.
By default, without an [approval schedule](#approval-scheduling):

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
identity credential is different: `run --secret`, `secrets` and `secret read`
derive a stable client key from it, so one credential is one fingerprint and
one pairing row. The row is recorded, and it does not send a pairing push,
because that name is already configured. A later fingerprint under the same
identity name is recorded the same way, still without a push. The list keeps
the 256 most recently seen rows. A fingerprint that turns up under a
different PSK name is a sign that the relay, or another PSK holder, is posing as it:
that request is denied at once and the fingerprint's windows are closed. For a
requester PSK it is pushed (high) and audited with the old and new name. An
identity name is audited and not pushed. Its next request under the
new name is asked as usual.

On the broker's `GET /`, **Pairings** shows each retained fingerprint, its
latest proven PSK name, whether that name is configured as a secret identity
or a requester, and its deny-list status. First and last seen are UTC times
for the fingerprint, not the name. They include decrypted requests even if
access was denied. After eviction from the 256-row history, a returning
fingerprint starts a new row. Eviction does not lift a block.

**Revoke** blocks the fingerprint *and* the PSK name it proved. That also
blocks other devices sharing the name, closes matching approval windows and
denies waiting item requests. Delayed secret releases check both the original
fingerprint and identity, even if the pairing has since changed names.
**Allow again** on a pairing unblocks the fingerprint and the **currently
displayed PSK name** for all devices sharing it. It leaves a block on a former
name in place. Allowing just the PSK name leaves individually revoked
fingerprints blocked. Reload if the pairing changed since you opened the page. Blocks
survive restarts but don't erase a copied key: **rotate a compromised PSK
before allowing access again**.

Broker pairings and console machines are separate. A relay fingerprint does
not identify a console session issuer, even if their names match. To stop
machine-issued sessions, revoke the machine on the console too.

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
| `GET /healthz` | `relay connected: yes` or `no`, then `audit writable: yes` or `no`. The only route without `X-Approver-Email`. |
| `GET /` | Relay state, requests of the last hour, open windows, pairings, deny-list. |
| `GET /r/<id>` | One request: requester, fingerprint, item, reason, status, buttons. |
| `POST /r/<id>/approve` | `csrf`, `mode=once` or `mode=window` with `minutes`. |
| `POST /r/<id>/deny` | `csrf`. |
| `POST /windows/revoke` | `csrf`, `fp`, `item`. |
| `POST /deny-list/add`, `/deny-list/remove` | `csrf`, `fp`. Revoke or allow the fingerprint and its proven PSK name. The single-use form is bound to the approver, action and displayed pairing. |
| `POST /deny-list/remove-psk` | `csrf`, `psk`. Takes a PSK name alone off the deny-list. |

- Every route but `/healthz` needs exactly one non-empty `X-Approver-Email`.
  Both the phone page and admin console refuse repeated or comma-joined values.
- Only GET, HEAD and POST. Every POST needs `Origin:` equal to `AAC_BROKER_ORIGIN`
  exactly and `Sec-Fetch-Site: same-origin`, and a CSRF token issued with the page,
  bound to the request, fingerprint or PSK name it acts on and to the approver's
  email, and spent on first use. At most 2000 tokens are held; past that the
  oldest go first, a waiting request's tokens last, so a flood of page loads
  can't break a pending tap.
- Every response has `Content-Security-Policy` (with `frame-ancestors 'none'`, no
  scripts except the hash-pinned helper on passkey forms), `X-Frame-Options: DENY`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` (not `no-referrer`, which makes browsers send `Origin: null` on the page's own POSTs).

### Pushes

Except for [backup prompts](#approval-scheduling), each broker push goes to
every notifier in `AAC_BROKER_NOTIFIERS`. The usual prompt names
the requester, the item label and the reason, never a value. High priority
for new requests, reminders, denials made by the broker and new pairings;
default for approvals, releases under a window, expiries and page actions.

| Notifier | What is sent |
|---|---|
| `ntfy` | Plain text to `$AAC_BROKER_NTFY_URL/$AAC_BROKER_NTFY_TOPIC`, with `X-Click` and a `view` action to the request's page, and the priority as `X-Priority`. |
| `slack` | A Block Kit message to the webhook in `slack_webhook_url`: a header and body, with an **Open** button when there is a page link. High priority starts with 🚨. Only `AAC_BROKER_SLACK_MENTION=here` adds `@here` to high-priority broker pushes. |
| `gotify` | POST JSON to the message endpoint. Application token in `X-Gotify-Key`, priority 5 or 8, page link in the notification click action. |
| `pushover` | POST form to the messages endpoint. Application token and user key in separate fields, priority 0 or 1 (never emergency), page link in `url` when at most 512 bytes. |
| `matrix` | Homeserver base URL, room ID (not alias), and bearer token for a joined account. Sends plain `m.text` with empty `m.mentions` via the v3 room API. **Unencrypted rooms only**; see below. |
| `signal` | POST to an operator-managed `signal-cli-rest-api` HTTPS bridge at `/v2/send`. Require bearer authentication at the bridge or its reverse proxy. Register the sender there first. Use `+` and 2–15 digits for the sender and each fixed recipient. The bridge sees plaintext. |
| `email` | Authenticated SMTP with implicit, certificate-verified TLS (usually port 465). No STARTTLS or plaintext fallback. One bare sender and recipient address, fixed subject `Boopie notification`, plain-text body. The SMTP relay and subsequent mail systems can read it. |
| `webhook` | POST `application/json` to the exact secret URL. Fields: `title`, `body`, `priority` (`default` or `high`), and `click` only when a page link exists. A 2xx status means success. Response content is ignored. |

For example, set `AAC_BROKER_NOTIFIERS=ntfy,webhook` or
`BOOPIE_NOTIFIERS=email,signal` and provide each [credential file](#json-notifier-credentials-both-binaries).
The six JSON-configured destinations use plain text, limit titles to 240 and
bodies to 1024 UTF-8 bytes, and replace controls, direction overrides and
link/mention punctuation. Check full details on the page. Only the separate
HTTPS page link is intended to be actionable. Matrix, Signal and email append
this link and mark high priority with `[High]`. Webhook receivers must treat
the strings as untrusted plain text, not HTML, markup or commands. HTTP
transports require HTTPS and refuse redirects. URLs cannot include user info
or fragments.

Use a dedicated private **unencrypted** Matrix room. Before every send the
account must be able to read room state (up to 1 MiB). An encryption event,
missing creation event or failed check stops delivery. This check and the send
are not atomic: stop the notifier before changing the room's encryption. There
is no key management, decryption or fallback from an encrypted send.

Approval stays on the page behind the login gate. A Slack message has no
approve or deny button, because Slack would need a public endpoint to call
back. Leave interactivity off and use a private channel for approvers only.
Anyone with the webhook URL can post as the app. Sign in only at your own
origin. If the URL leaks, revoke it, generate a new one, replace the file and
restart each service that uses it.

Every destination receives metadata including reasons, names, labels,
page links and **console query strings**. Limit recipients to approvers;
consider provider retention, forwarding, previews and backups before enabling
one. Keep sensitive data out of reasons and queries. HTTP notifiers honor
`HTTPS_PROXY`; a CONNECT proxy sees the destination host and port, not the
path or message, unless it intercepts TLS.

Slack titles and bodies use `plain_text` with `&`, `<` and `>` escaped.
A reason like `<!channel>` or `<https://example.com|docs>` cannot add a
mention or link. Direction overrides and common invisible format characters
become `�`. The header is limited to 150 characters and the body to 2500.
Link previews are off. The notification fallback contains no requester text.

Sending never blocks a request or an approval. Each notifier has its own queue
of 32 pushes and one sender. Linkless high-priority alerts (including canaries
and emergency pauses) go first, then prompts and other high-priority page
links, then high-priority origin links, then default pushes. Within each
group the oldest goes first. A full queue drops the oldest lower-priority push, or the new push if
none ranks lower. Immediate denials, including unmatched request IDs, use the
audit throttle for all notifiers: at most one push per fingerprint and
refusal reason per minute. Every request still gets its own decision.

Each send times out after 10 s. A 429
(Slack rate-limits webhooks) pauses that sender for the server's
`Retry-After`, at most 30 s, then the push is tried once more. Failures are
logged by notifier name and status, such as
`push failed: slack answered 404 (no_service)`, never with the URL or a
token.

### Approval scheduling

By default approvals ring immediately, with no backup or daily summary.
Set `BOOPIE_APPROVAL_SCHEDULE` for console calls and connection requests,
or `AAC_BROKER_APPROVAL_SCHEDULE` for broker items, secret grants and stdout
reads. Each takes one JSON object at startup. All four fields are optional.
For example, with `email` as the primary notifier and `webhook` reserved for
the backup:

```json
{
  "quiet": {"start":"22:00", "end":"07:00", "action":"queue"},
  "auto_deny_seconds": 90,
  "backup": {"after_seconds":30, "notifier":"webhook", "approver":"backup"},
  "digest": "08:00"
}
```

- Times are `HH:MM` **UTC**, every day. Quiet hours include `start` but not
  `end`; the times must differ and may cross midnight.
  `deny` refuses a new approval immediately. `queue` holds it in the usual
  bounded pending slots, hidden and not actionable until the next nonquiet
  tick. Only requests close enough to the end of quiet hours will ring.
  A queued request that runs out of time expires silently. No queue survives
  a restart. Replay protection and audit still apply.
- `auto_deny_seconds` caps the **whole** wait, including queue time. Use a
  positive integer up to 180 for the console or 100 for the broker. Without
  the cap, connections have 300 seconds, console calls 180 and broker requests
  100. Expiry never grants access. Neither escalation nor a first vote buys
  extra time. An approved connection must also be redeemed before its deadline.
- `backup` sends one high-priority gated page link if still waiting after
  `after_seconds` from the first prompt (a positive integer below the effective
  wait). This replaces the broker item reminder. Set `approver` to the backup's
  existing login-gate identity. Boopie checks vault membership and skips a
  backup who already voted. It does not add a voter or change the quorum.
  Use one notifier **not** in the primary list. Configure its usual settings
  and [credential file](#pushes) for a private destination controlled by that
  approver. Check the destination yourself: Boopie cannot verify who receives
  a message. Both backup and deferred prompts omit request details.
- `digest` sends one default-priority summary to the primary notifiers of
  that process. It counts final approval decisions (approved, denied including
  cancellations, timed out), not votes, retries, releases or automatic access.
  Up to eight public labels have counts: unrestricted service names (1–40
  ASCII letters, digits, `_` or `-`) and the categories `connection` and `item`.
  Protected calls and secret grants contribute only to totals. No values,
  identities, commands, reasons, IDs or links. A changed trust config clears
  the label breakdown. Counts cover the time since startup or the last summary;
  restart loses counts and starts at the next scheduled time, without backfill.

Backup and digest require a primary notifier. Invalid settings or missing
selected credentials stop startup. Restart to change the schedule. The
scheduler checks about once per second. Quiet hours defer the digest and
backup, not decisions on already presented requests. Before each delivery
attempt, including a retry after a 429, each notifier drops a queued deferred
or backup prompt if the request is no longer live, the recipient is no longer
eligible or quiet hours have begun. A message already handed to the provider
cannot be recalled. Unrelated alerts (including canaries and pairing notices),
automatic permissions and open windows are not scheduled. A dropped push
never authorizes a request.

With `quiet` or `backup` configured, **any change to the console trust config
cancels all held calls** on reload, even if only an unrelated service changed.
The caller receives a denial and must retry under the new policy. A reload
with identical trust settings does not cancel held calls.

### State and audit log

In `$STATE_DIRECTORY`, each file mode 0600:

| File | Holds |
|---|---|
| `audit.log` | JSON lines, below |
| `audit.lock` | Exclusive writer lock for this directory (also used by the console) |
| `audit-ship-syslog.json`, `audit-ship-otlp.json` | Per-sink cursor (`seq` and `hash`), only for configured sinks |
| `kill-switch.binding` | Local installation and revision pin for a participating broker. The console owns the switch and commit files in `BOOPIE_CONTROL_DIRECTORY`. |
| `broker.lock` | Empty. An exclusive `flock` is held for the life of the process, so a second broker cannot use this directory. |
| `replay.json` | Request IDs of the last 24 h, with the time seen |
| `secret-nonces.json` | Recent nonces and identity hashes for secret requests |
| `deny-list.json` | Deny-listed fingerprints and PSK names, when and by whom |
| `pairings.json` | Paired fingerprints with their PSK name, first and last seen. The newest 256 rows are kept. |

A missing replay cache, deny-list or pairings file starts empty. Damage to
one of those stops the broker rather than, say, emptying the deny-list.

Each audit line has `ts` (UTC), `unix`, `seq`, `prev`, `event` and the event's fields: `start`,
`stop`, `relay_up`, `relay_down`, `pairing`, `request`, `approve`, `deny`,
`auto_release`, `release` (the SDK sent the item), `secret_list` (the SDK
sent a `boopie secrets` listing, which holds names only), `deny_sent`, `expire`,
`window_open`, `window_revoke`, `window_end`, `deny_list_add`,
`deny_list_remove`, `throttled`, `state_import`. Fingerprints are written as four 16-character
groups joined by `:`, so the log holds no 64-hex run. No credential value, PSK,
identity key, token or environment is ever logged, pushed or shown.

An approved reply is logged as `secret_list` only when both the query and
the sent credential ID identify a listing; all other approvals log a `release`.
For stdout reads, `secret_read` records the pending grant and its outcome
(approved, denied, expired or binding failed), with the identity, secret name
and decision maker. If the broker cannot audit the request or approval, it
does not fetch the value. After fetching, the broker rechecks revocation
and writes `secret_read_release_authorized` with the same `request_id`,
`grant_id` and `destination: stdout`. It must sync this record to local
storage before handing the value to the SDK. A write or sync failure denies
the read and consumes the approval.

Neither approval nor authorization proves delivery: a line can remain even
if the sync or send failed. Match `request_id` to the separate SDK `release`
or `deny_sent` event with `operation: secret_read` and `destination: stdout`.
A `release` confirms an SDK send, not a successful write to client stdout.

Listings (`secret_list`) and refusals (`deny` lines the broker writes without
anyone deciding, and `deny_sent`) are rate-limited per fingerprint and reason:
the first is written, then at most one `throttled` line a minute with `of`,
`why`, `count`, `first` and `last`. A count still owed when a flood stops is
written by the 15 s housekeeping. Past 64 such keys at once, events share
one key per reason.
Requests, decisions, releases, expiries, windows, pairings and deny-list changes
are never throttled.

The log rotates by size: `audit.log` and `audit.log.1` to `.10`, 16 MiB each,
176 MiB in all. At about 1.2 KB per approved request, 300 requests a day
fit for over a year. Refusal throttling does not cover a new `pairing` per
fingerprint or `request` and `expire` lines; a flood shortens retention.

### Audit verification and shipping

The broker and console each need their **own state directory**. Each writer
holds `audit.lock` and increments `seq` across rotation and restart. `prev`
is SHA-256 of the preceding line's exact bytes **excluding LF**, encoded
as unpadded base64url. The first `chain_start` has `seq` 1 and `why`:
`new` links to the hash of empty input, `upgrade` to the last parseable
legacy line, `unlinked` reports a lost chain and fails verification. Only
an `upgrade` can follow a legacy prefix. That prefix includes malformed
old lines in the `legacy` count; earlier history is not protected.

Recovery adds a missing final LF. After a chained record, the verifier
holds up to eight non-record lines. Only a correctly linked
`chain_resume` listing their exact SHA-256 digests in order (`torn`) can
account for them. An inserted fragment before an ordinary record fails.
The collector receives the resume record but never the fragments.

`chain_resume.why` distinguishes `torn_tail` on restart, `write_error` on
retry (including an empty `torn` list if nothing landed), and `foreign` for
unexpected appends. `failed` counts failed writes. If the file shrinks,
`shrunk` records the loss against the in-memory head and verification fails.
Excessive damage produces `chain_start` with `why: unlinked`.

```sh
aac-broker audit-verify [DIR|-]
boopie audit-verify [DIR|-]
```

With no argument these read `$STATE_DIRECTORY`, oldest retained file first.
`-` reads one stream of raw records from stdin. The check takes no lock,
never prints line contents, and reports files, line count, sequence range,
head hash and counts (`legacy`, `torn`, `failed`, `unvouched_tail`). Exit 0
means the chained records are internally consistent, 1 a break or no
verifiable chain, 2 usage or I/O error. A `foreign` resume or an unvouched
trailing fragment produces a warning on stderr, not a failure. Investigate
these warnings: trailing bytes are not part of the verified head. If a write
or rotation races a live check, repeat on a stable snapshot.

**An intact local chain does not authenticate the history.** The oldest
retained line is the trust root. Someone able to rewrite state can recompute
hashes, edit the last line or truncate the log. Compare the head and sequence
with an independently retained checkpoint or a protected collector export
ending at the same sequence. Separate streams by installation and binary;
extract the syslog MSG or OTLP `body.stringValue` without reformatting JSON,
remove only byte-identical retries, and check in order with `audit-verify -`.
Different records at one sequence can indicate a rewrite or a restored backup.

Shipping is off by default. Set either or both destinations using the
`AAC_BROKER_` or `BOOPIE_` prefix for the respective process:

| Suffix | Destination |
|---|---|
| `AUDIT_SYSLOG` | `unix:/absolute/path` for a trusted local datagram socket, or `tls://example.com:6514` for certificate-verified TLS. RFC 5424 messages, octet-counted over TLS. No UDP or cleartext TCP. |
| `AUDIT_SYSLOG_CA` | Optional PEM root certificate path, only for TLS syslog. |
| `AUDIT_OTLP_URL` | Full OTLP/HTTP JSON endpoint, e.g. `https://example.com/v1/logs`. HTTPS only, no redirects, userinfo, query or fragment. Use `audit_otlp_headers` for credentials, never the URL. |

Invalid settings stop startup. `start.sinks` lists kinds only. A collector
sees all local audit metadata, including requester and approver identities,
reasons, services, hosts and paths. Protect access and retention accordingly.
Shipping never gates approvals or releases; the local write still does where
required. If an append fails, `/healthz` reports `audit writable: no`.
Check disk space and permissions. The writer reopens and retries recovery
on the next write without a restart. A successful write restores `yes`;
changes are logged to stderr. This flag does not measure collector health.
Each sink tails the files in batches of up
to 100 records or 1 MiB of raw JSON. A new cursor starts at this process's
first record, not the existing backlog. Cursors are per kind, **not** per URL:
changing destinations can send pending records to the new collector.

On failure the worker records `sink_down` once per outage and retries with
1–60 s backoff. `sink_up` reports recovery and remaining lag. A mismatched
cursor produces `sink_cursor_reset` with `cursor_seq` and `why` (`missing`
or `hash mismatch`) and replay from the oldest retained record. `seq` always
identifies the event itself. If unsent records rotate away, `sink_gap` reports
the missing range. For a broken link inside the queue, the sink sends the
valid prefix, then records `sink_break` locally with `sink`, `after`, `why`
and up to eight `skipped` digests before sending the breaking record as-is.
Subsequent records continue to ship. Investigate any such event.
Retries can duplicate records. OTLP advances on successful acceptance;
syslog advances on transport write, not a storage acknowledgement. Check for
gaps at the collector as well. A long outage, an oversized record for a
collector, or a backup restore can leave gaps that local state cannot repair.

## Back up and restore

Run each command as the user that owns that service's `STATE_DIRECTORY`
(absolute path, mode 0700). Use separate directories and backups for the
broker and console. Neither command needs `CREDENTIALS_DIRECTORY`.

```text
aac-broker state export [--to FILE]
boopie state export [--to FILE]
aac-broker state import FILE [--dry-run] [--sha256 HEX]
boopie state import FILE [--dry-run] [--sha256 HEX]
```

For example, with the paths and service user supplied by the operator:

```sh
sudo -u "$service_user" STATE_DIRECTORY="$broker_state" aac-broker state export --to "$backup"
# Save the digest separately. Stop the broker before previewing or restoring.
sudo -u "$service_user" STATE_DIRECTORY="$broker_state" aac-broker state import "$backup" --sha256 "$digest" --dry-run
# Check the counts, then repeat without --dry-run and restart the broker.
```

**Export** writes version 1 JSON to a new 0600 file (never overwrites), or
stdout when redirected. Use `umask 077` for redirection. Stderr gives the
SHA-256 of the exact bytes. Export can run while serving: each file is atomic,
but stop the service first for a single point in time across files. Keep the
backup private and protect its integrity. It contains token and identity
hashes, fingerprints, PSK names, approver identities and policy metadata.
It does **not** copy secret values, tokens, keys, pending grants, audit logs,
locks, trust configuration or credential files. Back up configuration and
credentials separately. Labels and other free text are copied as written;
never put secrets in them.

**Import** needs the service stopped (`broker.lock` or `console.lock`), and
for the console, `BOOPIE_CONFIG` pointing to the current trust file. Use a
trusted backup owned by the service user, mode 0600, without links or `..`
in the path. Limits are 8 MiB for the broker and 2 MiB for the console.
`--sha256` compares against the digest you saved; a digest stored with an
untrusted file is not proof of origin. `--dry-run` validates the merge and
prints counts without changing state. For sessions, `imported_ended` counts
new history rows; `open_before` and `open_after` show that access is unchanged.

- Denials are combined. Current pairings win; the newest missing rows fill
  remaining slots up to 256. Recent replay IDs and nonces are merged for 24 h,
  retaining current entries first (16 nonces per identity). A combined replay
  set over 50,000 is refused. A backup cannot recover changes made after it.
- **Approval windows stay in memory.** They are neither exported nor imported.
  After a restart or restore, approve a new request to open a window.
- **OAuth connections are not in the console backup.** `oauth.json` is sealed
  to this host's key and is neither exported nor imported. After restoring
  to a new host, give consent again on the *OAuth apps* page.
- **Imported sessions are history only.** Existing sessions are unchanged.
  Missing sessions are always imported ended, even on a fresh host: an old
  backup cannot tell whether a token was revoked later. Create new sessions
  to issue fresh tokens after recovery. Invalid vaults, services, tools,
  duplicate hashes, more than 200 sessions or a merged `sessions.json` over
  1 MiB fail the import.

After validation, import records `state_import` in `audit.log` (planned counts,
export time and grouped digest) before writing state. The audit entry records
an attempt, not completion. Each file
is replaced atomically, not the whole directory. If a write fails, check the
reported files, fix the error and repeat the import before restarting.

## Client profiles

`status`, `services`, `check`, `secrets`, `run` and `exec` can read
`$HOME/.config/boopie/config.toml`. This optional file is separate from the
console's trust config (`BOOPIE_CONFIG`). Boopie never searches the working
folder. Boopie resolves symlinks in `HOME` but refuses links below it in the
config path. An unset, relative or inaccessible `HOME` means no config file.
With no profile selected, boopie uses the environment alone. An explicitly
selected profile must exist, even if the environment provides every setting.

```toml
default_profile = "local"

[profiles.local]
proxy_url = "http://127.0.0.1:10255"
session_file = "/run/boopie/local.session"

[profiles.tools]
proxy_url = "http://127.0.0.1:10256"
session_file = "/run/boopie/tools.session"
relay_url = "wss://example.com/"
identity_file = "/run/boopie/tools.identity"
```

```sh
boopie status
boopie --profile tools services
BOOPIE_PROFILE=tools boopie secrets --identity-file /run/boopie/alternate.identity
boopie run --profile tools -- my-tool --once
```

Keep **only URLs and file paths** in each profile, never a token. Use
`http://host:port` for the proxy and `wss://host[:port]` for the relay
(optional trailing slash). No user information, path, query or fragment.
Use absolute file paths without `..` or symlinks; `~` and variables are not
expanded in TOML. The config (at most 64 KiB), session and identity files
must be ordinary files owned by the reader, mode 0600 or 0400, with no other
links. When `config.toml` is present, its `boopie` directory must also be
owned by the reader and private (`chmod 700 ~/.config/boopie`). Malformed or
unsafe config, unknown keys and unknown selected profiles are errors.

- Put client options before or after the command name, before `--`.
  `--profile NAME` overrides `BOOPIE_PROFILE`, then `default_profile`.
  There is no implicit first profile. Names are 1–64 ASCII letters, digits,
  `.`, `_` or `-`, starting with a letter or digit.
- `BOOPIE_PROXY_URL` overrides `proxy_url`. The session comes from
  `BOOPIE_SESSION_FILE`, then `BOOPIE_SESSION`, then `session_file`. Changing
  the proxy URL requires an explicit session source in the environment:
  boopie won't forward the profile's token to another proxy. Conversely,
  if you set `BOOPIE_SESSION_FILE` or `BOOPIE_SESSION`, set `BOOPIE_PROXY_URL`
  too. Neither source can borrow a proxy URL from a profile. To switch to a
  profile's session, unset all three proxy and session variables first.
- `BOOPIE_RELAY_URL` overrides `relay_url`. `--identity-file PATH` overrides
  `BOOPIE_IDENTITY_FILE`, then `identity_file`. Only `secrets` and
  `run --secret` or `--bundle` open the identity file. These can use a
  relay-only profile without a proxy or session. For a relay mounted at a
  subpath, use `BOOPIE_RELAY_URL` rather than putting a path in the config.
- When reusing a session, `run` and `exec` pass the effective `BOOPIE_PROXY_URL`
  with the session and, unless `--no-inherit-env` is given, the selected `BOOPIE_PROFILE`.
  They don't pass credential file paths. This is not a sandbox: a command
  running as you can still open files you can read.

## Attach a coding agent

`boopie attach <claude|codex|generic> [--dry-run]` installs a short Boopie
skill and proxy settings for **individual tool calls**. It does not change
agent-wide settings, route model traffic, or install a system trust root.
Run it as the user who runs the agent. No profile, session or running
console is needed for installation.

```sh
export BOOPIE_PROXY_URL=http://127.0.0.1:10255
BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem boopie attach codex --dry-run
BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem boopie attach codex
```

| Target | Directory under `$HOME` |
|---|---|
| `claude` (Claude Code) | `.claude/skills/boopie/` |
| `codex` (Codex) | `.agents/skills/boopie/` |
| `generic` (manual use) | `.config/boopie/attach/` |

Each directory gets `SKILL.md` and `proxy.json` (mode 0600). The JSON pins
only `BOOPIE_PROXY_URL` (`http://host:port`, no credentials or path) and,
if supplied, the absolute path `BOOPIE_PROXY_CA_FILE` to the **public** PEM
bundle. Follow [Opt-in HTTPS interception](#opt-in-https-interception) to
obtain and protect that file. Without it, use only HTTP tools that know how
to authenticate to Boopie. Never copy a session or a live `HTTPS_PROXY`
URL into the settings. `attach` does not read either one.

Reload the agent's skills and ask it to use `boopie`. For `generic`, give
the agent the instructions in `SKILL.md` or follow them yourself. For
example, after installing `codex` above and obtaining a matching session:

```sh
export BOOPIE_SESSION_FILE=/run/boopie/session
boopie services
boopie check GET http://api.example.com/v1/items
# Only if permitted:
boopie exec --attached codex -- curl https://api.example.com/v1/items
```

Use `--attached generic` or `--attached claude` for those targets.
`exec --attached TARGET` requires the normal [client proxy and session
pair](#client-profiles), from the environment or a profile. The proxy must
match exactly: the attachment cannot redirect a session. A conflicting CA
path or HTTP proxy, or a nonempty `HTTPS_PROXY` or `ALL_PROXY` (including
lowercase forms), stops the command. Run it outside other proxy wrappers.
It removes `NO_PROXY` and `no_proxy` for the tool. With a saved CA, `exec`
rechecks the bundle and creates a fresh authenticated HTTPS adapter for
that command. A skill is guidance, not network isolation.

`--dry-run` checks inputs and destinations without creating anything and
reports only the target and action. Repeat installs leave identical files
alone and refuse conflicts. Use an absolute `HOME` without symlinks; the
path from there must be yours and not writable by others. New directories
are mode 0700; the destination directory must be private. To detach or
change settings, remove only the two installed files for that target,
then reinstall if desired. This does not end a session.

## Run a command

`boopie run` can open a session just for one command, reuse a session, or
fetch secrets without a proxy. Proxy requests still go through the console's
normal service, tool and approval checks. A proxy call does not give the
command the upstream credential. `--secret` and `--bundle` are separate:
they explicitly put approved values in the command's environment.

### A session for one command

Set up a [machine key and HTTPS issuer](#machine-sessions-and-agent-connect).
Unset `BOOPIE_SESSION_FILE` and `BOOPIE_SESSION` and use no profile session.
Set the trusted console proxy explicitly: an environment machine key cannot
borrow a profile's proxy destination.

```sh
BOOPIE_ISSUER_URL=https://example.com:8443 \
BOOPIE_MACHINE_KEY_FILE=/run/boopie/machine \
BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
  boopie run --services example-api,example-bot -- curl -fsS http://api.example.com/items
```

Give `--services` once, as comma-separated service names without spaces.
To allow omission, set `"run_services": ["example-api"]` alongside `services`
in the machine's vault in the trust JSON. Missing or empty defaults grant
nothing. Names in the default must be distinct services in that vault. The
console refuses the whole request if any selected service is outside the
machine's scope. No standing grants are created; `approval` still prompts.

When combined with `--secret` or `--bundle`, boopie checks local machine key,
issuer and CA settings and explicit targets before requesting secrets. Bundle
targets are checked when resolved. To avoid holding a session while waiting
for approval, issuance follows secret release. The issuer can still refuse
the session, for example if the machine lacks a requested service.

The parent holds the token in memory, not in a session file. It sets
`HTTP_PROXY` and `http_proxy` to a local proxy, **not** `BOOPIE_SESSION` or
`BOOPIE_PROXY_URL`. It removes inherited `NO_PROXY`, `ALL_PROXY` and
`HTTPS_PROXY` (including lowercase forms). For HTTPS, [opt in to interception](#opt-in-https-interception)
to set the HTTPS proxy and CA variables. HTTP clients must support proxy
Basic auth and absolute `http://` URLs. The adapter accepts one request per
connection, with a `Content-Length` for a body (up to 1 MiB). It rejects
chunking, `Authorization`, `X-Boopie-Session`, proxy control routes and reverse
routes. It only connects to the fixed console.

Before launch, INT, QUIT, TERM or HUP cancels the run. Once the command
starts, the terminal sends INT (Ctrl-C) and QUIT directly to the foreground
process group. Boopie does not repeat them. If the command handles an
interrupt and continues, its proxy and session stay available. Boopie
forwards TERM or HUP once and keeps serving for up to two seconds. It
returns the command's exit status if it exits during that time; otherwise
it kills the command and returns 128 plus the original signal number.

On exit or failed launch, boopie closes the listener and relays and asks
the issuer to end the session. It waits up to five seconds for confirmation
and warns on failure. A lost reply, network outage or uncatchable kill can leave
a session open. The console enforces **one hour or machine key expiry,
whichever comes first**, even if the command is still running. No renewal.
Ending cannot undo a call already authorized for forwarding.

**Trust boundary.** Generic `HTTP_PROXY` clients have no portable Unix socket
setting. The adapter listens on an ephemeral IPv4 loopback port and requires
a fresh random 256-bit password in the proxy URL. Anyone who can read that
URL can use the run's permissions while it listens. Keep it out of logs and
process listings. The child can share it; same-user processes may also read
files, environment or memory, including the parent's machine key. Use OS
isolation for untrusted code. This is not egress enforcement: clients can
ignore proxy settings. **Protect the console hop** with trusted local
transport or a secure tunnel; it carries the Bearer in cleartext even for
CONNECT. Issuer TLS does not protect that hop.

### Reuse a session

With a session file or inherited token, the command receives `BOOPIE_SESSION`
and `HTTP_PROXY` / `http_proxy` pointed at the console. The session is not ended
on exit. `--services` is refused in this mode, and an invalid session source
never triggers automatic issuance.

```sh
BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
BOOPIE_SESSION_FILE=/run/boopie/session \
  boopie run --no-inherit-env --shell /bin/sh -- '
    printf "Proxy-Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
      curl -q -fsS --proxy "$http_proxy" --proxy-header @- http://api.example.com/v1/items
  '
```

`BOOPIE_PROXY_URL` is `http://host:port` with no user, path, or query.
`BOOPIE_SESSION_FILE` is 64 lowercase hex characters, mode 0600, owned by the
reader. The session is placed in `BOOPIE_SESSION`. Proxy environment
variables alone do not authenticate a call; the example passes the header
on stdin. For HTTPS tools, see
[Opt-in HTTPS interception](#opt-in-https-interception). For Git SSH remotes
and `gh`, see [Git and gh through the proxy](#git-and-gh-through-the-proxy).

Instead of `BOOPIE_SESSION_FILE`, the token may be in `BOOPIE_SESSION`, the
variable `boopie run` sets on its command, so a nested `boopie run` or
`boopie exec` works. The file wins when both are set.

`boopie exec -- <command>` always requires an existing session and refuses
`--services`, `--secret` and `--bundle`. An agent limited to `exec` can use
the proxy and session token but cannot request secret values through it.

### Exit codes and secret requests

Once the command starts, `run` and `exec` exit with its code. A command
killed by a signal exits 128 plus the signal number. A command that does
not exist exits 127, and one that cannot be run exits 126. Before the command
starts, `boopie` exits 2 for a usage error or missing configuration, 5 when central
boopie refuses the session or secret request (no grant, `never`, a deny-listed identity,
or an approver who denies it or does not answer), and 1 for other errors.

```sh
BOOPIE_RELAY_URL=wss://relay.example/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --secret API_TOKEN -- my-tool --once
```

`--secret NAME` asks central boopie for that value, set as variable `NAME` on
the command. `--secret VAR=NAME` sets secret `NAME` as variable `VAR`
instead, for a tool that expects another name, such as
`--secret GH_TOKEN=GITHUB_TOKEN`. Each variable is set once; one secret may be
set as two variables. Give up to 16 `--secret` options. The client's only
credential is the identity pairing token. The client key is derived from that token, so each
run of the same credential presents the same fingerprint. It sends that, the
names, and a SHA-256 of the
command line (arguments joined by NUL) over the same relay as `aac run`.
Plain names use version 1 of the release request. A different variable name
or a bundle requires version 2, so an older broker refuses the request before
fetching anything. Upgrade central boopie first.

Central boopie compares the credential hash, applies the grants, and only
then fetches those names from the secret store. Several names are one
request: the strictest of their permissions decides it, so one `approval`
name puts the whole request behind one approval. `always` releases.
`approval` sends a push linking to `/g/{id}` and waits. `never`, or a name
with no grant, refuses the whole request and fetches nothing. The approval
page shows each variable and the secret it holds. The approval is bound to
that identity, those exact secrets and the variables they are set as, and
that command digest. It expires after 100 seconds and is single use. The
client writes the values only into the command's environment.

The grant page shows a **client-reported**, masked command, not a verified
command. Ordinary pushes include the summary; two-person pushes carry only
the link. For both `--secret` and `--bundle`, the client sends only
a summary alongside the digest. The broker masks it again before saving
the grant, including for older clients. Recognized programs, subcommands and
switches can appear, for example `cargo publish --dry-run`. Unknown programs
and the first ambiguous argument and everything after it are hidden. Shell
scripts appear as, for example, `sh -c [redacted]`. The preview is capped at
200 characters and marks truncation. Known absolute executable paths stay
distinct from bare names. Raw arguments may contain credentials, so even the
gated page does not receive them. Verify the expected command independently;
if the summary is insufficient, deny the request. The digest binds the
reported request but does not prove what the client will execute.

A pending grant needs its original, in-memory requester. When the secret
service starts, it removes old grant entries (`secret-grants/<id>.json`)
and interrupted writes (`secret-grants/.<id>.json.tmp`), including any
pre-upgrade command previews. If it cannot list or remove these files, it
refuses to start. Restarting does not reset replay protection.

A changed pending grant is discarded and its requester denied, even if the
edited command would look identical after masking. If cleanup fails while
running, the broker logs a rate-limited warning without file or request
details and retries on the next expiry sweep. Denied grants stay unusable
even while their files await removal.

The digest alone binds the full argument list. Anyone who can read the identity
credential can write a different client, report a misleading command and use
the returned values elsewhere. Keep the credential out of untrusted hands.

A value given with `--secret` can be leaked by the command: it is in that
process's environment. Prefer a short-lived, narrow secret. Prefer the proxy
path when the command should not hold the secret at all.

A stolen identity credential works from another machine, and only within
that identity's grants. `approval` still needs a phone approval.
`always` does not.

`HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`,
`no_proxy`, `BOOPIE_PROXY_CA_FILE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `BOOPIE_SESSION`, `BOOPIE_PROXY_URL`,
`BOOPIE_SESSION_FILE`, `BOOPIE_PROFILE`, `BOOPIE_RELAY_URL`,
`BOOPIE_IDENTITY_FILE` and `PATH` are reserved. The client refuses to set
these through `--secret` or a bundle. If a secret has one of these names,
map it to a different variable. Command-scoped sessions also reserve proxy
variables in any case (including `ALL_PROXY`), `BOOPIE_MACHINE_KEY_FILE`,
`BOOPIE_ISSUER_URL`, `BOOPIE_ISSUER_CA_FILE` and `BOOPIE_ISSUER_KEY_FILE`.

The command does not inherit `BWS_ACCESS_TOKEN`, `BOOPIE_BWS_TOKEN_FILE`,
`BOOPIE_IDENTITY_FILE`, `BOOPIE_IDENTITIES_FILE`, `BOOPIE_MACHINE_KEY_FILE`,
`BOOPIE_SECRET_STORES_FILE`, `SOPS_AGE_KEY`, `BOOPIE_SESSION_FILE` or
`AAC_TOKEN` from the parent. Explicit grants can still deliver secrets as
`BWS_ACCESS_TOKEN` or `AAC_TOKEN`.

There is no Postgres secret store. A released secret is fetched from the
secret store for that one request. See [Choosing secret-store readers](#choosing-secret-store-readers).

### Bundles

```sh
BOOPIE_RELAY_URL=wss://relay.example/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --bundle deploy -- ./deploy.sh --prod
```

`--bundle NAME` asks for a bundle from the identity's grants (see
`BOOPIE_IDENTITIES_FILE`). Central boopie looks up its members, so the client
names only the bundle. The bundle's permission is the strictest of its
members' and its own, and one approval covers the whole set. The approval
page shows the bundle name and each variable with the secret it holds. The
approval is bound to the bundle, its members, and the command digest, as
for `--secret`. Give one `--bundle`, and not with `--secret`. An `always`
bundle gives the credential holder standing access to every member.

### A clean environment, and a shell

- `--no-inherit-env` starts the command with only `PATH` and the variables
  boopie sets: `HTTP_PROXY` and `http_proxy` when proxied, `BOOPIE_PROXY_URL`
  and `BOOPIE_SESSION` only when reusing a session, the HTTPS proxy and
  bundle variables when enabled, Git and `gh` settings with `--git-host`, and the released secrets. Nothing else in
  boopie's environment reaches the command.
- `--shell SH` runs the one string after `--` as `SH -c STRING`, for pipes and
  redirections: `boopie run --shell /bin/sh --secret API_TOKEN -- 'my-tool
  --once | tee out.log'`. Without it, boopie runs the command's arguments
  directly, with no shell. The command digest is taken over what runs (`SH`,
  `-c`, and the string), so an approval for a shell command does not cover the
  same words run without that shell or through another one.
- Both work with `exec` too. Bare program and shell names are looked up on
  `PATH`, even with `--no-inherit-env`. Use absolute paths if that matters.

### Read one secret on stdout

```sh
boopie secret read DEPLOY_KEY
```

Set `BOOPIE_RELAY_URL` and `BOOPIE_IDENTITY_FILE` as for `run --secret`.
Use one secret name, not a mapping or bundle. Upgrade the broker first:
this is a separate relay request, with no fallback to a command release.
Without a readable grant, the broker refuses without a prompt or fetch.
Otherwise the push and the gated `/g/{id}` page warn that the value goes
to stdout. The page names the identity and secret. Approval is single use,
expires after 100 seconds and cannot open an approval window.

On success (exit 0), stdout contains only the exact value, with no added
newline or formatting. Exit 2 means bad usage or missing configuration,
5 a broker refusal (including denial or expiry), and 1 another error
(pairing, relay, reply or output). Errors go to stderr.

**Protect stdout.** Terminals, pipelines and job logs can capture the value.
`readable` gates this command, not what an authorized child can print or
what a custom client can do with a `run` release. Use the proxy instead
when the requester must not hold the secret.

### List what you may ask for

```sh
BOOPIE_RELAY_URL=wss://relay.example/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie secrets [-o FORMAT]
```

`boopie secrets` asks central boopie, over the relay, which secrets and
bundles this identity has grants for, with each one's permission (`always`
or `approval`). It never shows a value: central boopie answers from the
grants alone, fetches nothing from the secret store, and sends no push.
`never` grants, and bundles that are `never`, are left out because they
cannot be requested. The audit log records it as `secret_list`.

`-o` / `--output` is `json`, `table`, `tsv`, or `none`, as for the agent
commands: a table at a terminal, JSON when piped.

- JSON is an object: `secrets`, an array of `name` and `permission`; and
  `bundles`, an array of `name`, `permission`, and `secrets` (each `env` and
  `secret`).
- The table lists secrets, then bundles with one row per variable.
- TSV has the header `kind name permission variable secret`. A secret's line
  has `kind` `secret` and `-` in the last two columns. Each bundle variable
  has its own line, with `kind` `bundle`.

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | An error: the relay, the pairing, or a reply that cannot be read |
| 2 | A usage error, or `BOOPIE_RELAY_URL` or `BOOPIE_IDENTITY_FILE` is not set |
| 5 | Central boopie refused: an unknown or deny-listed identity |

## Management console

`boopie` is the second binary in this crate. An agent calls a service through
it. The proxy checks that the session may use that service, attaches the
credential (from a file, the secret store, OAuth, or a per-request issuer),
and forwards the request. The agent does not receive the injected credential,
and a copy the service echoes back is replaced before the agent reads the
response. A certificate service instead returns a public SSH user certificate.

The shape of the trust model follows [onecli](https://github.com/onecli/onecli)
(Apache-2.0): a vault of services, a session that picks services from one
vault, and permissions of always, needs approval, or never. Those three words
are the `Permission` type in `src/permission.rs`. The code is not
taken from that project. Three differences matter:

- **Fail closed.** Every service names a permission. A host that is not a
  service in the session's vault is not forwarded.
- **Session grants.** The admin page can grant a permission to one session,
  for a whole service or one tool. A grant is tied to that service definition.
  After a change it can only restrict access (see *Reload the trust config*).
  A block rule still denies. An approval rule still holds the request even
  when the grant says always. A grant of never still denies. An allow rule can skip the service's own approval, but
  not a grant of approval or never, and not a block or a spent rate limit.
- **No blind tunnel.** By default the agent sends `http://<service-host>/<path>`
  to the proxy, or calls `http://<proxy>/r/<service-host>/<path>` when its
  tool ignores proxy settings. boopie dials the configured service scheme,
  which may be `https`. Optional HTTPS interception terminates TLS at the
  proxy so it can still check every request.

### Canary grants and services

A canary is a decoy, not a credential. Choose a name that no legitimate
command uses. Add `canary` to a grant in `BOOPIE_IDENTITIES_FILE`:

```json
{"secret":"ARCHIVE_KEY", "permission":"approval", "canary":"alert"}
```

Or use `canary` **instead of** `credential` on a service in `BOOPIE_CONFIG`:

```json
{"name":"archive", "host":"<unused host>", "scheme":"https", "permission":"approval", "canary":"alert"}
```

- Omit `canary` for normal access. Agent listings show the configured names
  and permissions, not the canary flag. Listing, `boopie check` and policy
  tests do not trigger alerts. Agent checks evaluate the advertised policy,
  including rules and grants, without revealing a decoy through a forced
  denial. Operator config tests still show the actual denial.
- A fresh authenticated request for a decoy grant denies the **whole set**
  before approval or fetch. This includes stdout reads, bundles and `--secret VAR=NAME`:
  the secret name counts, not the variable. No store entry is needed for
  the decoy. Restart the broker after changing grants.
- On either proxy route, a call from an open session that includes the
  decoy service is denied before rules, grants or windows. It never goes
  upstream. Reloading the trust file rechecks the notifier and closes
  windows whose service definition changed.
- `alert` queues one high-priority push per attempt and records a `canary`
  audit event with the identity or session ID, the matched name, action and
  switch outcome. Keep names non-sensitive. Delivery is best effort; a
  notifier outage or audit failure never permits access. The console refuses
  canaries without a configured notifier.
- `kill` also requests a pause through the kill switch. It takes precedence
  over `alert` in a mixed request. Startup or reload rejects `kill` without
  a connected switch. Console canaries use the local switch by default.
  Broker canaries using `kill` require the shared control directory. For both
  processes to pause, configure the same private directory as described under
  [Emergency kill switch](#emergency-kill-switch). The trigger withdraws the
  running receipt immediately. The console completes cleanup and drains active
  sends on its next housekeeping pass (normally within 15 seconds). If the
  console was offline or cleanup failed, use `kill-switch on` to complete
  recovery before resuming. If activation fails, the triggering process
  blocks releases in memory. Broken storage may leave peers running and a
  restart can lose this local protection. Isolate the services, repair the
  storage and complete a durable pause before resuming.

### Trust model

`BOOPIE_CONFIG` is the path to a JSON file. There is no built-in path.
`examples/trust.json` is a complete example with a fake host. `boopie config
check` checks a trust file without starting boopie, and `boopie config test`
runs calls through its policy (see *Policy tests*).

A vault is a box of services. A service is one host, a scheme (`http` or
`https`), one credential (or a canary), and a permission. A service can
take its host, scheme, credential placement, and tools from a built-in
template (see *Service templates*). An optional `scrub_patterns` (default
`true`) says whether well-known token formats are replaced in the service's
responses (see *Response scrubbing*). Tools narrow
that by method and a path glob (`*` matches across slashes). If a service has
tools and none match, the configured permission is never, unless an allow
rule matches. A whole-service grant cannot open an unmatched path, even
with **Approve once**. A grant of `approval` still requires approval for
an unmatched path that an allow rule opens.

Rules apply to forward-proxy calls, reverse-proxy calls (`/r/`), and the
policy preview in `boopie check`. They do **not** govern secret releases
through `boopie run --secret` or `boopie secret read`. Identity grants
control those releases.

Rules can be written in three places. Each `rules` list can have at most
256 entries; a longer list stops startup. Each takes the same rule fields:
`name`, `methods` (omitted or `["*"]` for any), `path`, `action`, and, for a
rate limit, `max_requests` and `window_secs`. Optional `json_equals` and
`graphql_operation` conditions narrow a rule to matching request bodies.

| Where | The rule covers |
|---|---|
| `rules` at the top of the file | Every service in every vault |
| `rules` on a vault | Every service in that vault |
| `rules` on a service | That service |

`action` is `block`, `approval`, `rate_limit`, or `allow`. Only a service's
rules may use `allow`. A global or vault `allow` stops startup, so a rule
above a service can only make a call stricter. A name is used once among the
rules in one place. The same name in another place is a different rule, with
its own counter. Keep names non-sensitive: any agent a rule covers can
see its name in `check` or a refusal message (403 or 429).

Paths are case-sensitive. For example, `/admin/*` misses `/admin` and
`/Admin/users`. To block the whole lowercase subtree, use separate rules
for `/admin` and `/admin/*`, or use `/admin*` if blocking `/administrator`
is also intended. A `GET` rule does not cover `HEAD`. List both methods
explicitly or omit `methods` to cover every method.

```json
{
  "rules": [
    {"name": "deletes-need-approval", "methods": ["DELETE"], "path": "*", "action": "approval"}
  ],
  "vaults": [
    {
      "name": "agents",
      "rules": [
        {"name": "calls-per-hour", "path": "*", "action": "rate_limit", "max_requests": 1000, "window_secs": 3600}
      ],
      "services": []
    }
  ]
}
```

**Body conditions.** For example, with permission `approval` and no grants
or tools, these service rules let the specified create action through without
asking and block removal. The GraphQL rule still asks about a named
operation with a public flag even if a grant later changes to `always`:

```json
[
  {"name":"create", "methods":["POST"], "path":"/rpc", "action":"allow",
   "json_equals":{"pointer":"/action", "value":"issues.create"}},
  {"name":"no-removal", "methods":["POST"], "path":"/rpc", "action":"block",
   "json_equals":{"pointer":"/action", "value":"repo.delete"}},
  {"name":"review", "methods":["POST"], "path":"/graphql", "action":"approval",
   "graphql_operation":"CreateIssue",
   "json_equals":{"pointer":"/variables/public", "value":true}}
]
```

Method, normalized path and all supplied conditions must match. A non-match
leaves other rules and permissions in force: an `allow` condition alone is
**not** a restriction on an `always` grant. Only use these checks with an
upstream that interprets the fields the same way. Keep predicate values
non-sensitive; callers can observe the result of the comparison.

- `json_equals` uses a nonempty JSON Pointer starting with `/` (up to 256
  bytes and 32 segments; `~0` means `~`, `~1` means `/`, arrays start at 0).
  Compare a string of 1–1024 bytes, a boolean or an integer from −(2⁵³−1)
  to 2⁵³−1 exactly, without case folding or coercion. A missing field,
  different type, null, fraction or unsafe integer cannot satisfy `allow` and
  denies the request for a block, approval or rate rule. A different value of
  the same supported type is a non-match.
- `graphql_operation` compares a case-sensitive GraphQL name (1–128 ASCII
  letters, digits or underscores, not starting with a digit). Send a JSON
  object with `query` containing one named operation and optional fragments.
  Optional `operationName` must agree; `variables` may be an object or null.
  No other fields, batches, persisted requests or URL query strings. The
  document limit is 32 KiB, 4096 parser tokens and recursion limit 32.
  **The caller chooses the name.** A destructive mutation can be renamed.
  This checks syntax and the operation name, not the selected fields,
  schema or effects. Enforce those permissions upstream.

When any body rule covers the method and path, both proxy routes require
one `Content-Type: application/json` (optionally `charset=utf-8`) and no
`Content-Encoding` except a single `identity`. `Content-Transfer-Encoding`
is not accepted. The UTF-8 JSON limit is
256 KiB, 32 levels below the root and 8192 values including containers.
Duplicate keys include names differing only in ASCII case, at any depth.
Malformed, missing, duplicate-key, ambiguous or unsupported input denies
before approval, charging or credential lookup, even with a broader allow
or open window. `boopie check` has no request body and reports `deny` with
`body_unavailable` in this case. Calls without a candidate body rule keep
the normal proxy limits and need not be JSON.

The proxy forwards the original bytes. Inspection adds no body contents to
logs, prompts or history. Rechecks use only the answers for the original
rules; after a reload a new or changed body condition without an answer
fails closed. Retry the request against the new policy.

A call is checked in this order. The first step that decides wins:

1. The session is open, the vault has the host, and the session lists the service.
   A canary service always denies here.
2. Unavailable required body evidence or a block rule denies. A grant cannot override it.
3. A session grant of never denies.
4. A matching rate limit that is already spent denies, before anyone is asked.
   A window is 60, 3600, or 86400 seconds.
5. A `step_up` service holds every otherwise permitted call for passkey
   verification. A `two_person` service needs two approvals. These requirements
   combine. A session grant of approval also holds the request.
6. An approval rule holds it, even when a grant says always.
7. A matching service `allow` rule overrides the configured service or tool
   permission, **including `never`**. It cannot override a `never` grant or any
   earlier denial. Use a `block` rule for an unconditional prohibition.
8. Otherwise the effective permission decides: never denies, approval holds,
   always forwards.

Steps 2, 4, and 6 check the global rules first, then the vault's, then the
service's, and name the first rule that matches. A message names a global
rule as `global rule NAME` and a vault rule as `vault rule NAME`, for example
`blocked by global rule no-exports` or `rate limit reached for vault rule
calls-per-hour (1000 per hour)`. A service rule keeps its bare name.

A forwarded call counts against every rate limit that matches it, in every
place. Each rate rule has one counter, shared by every session it covers. A
global rule's counter spans every vault, so one vault can spend the entire
budget. Use a rule on each vault for separate budgets.

**Upgrade note:** Same-named rate rules on different services in one vault
used to share a counter. They now count separately, which can increase the
combined number of calls allowed. To preserve a shared cap, move the rule
to the vault and check that it should cover all services there.

The admin page lists the global rules, and each vault's rules above its
services.

#### Passkey step-up

Set `"step_up": true` on a console service (default `false`), or list secret
names in the broker's top-level `step_up` array (default empty). This requires
**Verify and approve once** even with an allow rule, `always` or a standing
approval. It never turns a denial into permission. Each vote requires a fresh
WebAuthn assertion with user presence and verification (for example a device
PIN or biometric). The login gate and any vault approver list still apply.
**Deny** needs no passkey. There is no window, Remember, operator socket or
login-only fallback. Protect every service or grant that exposes the value.

Set up trust **separately for each server** before marking requests. Use a
stable HTTPS origin with a DNS name. The relying party ID is the exact host
of `BOOPIE_ORIGIN` or `AAC_BROKER_ORIGIN`; the origin check includes the
port. Use a current phone browser with JavaScript, WebAuthn JSON support
(`parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON`)
and a user-verifying authenticator. Synced passkeys are supported: this is
proof of key use, not proof of a particular phone.

1. As the service user, create `passkeys/` mode 0700 under `STATE_DIRECTORY`
   and restart. This enables the gated `GET /passkeys` enrollment page on
   the console or a broker with secret grants. Without the directory or a
   trusted key, marked requests cannot be approved.
2. Have the approver sign in on the phone, open `/passkeys` and choose
   **Create passkey candidate**. `POST /passkeys` submits `csrf` and the
   registration response in `assertion`. The server verifies it and replaces
   `passkeys/candidate.json` (0600). **This does not grant trust.** Anyone
   signed in can replace that single candidate. Enroll one person at a time.
3. Stop the service. Verify the approver's identity independently, in person
   or through a separate authenticated channel. Compare the **entire** SHA-256
   of the exact candidate file with the fingerprint on their phone. Check its
   `owner` (lowercase gate identity) and `origin`. On any mismatch, discard
   it and start again. Never automatically promote the most recent file.
4. Add that verified JSON object to the array in `passkeys/trusted.json`
   (initially `[]`, mode 0600, service-owned, at most 256 KiB). Keep the
   record intact. Only one key per identity; repeated identities, handles,
   credential IDs or public keys are refused. Delete the candidate and
   restart. To revoke or recover a lost key, stop the service, remove its
   object and restart; use the same independent checks for a replacement.
   Trust changes require restart, not a console config reload. Protect this
   directory separately from state exports. It holds public credentials and
   `counter-<SHA256 of credential ID>` files for nonzero signature counters,
   not private keys. Do not share it between servers.

The gated `GET /approvals/{id}` and `GET /g/{id}` pages issue one-use
challenges for that waiting request, voter and CSRF token, valid for at most
90 seconds and never beyond the request. Reload to retry if verification is
cancelled or expires. `POST /approvals/{id}/approve` (once only) and
`POST /g/{id}/approve` submit `csrf` and the signed `assertion`; the ordinary
Origin, Fetch Metadata and size checks still apply. Do not log form bodies at
the login gate. Protected pushes leave request details on the gated page.

#### Vault approvers and two-person approval

In the trust config, set `approvers` on a vault to restrict who can see and
decide its approvals and change session grants, services or expiry. This
is not general admin isolation: the login gate still controls access to
session creation, session metadata and other console operations. Omit the
list to keep the existing audience. Set `two_person` on a service (default
`false`) to require a fresh pair of votes for **every** otherwise allowed
call, even with `always`, an allow rule, or a window. For example:

```json
{"vaults": [{
  "name": "restricted",
  "approvers": ["first@example.com", "second@example.com"],
  "services": [{
    "name": "publish", "host": "example.com", "scheme": "https",
    "credential": {"header": "authorization", "value_file": "publish.token"},
    "permission": "approval", "two_person": true
  }]
}]}
```

For both the console and the broker, configure the login gate to strip any
client-supplied `X-Approver-Email` and supply **one stable identity per
person**. Aliases or multiple accounts for one person defeat this rule. For
protected approvals use 1–254 visible ASCII characters, no spaces or commas;
`uid:` is reserved. Membership and distinctness ignore ASCII case. A vault
list must be nonempty, without duplicates, with at least two entries if any
service requires two. Without a list, any two distinct gate identities qualify.

Each person opens the same link. Only **Approve once** and **Deny** apply
to two-person requests. The first vote leaves the page at **1 of 2**; it
fetches nothing and does not extend the original deadline (by default 3 minutes
on the console, 100 seconds for broker secrets). One eligible denial ends the request.
Only the second distinct approval can release it. Block, never and rate limits
are checked again at release. Partial votes do not survive a restart, a
change to a session grant on that service, or removal of the service.
With [quiet hours or backup prompts](#approval-scheduling), a changed trust
config also cancels ordinary holds, including those on unchanged services.

Each vote must reach the local audit log before it counts: `approval_vote`
on the console or `secret_vote` on the broker, with `id`, `by`, `count` and
`required`. Broker denials use `secret_deny`.

The console syncs `approval_vote` with the requested `mode` for each voter.
At quorum it prepares any standing access, checks the deadline and session,
then writes and syncs `approve`. That event records the **decision**, not
its application. A failed vote or decision write cannot authorize a call,
open a window or grant access. The console rechecks liveness after the
write and after installing a provisional session file. The waiter must
still accept the result. Only then does the decision take effect. A
`window_open` or `grant` event with the approval ID reports standing access.

Expiry before the decision ends in `approval_timeout`. A failed Remember
preparation ends in `approval_cancelled` with reason `remember_save_failed`.
If a decision cannot be applied (for example, the final rename fails or the
request expires), `approval_cancelled` links the failure to the same ID.
Cancellation does not depend on a working log. Grant, service or policy
changes can also cancel pending approvals. Cancellation history shows only
status; after a membership change only people eligible under both lists can
see it. A mismatched, expired or superseded proof at release produces
`proxy_deny` with the approval ID and reason, not a second decision.

The last access check is just before the proxy hands the request to the
HTTP client, after it fetches and places the credential. If access was
withdrawn or the required credential or destination changed during that
work, the proxy returns 403 and audits `proxy_deny` with reason
`changed_before_send`. For a human-approved call this denial is unthrottled,
includes the approval ID and changes its history entry to cancelled. The
earlier `proxy_forward` records authorization, not delivery. The call
already consumed its rate slot; this check does not
count it again. Calls past this point are not cancelled.

An approval can also cover later calls. Both kinds below are offered only
when the call maps to one *target*: a service with no tools, or one tool of
a service (a call that several tools match, or none, can only be approved
once). And both stand in only for a permission that asks (steps 5 and 8).
An approval rule (step 6) asks every time, so a call it holds can only be
approved once.

- **Approve for N minutes** (1 to 120) opens a window keyed by session,
  service, and tool. While it is open, a call from that session to that
  target that would wait for approval is sent without asking. Block, never,
  and rate limits still apply. Each call sent under a window is audited as
  `proxy_forward` with `window_until`; no approval prompt is sent. Windows are listed on
  the overview and on the session page, and can be revoked there. They are
  held in memory and are not kept across a restart, as with the broker's.
  A window closes when it runs out, when the session ends or loses that
  service, when a grant on that service or tool changes, and when a reload
  removes or changes its service definition.
- **Approve and remember** adds a session grant of always for that target
  (the tool, or the whole service when it has no tools), as the *Grant* form
  on the session page would. It is audited as a `grant` line that names the
  approval, and it is kept with the session.

**Remember and recovery.** In `STATE_DIRECTORY`, the console stages a private
`sessions.tmp` and syncs it before the decision. It keeps the previous
`sessions.json` as `sessions.rollback` while installing and checking the new
file. After commit, other session writers wait until the console has removed
the rollback file, synced the directory and released the directory lock.
An abandoned temporary file is never loaded. State export and import refuse
provisional state; retry after the update.

If cleanup fails, **the grant already took effect**. The overview and
approval page warn that session writes are paused. The audit event
`remember_cleanup_failed` links the approval ID to `rollback_unlink_failed`
or `rollback_sync_failed`. Do not repeat the approval or delete the rollback
file. Check storage, restart the console, verify the grants and retry any
failed revocations. Until recovery, existing access continues but session
changes, including revocations, cannot be saved.

Startup restores `sessions.rollback` if present. If the unlink succeeded
but the directory sync failed, the file may be absent; in that case the
console keeps `sessions.json`. It must sync the directory before resuming
writes or it refuses to start. An interrupted cleanup may therefore lose a
just-approved grant, but never loads a provisional grant in place of a
remaining recovery file.

One session belongs to one vault and lists services from that vault. Creating
one requires at least one service. The token is 32 random bytes, shown once
as 64 hex characters, and only its SHA-256 is stored. For a session created
on the admin page, it is kept in memory for the creator for 5 minutes, and the create form redirects
to the page that shows it so a refresh does not create another session.
Ending a session is final. Moving the end time (1 to 2160 hours) reopens a
session that only expired, except for machine sessions. At most 200 sessions
are stored. Closed sessions are removed after 7 days, or earlier for machine
sessions as described below. A damaged or inconsistent `sessions.json` stops
startup. Changes to the trust config are handled separately: startup and
reload both remove obsolete services and revalidate grants before serving
(see *Reload the trust config*).

### Machine sessions and agent connect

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
issuance, not the later proxy hop: keep that hop protected too (see *Proxy*).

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
# Choose one:
BOOPIE_MACHINE_KEY_FILE=/run/boopie/machine boopie sessions create --service example-api --hours 2
boopie connect
```

Both commands replace `BOOPIE_SESSION_FILE` atomically (private 0600 file,
via a random `.boopie-*.tmp` in the same directory) only on receipt of a
valid token. A denial or error leaves the previous file in place. Check the
exit code before using it: 0 success, 1 transport/file error or rate limit,
2 usage, 5 refused or expired. A lost reply or local write failure can leave
an issued session on the console; end it on the admin page. `boopie run`,
`exec` and `status` still need `BOOPIE_PROXY_URL` to use the saved session.

**Machines.** On the admin page, open **Machines** (`GET /machines`). Give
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

**Connect.** Configure a console notifier (see *Admin page*). `boopie connect`
prints an eight-character comparison code on stderr. The push links to
`GET /connect/{id}` behind the login gate. **Deny unexpected requests or a
code mismatch.** If the code matches the requesting terminal, select services
from one vault and an end time (1–2160 hours from approval). The forms post
to `/connect/{id}/approve` or `/connect/{id}/deny`. All machine and connect
admin actions require the same origin checks and single-use, action-bound
CSRF tokens as session forms.

The issuer accepts JSON POSTs to `/sessions/create`, `/connect/start`,
`/connect/poll` and two routes for [command-scoped sessions](#a-session-for-one-command):

- `/sessions/run` takes `key` and `scope` (`{"services":["example-api"]}`
  or `"vault_default"`). Only the server sets the deadline.
- `/sessions/end` takes only `token`, never a session ID. It ends just the
  matching run, cancels pending approvals and closes its windows. Repeating
  the request for a retained, stopped run also returns 204. Neither route
  is served on the forwarding proxy.

Requests are limited to 16 KiB, 32 concurrent connections and 10 seconds each.
Per rolling minute, creations (including runs) allow 60 requests overall
and 30 per peer; polls allow 600 overall and 150 per peer. Each route group
counts invalid credentials separately with the same limits. Starts allow 4
overall and 2 per peer. Failed ends allow 120 overall and 60 per peer; valid
run cleanup is independent of these limits. On 429 or transient failure the
CLI retries the same end up to three times within its five-second deadline.
At most 16 connect requests (4 per peer) wait in memory for five minutes.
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

### Spend caps for model APIs

Metering is off unless a service has `spend` in the trust config. For example,
this vault gives each session 50,000 tokens or one currency unit, whichever
comes first. All sessions together may use 200,000 tokens on `model`:

```json
{
  "vaults": [{
    "name": "agents",
    "session_spend": {"tokens": 50000, "cost_micros": 1000000},
    "services": [{
      "name": "model", "host": "api.example.com", "scheme": "https",
      "credential": {"header": "authorization", "prefix": "Bearer ", "value_file": "model-key"},
      "permission": "approval",
      "spend": {
        "shared": {"tokens": 200000}, "reset": 0,
        "input_micros_per_million": 2000000,
        "output_micros_per_million": 8000000,
        "cache_read_micros_per_million": 200000,
        "cache_creation_micros_per_million": 4000000
      }
    }]
  }]
}
```

- `session_spend` is a lifetime budget across **metered services only** in
  this vault. All issuers use it. The New agent session form can lower either
  configured limit; blank uses the default. Adding defaults covers existing
  uncapped sessions from then on. Already assigned limits and totals stay
  with a session, even across expiry extensions and changes to defaults.
- `spend.shared` belongs to the vault and service name, not the session,
  key file or host. **Machine-issued sessions, including per-command runs,
  require a shared cap on each metered service they request.** A fresh session
  gets a fresh personal allowance; there is no per-machine ledger. Removing
  the shared cap while keeping metering denies those calls even for existing
  machine sessions. For non-machine sessions with only a session cap, use
  `"spend": {}` on each participating service. Use `tokens`,
  `cost_micros`, or both in a budget. Caps and prices are positive integers.
  Do not expose the same key through an unmetered service.
- One million micros is one currency unit. For **any** cost cap, set input
  and output prices on each applicable service, in micros per million tokens
  in the same currency. Here input costs 2 and output costs 8 per million.
  For separately reported cache reads or writes, also set the corresponding
  `cache_read_micros_per_million` or `cache_creation_micros_per_million`.
  Choose rates covering the most expensive model and cache lifetime allowed
  by policy. Boopie uses the prices in force at dispatch and sums exact
  fractions of a micro. It does not infer prices or include other fees.
  Restrict policy to trusted completion endpoints reporting accurate counts.

Forward, reverse and intercepted HTTPS use the same accounting. The upstream
must use HTTPS except on loopback. Use a file, secret store or OAuth
credential and a non-streaming `application/json` POST
object without a client query. Omit `stream` or set it to `false`. The
bounded JSON response must have a top-level `usage` object with nonnegative
integer `input_tokens` and `output_tokens`, or `prompt_tokens` and
`completion_tokens`. With the first pair, Boopie also adds any top-level
`cache_read_input_tokens` and `cache_creation_input_tokens` in `usage`.
For example, 1 input, 1 output and 98 cache reads count as 100 tokens.
Do not mix these separate counters with the prompt/completion format.
Nested cache breakdowns are already included in their parent counts and
are not added again. `total_tokens`, if present, must match the inclusive
sum. A nonzero separate cache count without its own price makes the cost
unknown, even for a session whose cost limit predates a config reload.
Token-only budgets still count all tokens without requiring prices.

The proxy's 1 MiB limit and the JSON inspection bounds
(32 levels, 8192 values, no duplicate keys) apply. Boopie accounts before
scrubbing the response, even if the client disconnects.

**The final call can overshoot.** Usage arrives after the upstream runs.
Boopie allows only one outstanding call per capped scope; competing calls
get 403, not a queue. Checks and approval prompts reserve nothing. At or
above a cap, Boopie ends the spending session, closes its windows and blocks
that shared service if its budget ran out. Other sessions keep unrelated
access. Each budget queues a best-effort notifier push at 80% and at the
cap (`spend_alert` in the audit log); crossing both at once sends only the
cap alert. Only identifiers, scope and reason are reported, never prompts,
responses or keys. Notification failures do not relax enforcement.

Reservations and totals live in `sessions.json`. **An error status does not
prove zero spend.** Boopie charges valid usage even on error responses.
Missing or ambiguous usage, including a 429 or 5xx without counts, returns
a generic 502 instead of the upstream response, ends the spending session
and blocks any shared budget for **all sessions** until operator recovery.
Even a wrong path returning 404 without counts can cause this: restrict
allowed paths and methods. Restart alone does not clear the block. Missing
prices block the affected cost budgets. Overflow, a truncated response or an
ambiguous transport failure also blocks affected spending. Cancellation
before send or a definite connection failure releases the reservation at
zero. Metered calls allow 180 seconds for the upstream request and response
(instead of 30), including up to 10 seconds to connect. A timeout can still
mean a billed completion with unknown usage. Set client deadlines accordingly.

A failed settlement write leaves the reservation in force. Fix storage and
restart to recover interrupted reservations; inspect upstream charges and
correct any missing prices before issuing replacement sessions or resetting
a shared budget. Import keeps local shared ledgers and blocks newly restored
ones because a snapshot may omit later charges. Older binaries cannot read
metered state.

To unblock an **unknown** shared budget without discarding recorded totals,
first reconcile against provider records. If you cannot account for missing
usage safely, leave it blocked. Otherwise increase `spend.recover` (an integer,
default `0`, for example to `1`) and reload, keeping limits and `reset` unchanged.
This acknowledges one incident; it cannot add missing charges, clear an
exhausted cap, release an in-flight reservation or reopen a stopped session.
Keep the new number in config. A later incident requires another increase.

To start a new shared budget or change its limits, wait for calls to finish,
**increase** `spend.reset` (default `0`) and reload the trust config. Do not
roll the number back. This clears only that shared budget, never reopens a
session, and, like other service definition changes, retires stale grants
and windows. Restarting, reloading unchanged settings, removing and adding
back a service or rotating its key does not reset the counters.

### Unusual activity alerts

Add `anomalies` to a vault in the trust config to get advisory pushes. Each
check is optional and off by default. The settings apply to every session in
that vault, but each session has its own history across all its services.

```json
{
  "anomalies": {
    "new_host": true,
    "requests_per_minute": 120,
    "off_hours_utc": {"start": 22, "end": 6}
  }
}
```

- `new_host`: alert on the first call to each configured host (including
  its non-default port), including the session's first destination.
- `requests_per_minute` (1–10000): alert when the rolling 60-second count
  **exceeds** the limit. Here call 121 triggers the alert. Further calls
  don't trigger another until the count falls back to 120 or below and
  at least 60 seconds have passed since that session's last spike alert.
- `off_hours_utc`: alert on the first call in each daily interval. Use two
  different whole UTC hours from 0 to 23. Start is inclusive and end is
  exclusive. This example covers 22:00 through just before 06:00, with no
  second alert at midnight.

Both proxy routes count a call once at the last access check, including
approved calls, window calls and sends that later fail upstream. Policy
checks, pending approvals, denials and credential failures don't count.
Alerts neither change access nor consume rate limits. History is in memory:
ending or expiring a session or restarting the console clears it. A successful
reload resets changed checks and forgets destinations removed from the vault.

Pushes go straight to a separate queue at default priority, behind approval
prompts. The proxy never waits for delivery. One worker handles up to 32
queued batches per console. Multiple detections on the same call share one
push, with separate audit entries in the summary. A full or closed
queue drops the incoming push batch, not the detection. Neither pushes nor
detection summaries include the session label, host, URL, request contents
or credentials.

Even without a notifier, the **next ordinary console audit record** can
carry a `proxy_anomalies` summary. It describes earlier activity, **not the
event or session on the enclosing line**. Each detection has its own Unix
time (seconds), public session ID, vault, service and reason (`new_host`,
`volume_spike` or `off_hours`). Only a volume spike includes the threshold.
For example, the extra field on a line could be:

```json
{
  "proxy_anomalies": {
    "detections": [{"unix": 1700000000, "session": "<public session id>",
      "vault": "agents", "service": "api", "reason": "volume_spike",
      "requests_per_minute": 120}],
    "omitted_detections": 0,
    "dropped_push_batches": 0
  }
}
```

The summary holds up to 12 detections and adds at most 4 KiB. Excess
detections count toward `omitted_detections`. If the summary would exceed
the line limit or force rotation, the ordinary record goes first without
it. Omitted details are counted, and both counts carry forward after a
skipped summary or failed write. `dropped_push_batches` counts local queue
or worker losses, not delivery failures. No standalone alert write occurs:
evidence can wait indefinitely on a quiet console. Shutdown discards queued
pushes and any pending evidence. Normal authorization audits still depend
on storage and can delay requests.

### Credentials

A service's `credential` says where the value comes from and where it goes on
the upstream request. Set exactly one source:

| Field | Source |
|---|---|
| `value_file` | A file in `CREDENTIALS_DIRECTORY`, read again on each request |
| `secret` | A secret name in the default [secret-store reader](#choosing-secret-store-readers), fetched again on each request |
| `oauth` | The name of an app in `oauth_apps`. An access token minted from the refresh token boopie holds (see *OAuth apps*) |
| `mint` | A scoped credential issued for one authorized request. The issuer fixes its placement; omit all placement fields (see *Per-request issuers*) |

For the first three sources, `placement` says where the value goes. It defaults to `header`, so a trust
file written before placements existed still loads. For `oauth`, only
`header` and `basic` are allowed. Redirects, pagination links and error
bodies often repeat request URLs, which could expose a token placed in the
query or path. OAuth also refuses proxy-controlled headers such as `host`
and `x-forwarded-host` that can end up in a redirect URL. These checks
apply after service templates are expanded.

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

Tools and rules match the client's normalized path, not the templated one.
The approval page and push use that path and the client's query, with any
client copy of the credential parameter already dropped. The push and audit
log redact opaque values as described under *Proxy*. The template and the
injected value are added only to the upstream request.

A value from the secret store is held to the credential file rules: one
trailing newline is dropped, and the rest must be 1 to 4096 bytes of visible
ASCII. It is fetched after the policy says to send the request (and after an
approval, when one is needed), used for that one request, and not cached.
Nothing is fetched at startup, so a secret that is missing from the store
shows up on its first request: the proxy answers 502 `credential unavailable`,
makes no upstream call, and writes a `credential_unavailable` audit line that
names the session, the service, and the source, not the value.

### Per-request issuers

Set `credential` to `{"mint": {...}}` on an HTTPS service. In the examples
below each object is the **whole credential**. The service `host` is the
only target. Use an operator-controlled API, not a public echo or arbitrary
forwarding route. Scope, lifetime and key references come from the trust
file, never the agent. A service template can still supply tools and host;
`mint` replaces its placement. Explicit placement or another source is an
error. `boopie config check` validates the binding without fetching anything.

`key` is exactly one `value_file` (including sealed storage) or `secret`
reference. Keep each bootstrap credential dedicated to its role; never grant
it through `run` or another service. Store values as one line of visible
ASCII, at most 4096 bytes. Files are checked on startup and reload and read
again per call. Store secrets are fetched only after authorization. Changing
the binding invalidates standing permissions as for other credential changes;
a pending approval or in-flight result cannot cross an issuer change.

**App installation** (for example, a GitHub App):

```json
{"mint":{"kind":"installation","key":{"value_file":"app-signing"},"app_id":1,"installation_id":2,"repository_ids":[3],"permissions":{"contents":"read"},"ttl_secs":3600}}
```

Use the API host as the service host. The key is standard base64 of a
PKCS#1 DER RSA private key (2048–4096 bits). Boopie signs a short RS256
assertion locally and posts it to `/app/installations/{installation_id}/access_tokens`
on that origin. Only the resulting bearer token goes on the service call.
Choose 1–20 distinct positive repository IDs and at least one `read` or
`write` permission (`contents`, `issues`, `pull_requests`, `checks`,
`statuses`, `actions`). The reply must report `selected`, the exact set of
repositories, matching permissions except for extra read-only `metadata`, and a
live expiry within an hour (subject to the timestamp check below). GitHub
fixes this lifetime; a shorter configured TTL is rejected, not simulated by
forgetting the token.

**Cloud session** (for example, AWS STS):

```json
{"mint":{"kind":"cloud","key":{"secret":"EXAMPLE_ROLE_KEY"},"issuer":"https://issuer.example.com","region":"example-1","service":"s3","role":"arn:aws:iam::000000000000:role/reader","actions":["s3:GetObject"],"resources":["arn:aws:s3:::example/item"],"ttl_secs":900}}
```

Use a bootstrap `access_key_id:secret_access_key` authorized only to assume
that role. `issuer` is the trusted regional HTTPS origin (no path, trailing
slash, credentials, query or fragment). Boopie signs `AssumeRole` with a
random session name, 900–3600 seconds and an inline allow policy of at most
2048 bytes. Use explicit actions and resource ARNs in the `aws` partition
with the same service prefix as the SigV4 signing name. No wildcards.
The issuer must enforce that policy; the reply identifies the assumed role
and session, not the effective permissions. Boopie checks both identities
and expiry, then signs the final method, URL, headers and payload with the
temporary keys. It does not send the secret key.

Send **unsigned** requests. Boopie replaces client `Authorization`. It returns
400 `bad_request` before key fetch or STS for `Date`, signing query parameters
(including escaped names), and every `X-Amz-*` header except `X-Amz-Target`.
This excludes copy, ACL, encryption and metadata headers, presigned URLs,
streaming signatures and clients that cannot disable their own signing.

**Provider clocks.** Only app installation and STS replies allow up to five
seconds of clock skew above the requested lifetime. An expiry at or before
Boopie's current time is always refused. Boopie never requests extra time:
the local dispatch deadline is the earlier of the reported expiry and the
configured TTL from receipt, with no grace period at dispatch.

**Database lease** (for example, a Vault-compatible dynamic role):

```json
{"mint":{"kind":"database","key":{"secret":"EXAMPLE_LEASE_TOKEN"},"issuer":"https://issuer.example.com","role":"reader","ttl_secs":120}}
```

Configure server-side user expiry and minimal privileges on the role first.
`ttl_secs` (1–3600) is an upper bound, **not** a request to shorten the
issuer's configured duration. No clock tolerance applies to leases. Give the
bootstrap token `read` on `database/creds/{role}` for `GET /v1/database/creds/{role}`
and `update` on `sys/leases/revoke` for best-effort cleanup at the trusted
HTTPS issuer origin. The reply must include a matching lease ID, a positive
duration within the cap,
and a fresh username and password (each 8–4096 non-space visible ASCII
characters, no colon in the username). Boopie uses the pair for Basic auth
to the HTTPS database API, not for raw SQL or a database tunnel. It attempts
`PUT /v1/sys/leases/revoke` after dispatch or a failed final authorization
check, with a two-second timeout. Expiry must work even if cleanup fails.

**SSH user certificate** (a dedicated local Boopie CA):

```json
{"mint":{"kind":"certificate","key":{"value_file":"ssh-ca"},"public_key":"ssh-ed25519 <base64-public-key>","principals":["reader"],"ttl_secs":300}}
```

Use a distinct Ed25519 CA. Its file holds the base64 body of an unencrypted
OpenSSH private key, without armor or line breaks. `public_key` is a different
Ed25519 public key without a comment. Configure 1–16 explicit principals
using service-name syntax, with validity of 1–3600 seconds. Synchronize the
clocks on Boopie and the SSH servers: validity begins at issuance, without
backdating, and ends at issuance plus the configured TTL. Trust that CA
only where those principals are appropriate. The service host is a routing
name: only `POST /certificate` with no query or body is accepted through
either proxy mode (`POST /r/<service-host>/certificate` on the reverse
route). Apply normal service rules, for example `permission: "approval"`.
No upstream call is made. The response is a public OpenSSH user certificate
with a random serial, no extensions and `Cache-Control: no-store`. The
holder needs the matching subject private key. Ending a session stops new
issuance, **not** use of an already delivered certificate before expiry.

**Limits and failures.** Denials, unanswered prompts and `check` mint
nothing. Concurrent calls issue independently; there is no token cache,
persistence, retry or fallback. All services and issuers share eight slots
per process. If all eight are occupied, even by one slow service, another
issuance immediately returns 503 `busy` (`credential issuers busy`) instead
of queuing. Each issuance has a 10-second deadline and a 128 KiB issuer
response limit. The HTTP client uses neither redirects nor ambient proxies.
Issuance failure returns 502
`credential_unavailable` without sending the service request. Even with
`scrub_patterns: false`, the response scrubber checks the issued components,
Basic encoding and SigV4 signature. Its normal echo limitations still apply.

### Service templates

A service can name a built-in `template` for a common API instead of writing
out its host, scheme, credential placement, and tools. The trust file still
names the credential source (`value_file`, `secret`, `oauth`, or `mint`) and the
`permission`. A template never supplies either.

```json
{"name": "code", "template": "github", "credential": {"secret": "EXAMPLE_CODE_TOKEN"}, "permission": "approval"}
{"name": "example-git", "template": "gitlab", "host": "git.example.com", "credential": {"secret": "EXAMPLE_GIT_TOKEN"}, "permission": "approval"}
```

A field the service sets wins over the template:

| The service sets | Result |
|---|---|
| `host`, `scheme` | Used instead of the template's, but the template's default host requires `https` on every port |
| Any placement field in `credential`: `placement`, `header`, `prefix`, `param`, `template`, or `user` | The whole placement is the service's, and none of it comes from the template. A `prefix` alone is missing its `header` and stops startup |
| `tools` | Replaces the template's list. `[]` means no tools, so the service `permission` decides every call |
| `rules` | Applied as usual. Templates have no rules |

The service `permission` is the most any **inherited** tool allows. With
`always`, the tools keep the permissions in the table below. With `approval`,
even reads need approval. With `never`, inherited tools deny by default. A
matching `allow` rule can override this or open a path with no matching tool.
Explicit `tools` keep their own permissions. Rules and session grants still
apply as described in *Trust model*.

Templates can change on upgrade. To keep a policy fixed across upgrades,
write the service out in full instead of using a template.

| `template` | Host | The upstream request gets | Tools |
|---|---|---|---|
| `anthropic` | `api.anthropic.com` | `x-api-key: value` | always: `models` (GET, HEAD `/v1/models*`), `messages` (POST `/v1/messages`), `count-tokens` (POST `/v1/messages/count_tokens`). approval: `batches` (GET, POST, DELETE `/v1/messages/batches*`) |
| `github` | `api.github.com` | `authorization: Bearer value` | always: `read` (GET, HEAD `*`). approval: `write` (POST, PUT, PATCH, DELETE `*`), which includes GraphQL queries |
| `gitlab` | `gitlab.com` | `private-token: value` | always: `read` (GET, HEAD `/api/v4/*`). approval: `write` (POST, PUT, PATCH, DELETE `/api/v4/*`), `graphql` (POST `/api/graphql`) |
| `home-assistant` | None: set `host` | `authorization: Bearer value`, a long-lived access token | always: `read` (GET `/api/*`). approval: `write` (POST, DELETE `/api/*`) |
| `openai` | `api.openai.com` | `authorization: Bearer value` | always: `models` (GET, HEAD `/v1/models*`), `responses` (POST `/v1/responses`), `chat` (POST `/v1/chat/completions`), `embeddings` (POST `/v1/embeddings`) |
| `proxmox` | None: set `host` | `authorization: PVEAPIToken=value`, where the value is `<user>@<realm>!<token id>=<secret>` | always: `read` (GET `/api2/json/*`). approval: `write` (POST, PUT, DELETE `/api2/json/*`) |
| `telegram` | `api.telegram.org` | `path_template` `/bot{value}` | always: `read` (GET, POST `/get*`). approval: `send` (POST `/send*`) |

All templates default to `https`. Setting `"scheme": "http"` for a template's
public host stops startup, even if you set that host explicitly. You can use
plain HTTP for a different host or a self-hosted API, but it sends the
credential unencrypted. Put any nonstandard port in `host` (`app.example.com:8443`).

A `template` that is not one of these names stops startup. The error lists
the known names and does not repeat the value. The templates are JSON files
in `src/console/config/templates/`, built into the binary. Each one is shaped
like a service in the trust file, without `name`, `permission`, `rules`, or a
credential source. The agent routes and `boopie services` do not say whether
a service came from a template.

### OAuth apps

Some services take an OAuth access token that lasts an hour or so. For
those, boopie keeps the refresh token itself and mints an access token when
a forward needs one, so no key is copied to the agent or by hand. The
operator brings their own OAuth app: register a client with the provider,
with `<BOOPIE_ORIGIN>/oauth/{name}/callback` as its exact redirect URI
(one per app). List the app under `oauth_apps` in the trust file and supply
`seal_key` in `CREDENTIALS_DIRECTORY` (see *Sealed credential files*).
A service then names the app as its credential source, using `header`
(as below) or `basic` placement:

```json
{
  "oauth_apps": [
    {
      "name": "example-mail",
      "api_hosts": ["mail.example.com"],
      "authorize_url": "https://auth.example.com/oauth2/authorize",
      "token_url": "https://auth.example.com/oauth2/token",
      "client_id": "boopie-example",
      "client_secret": {"secret": "EXAMPLE_MAIL_CLIENT_SECRET"},
      "scopes": ["mail.read", "mail.send"],
      "authorize_params": {"access_type": "offline", "prompt": "consent"}
    }
  ],
  "vaults": [{"name": "agents", "services": [{
    "name": "example-mail", "host": "mail.example.com", "scheme": "https",
    "credential": {"header": "authorization", "prefix": "Bearer ", "oauth": "example-mail"},
    "permission": "approval"
  }]}]
}
```

| Field | |
|---|---|
| `name` | 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. Services name the app by it |
| `api_hosts` | Required list of allowed service hosts, with optional ports, using the same rules as `host`. No wildcards. Choose only APIs you trust not to echo credential headers |
| `authorize_url`, `token_url` | HTTPS, no user, query or fragment. Only `token_url` allows HTTP to loopback |
| `issuer` | Optional HTTPS issuer identifier. When set, the callback must include an exactly matching `iss` (RFC 9207), including any trailing slash |
| `revocation_url` | Optional HTTPS endpoint for revoking refresh tokens (RFC 7009). No user, query or fragment. This endpoint receives the refresh token and the same client authentication as `token_url` |
| `client_id` | 1-256 visible ASCII characters, no spaces |
| `client_secret` | Optional. `{"value_file": "<file>"}` in `CREDENTIALS_DIRECTORY`, or `{"secret": "<name>"}` in the secret store, read again for each token request. Without one, the app is a public client and sends `client_id` in the form body |
| `client_auth` | `basic` (the default): `Authorization: Basic` of the form-encoded id and secret. `post`: both in the form body. Only with a `client_secret` |
| `scopes` | Optional, up to 32, sent space-separated |
| `authorize_params` | Optional, up to 16 extra parameters for the consent link, for example to ask for offline access. boopie sets `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, and `code_challenge_method` itself, so they are refused here |

An OAuth-backed service must use `scheme: "https"`. The only exception
is `http` to loopback (`localhost`, an IPv4 loopback address or `[::1]`,
optionally with a port). Static credentials retain their own rules.

Startup fails for an unknown app, a service host outside its `api_hosts`,
a missing `client_secret` file, or any configured app without `seal_key`,
even a public client. Never put credentials in `authorize_params`: these
parameters go in the browser link.

**Consent.** The admin page's **OAuth apps** lists each app, the redirect
URI to register, the services that use the app, and whether it is
connected. **Connect** makes a consent link that works once, for 10 minutes,
for the approver who pressed it. It carries a random `state` bound to that
approver and app, and a PKCE (`S256`) challenge whose verifier never leaves
boopie. The page links to the provider instead of redirecting, because the
page's `form-action 'self'` would block a redirect to another origin. The
provider sends the browser back to `/oauth/{name}/callback`, behind the
same login gate. Keep callback query strings out of access logs at the gate.
The gate's session must survive a top-level navigation from the provider:
a `SameSite=Lax` cookie or basic auth does. The callback checks the app,
approver and any required issuer before exchanging the code. A provider
that sends no refresh token is refused and nothing is stored.
Some providers issue one only when asked for offline
access, which `authorize_params` is for. **Connect again** replaces the
stored token. If the provider grants additional scopes, the page warns
without displaying the unexpected names. Check the grant at the provider.

**Disconnect** forgets both tokens locally first. If `revocation_url` is
set, boopie also asks the provider to revoke the refresh token. Failure
does not restore the local connection. Verify revocation at the provider,
especially if the endpoint was not set or the request failed.

| Route | |
|---|---|
| `GET /oauth` | The apps, their state, and their forms |
| `POST /oauth/{name}/connect` | `csrf`. A page with the consent link |
| `GET /oauth/{name}/callback` | `state`, `code` or `error`, and `iss` if supported. Success redirects with `303` to `/oauth`. `HEAD` returns 405 without spending the state |
| `POST /oauth/{name}/disconnect` | `csrf`. A `303` to `/oauth` |

**Storage.** The console holds an exclusive lock on `console.lock` in
`STATE_DIRECTORY` for its lifetime. A second console cannot use that state
directory. Do not remove the lock file while the console runs.

`oauth.json` (mode 0600) holds all refresh tokens and connection metadata
in one authenticated ciphertext. HKDF-SHA256 derives a dedicated key from
`seal_key`; ChaCha20-Poly1305 uses a fresh random nonce per write and
authenticates the file name, version and `key_id` (the public key ID).
A damaged file, a wrong key, a symlink or loose permissions stop startup.
Protect backups separately from the key: encryption does not prevent
restoring an older valid file.

A rotated refresh token replaces the stored one. At startup the console
drops grants for removed apps and for any changed `issuer`, `token_url` or
`client_id`. Keep the old key available for this check even if you remove
all apps. The last disconnect removes the file. Before replacing `seal_key`,
disconnect the apps, then reconnect with the new key in place.

If saving a rotated refresh token fails, the console keeps using the new
token in memory and marks the app **not saved**. It sends one high-priority
push per affected app, then retries the local write during housekeeping
and on each OAuth access, including cache hits. Allowed requests continue.
Fix storage before restarting: the old token on disk may no longer work.
A successful write saves all pending rotations and clears their warnings.

**Access tokens.** The access token returned at consent is kept in memory
only. Subsequent tokens are minted on demand, after the policy (and any
approval) allows a forward. Each is used until a minute before expiry (or
until half its lifetime, when that is sooner); the next forward refreshes it
first. A token whose lifetime the provider does not give is kept 5 minutes,
and none is kept longer than 24 hours. Forwards for one app wait for a
single refresh rather than each starting one. The token endpoint has 15
seconds to answer, and at most 64 KiB of its answer is read. The token type
must be `bearer`, or absent, and the token 1 to 8192 visible ASCII
characters with no spaces. After a restart the refresh token is still there,
and the first forward mints a new access token.

Without a token the proxy answers 502 `credential_unavailable` and sends
nothing upstream, as for any other credential:

- The app is not connected.
- The token endpoint did not answer, or failed. boopie keeps the refresh
  token and waits 10 seconds before it asks again.
- The provider refused the refresh token (`invalid_grant`). boopie drops it,
  the OAuth apps page says so, and a high-priority push links to that page.
  Connect again.

An upstream 401 evicts only the access token used for that call. boopie
returns the 401 without replaying the request. The next allowed call
refreshes. A late 401 cannot evict a newer token.

**Notifications.** With a notifier configured, connecting, disconnecting
and dropping a grant at startup send a high-priority push naming the app
and approver. Startup drops name the original approver.

**Audit.** Every use of a refresh token is audited: the code exchange that
issues one, and each refresh. No token, code, verifier, or client secret is
written to the audit log, a push, a page, or an error.

| Event | When | Fields |
|---|---|---|
| `oauth_consent_start` | An approver made a consent link | `app`, `by` |
| `oauth_connect` | The provider sent the approver back | `app`, `by`, `outcome` (`connected`, `refused`, or `failed`), then `scope` (known names only), `extra_scopes`, `iss_sha256` (fingerprint of the supplied issuer, even if not pinned), and `replaced` when connected, or `error` |
| `oauth_refresh` | A refresh was attempted | `app`, `session` (ID only), `outcome` (`ok`, `refused`, or `failed`), then `rotated`, `expires_in`, `extra_scopes` (null if no scope returned), and `saved` when ok, or `error` |
| `oauth_save` | A rotated token could not be saved, or the warning cleared | `app`, `outcome` (`unsaved`, `saved`, or `removed`); only on a state change |
| `oauth_disconnect` | A stored token was dropped | `app`, `by` (empty when boopie dropped it), `reason`, `had_token` |
| `oauth_revoke` | A remote revocation was attempted | `app`, `by`, `outcome` (`ok` or `failed`) |

`error` is a recognized OAuth error code (`invalid_grant`,
`access_denied`, and so on), `unknown` for any other provider text,
or one of boopie's own: `no_answer`, `server_error`, `refused`, `not_json`,
`too_large`, `no_access_token`, `bad_token`, `not_bearer`, `no_code`,
`no_refresh_token`, `no_client_secret`, `issuer_mismatch`, `client_secret_unavailable`, or
`cannot_save`.

### Proxy

`BOOPIE_PROXY_BIND` must be a specific `ip:port`. `0.0.0.0` and `::` are
refused, and there is no default address. The listener is plain TCP, even
for the initial `CONNECT`. Bind it to loopback, or to a WireGuard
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
The client's `Accept-Encoding` is replaced with `identity`, so the response
can be checked (see *Response scrubbing*). Redirects are not followed.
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
from the service's own 403 or 502. The 200 answers of the agent routes below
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
| 502 | `upstream_error` | The upstream failed, its body passed 1 MiB, or it sent a compressed body that boopie cannot check. The body does not include the upstream URL or the value |
| 503 | `busy` | Approval capacity reached (4 per session, 16 total; disconnected waits still count until their deadline), 64 requests in flight, or all eight issuer slots occupied |

### Opt-in HTTPS interception

Off by default. For tools that use an HTTPS URL and support an HTTP proxy:

1. Set `"intercept_https": true` at the top level of the console trust JSON,
   alongside `vaults`, and restart the console. Changing this switch on reload
   is refused. The first enabled start creates `proxy-ca.key` (private PKCS#8
   DER) and `proxy-ca.pem` (public certificate) in the console's private
   `STATE_DIRECTORY`, both mode 0600. Missing half a pair, mismatched keys
   and unsafe files stop startup. `boopie state export` includes neither.
2. Copy **only `proxy-ca.pem`** to the client over an authenticated channel.
   Protect the copy against replacement. Do not give the agent access to the
   console state directory, install this CA system-wide, or add it to the
   console's upstream trust store.
3. Set `BOOPIE_PROXY_CA_FILE` to the absolute path of that public PEM bundle
   (at most 2 MiB). For example:

   ```sh
   BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
   BOOPIE_SESSION_FILE=/run/boopie/session \
   BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem \
     boopie exec -- curl https://api.example.com/v1/items
   ```

`run` and `exec` set `HTTPS_PROXY` and `https_proxy` to an authenticated
loopback adapter that exits with the command. Ordinary clients send Basic
proxy auth from the URL. The password is random per command, **not** the
session token. Keep the URL private. Only the loopback adapter accepts
HTTP/1.0 `CONNECT` without `Host` (as sent by older Python clients). If
present, `Host` must match; HTTP/1.1 always requires it. Malformed requests
get 400 and missing or invalid credentials get 407. The adapter connects
only to `BOOPIE_PROXY_URL`, sending a fresh HTTP/1.1 `CONNECT` with a matching
`Host` and `Proxy-Authorization: Bearer <session>`. Only commands reusing a
session have `BOOPIE_SESSION` for the existing HTTP flow. **Protect the console hop**:
the bearer travels before TLS starts.

A secrets-only `run` with neither proxy nor session ignores
`BOOPIE_PROXY_CA_FILE` and leaves environment inheritance unchanged. With a
proxy and session, a configured but unreadable or invalid bundle prevents
the command from starting; there is no direct fallback.

With interception enabled, both commands remove `NO_PROXY` and `no_proxy`
and set `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and `CURL_CA_BUNDLE` to the
bundle, even with `--no-inherit-env`. Some tools replace their default roots;
others add to them. Clients that ignore these variables or pin certificates
may not work. These settings are not network isolation.

The console accepts only a bodyless HTTP/1.1 `CONNECT <dns-name>:443` with
matching `Host` and one Bearer proxy header. The live session must include an
unambiguous HTTPS service in its vault (host with or without `:443`). No IP
literals, other ports or passthrough. The TLS handshake has 10 seconds; SNI
and the single inner `Host` must match. boopie reads one HTTP/1.1 request
with an origin-form path. It rejects session overrides, nested CONNECT and
proxy routes. Normal path checks, rules, limits, approvals, credential
injection and response scrubbing apply. A trust reload before evaluation or
while awaiting approval requires a new connection. boopie makes a separate,
certificate-verified TLS connection to the configured upstream.

**CA compromise.** The proxy caches up to 64 single-host, one-day leaf
certificates and their keys in memory only. The installation CA is not
name-constrained: the service list changes on reload, embedding it would
expose other vaults' hosts, and clients differ in how they enforce constraints
on trust anchors. Exact host checks protect the running proxy, not a stolen
key. With the CA key and a position on the network, an attacker could
impersonate **any site** to a client trusting that CA. To rotate, remove
trust in the old CA from clients, stop the console, remove both CA files,
restart and distribute the new public certificate. After a compromise,
revoke exposed sessions and rotate affected credentials too.

### Git and gh through the proxy

Add `--git-host HOST` to `run` or `exec` to use Git SSH remotes over HTTPS
and run `gh` without giving it an API token. First set up interception as
above, including the proxy URL, session and public `BOOPIE_PROXY_CA_FILE`.
Before requesting secrets, boopie checks the proxy and session settings,
public CA bundle, inherited Git settings and local Git helper installation.
The console checks the session and service grant on each connection.

Grant the session the HTTPS services it needs. For Git, use the repository
host and the credential placement its smart HTTP endpoint expects, for
example `{"placement":"basic","user":"git","secret":"EXAMPLE_GIT_TOKEN"}`.
For `gh`, configure the API host separately, for example with the `github`
service template. Use an `Authorization` credential so the proxy drops the
client's placeholder and sends the real credential only after policy permits
the request. `HOST` selects the rewrite, **not** the API endpoint. It does
not grant either service. Use narrow credentials and rules: even a fetch
can POST to `git-upload-pack`, and a push uses `git-receive-pack`.

```sh
boopie exec --git-host example.com -- git ls-remote git@example.com:org/repo.git
boopie run --git-host example.com --no-inherit-env -- gh api user
```

**`gh` API calls and Git operations differ.** Commands such as `gh api user`
use the API directly. Commands such as `gh repo clone` or `gh pr checkout`
that supply Git with their own credential helpers are unsupported. Boopie
refuses extra helpers before Git connects, even if `gh` supplied them. Use
Git directly instead, for example:

```sh
boopie exec --git-host example.com -- git clone git@example.com:org/repo.git
```

- Give one lowercase DNS name, without a scheme, port or wildcard. Git 2.31+
  reads `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`.
  Two `url.https://HOST/.insteadOf` entries rewrite `git@HOST:` and
  `ssh://git@HOST/` only. No config file or saved remote is edited. Other
  SSH forms (including explicit ports) and other hosts are **not** rewritten.
  `GIT_ALLOW_PROTOCOL=https` blocks Git transports other than HTTPS in this
  mode, including SSH and local file transfers.
- The child skips system and global Git config (`GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL=/dev/null`), resets credential helpers and extra HTTP
  headers, disables prompting (`GIT_TERMINAL_PROMPT=0`, empty `GIT_ASKPASS`)
  and verifies TLS with `GIT_SSL_CAINFO` set to the public bundle. Inherited
  `GIT_CONFIG` or `GIT_CONFIG_*` settings cause an error; unset them or use
  `--no-inherit-env`. `GIT_SSL_NO_VERIFY`, `GIT_TRACE*`, `GIT_CURL_VERBOSE`
  and `GH_DEBUG` are removed. Don't enable tracing or print the proxy URL.
  **Nested runs:** use `--no-inherit-env` on the inner `--git-host` command;
  boopie won't trust even an outer run's Git config. The inner client still
  needs `BOOPIE_PROXY_CA_FILE`; supply it again if the outer run was clean.
- Skipping global Git config also skips commit identity and `safe.directory`
  exceptions. Use a correctly owned checkout, not disabled ownership checks.
  For commits, configure repository-local identity or provide `GIT_AUTHOR_NAME`,
  `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME` and `GIT_COMMITTER_EMAIL` in an
  inherited environment.
- `GH_TOKEN=boopie-placeholder` is fixed public text, not a credential.
  `GH_PROMPT_DISABLED=1` disables prompts. `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`
  and `GITHUB_ENTERPRISE_TOKEN` are removed. Use `gh` endpoints that honor
  `GH_TOKEN`, not logins that require an enterprise token. In this mode only,
  `--secret` and bundles cannot target `GIT_*`, `GH_*` or those alternate
  token variables. Without the flag, ordinary grants are unchanged.

**Git transport checks.** Use a trusted Git installation on `PATH` (absolute
entries only) with `git` and `git-remote-https` in its `git --exec-path`.
Boopie ignores inherited `GIT_EXEC_PATH` and points it at a private, per-run
`/tmp/boopie-git-*` directory containing only symlinks to boopie and the Git
installation. Standard commands such as `git submodule` and `git mergetool`
can still find their support files there. Only boopie provides the HTTPS
remote helper in that directory. It verifies helper dispatch before launch
and removes the links and directory on normal exit. No credentials are
written there.

At transport time the helper checks Git's actual configuration, including
`git -C`, worktrees, includes and `-c` options. It refuses extra `http.*`,
`url.*`, `credential.*`, `core.askPass` and named-remote proxy or transport
overrides, even for unrelated URLs. Unreadable configuration or a key listing
over 1 MiB also stops the request. Remove conflicting settings or use a
clean checkout. `--no-inherit-env` does **not** skip repository checks.

This is **not network isolation**. It covers normal Git HTTPS transport, not
arbitrary programs, changes to the helper environment or concurrent edits to
configuration. Use a clean account without saved credentials. The proxy
accepts one HTTP/1.1 request per TLS connection, at most 1 MiB in each
direction for bodies, and no chunked uploads. Large packs, partial
downloads and additional hosts can fail.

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

### Response scrubbing

A service can echo its credential back: a debug route that returns the
request headers, a redirect whose `Location` keeps the query, an error page
that quotes the URL. Before the agent gets a service's response, on the
proxy or the reverse route, the proxy replaces each of these with
`[redacted]`, in the body and in every forwarded header value, whatever the
status:

- **The injected value.** Always on, for every placement. The proxy looks for
  the value without regard to ASCII case, including a form with spaces
  written as `+`, and in the original bytes as UTF-16LE or UTF-16BE. It
  also looks for the value anywhere in standard or URL-safe base64, at
  any byte alignment. To hide partial bits at the edges it removes the
  match, up to four adjacent base64 characters on each side, and up to
  two trailing `=` padding characters.
  A value shorter than 8 bytes is not looked for on its own, because a match
  that short would rewrite ordinary text. For `basic`, the base64 of
  `user:value` is still checked.
- **Well-known token formats.** On unless the service sets
  `"scrub_patterns": false`. These are credentials whatever service they came
  from: a PEM private key block (to its `END` line, or to the end of the text
  when there is none), a JSON Web Token, and tokens with a fixed prefix. That
  is GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab
  (`glpat-` and the other `gl…-` kinds), Slack (`xox…-`, `xapp-`), `sk-` API
  keys, Stripe secret and restricted keys, Google API keys (`AIza`), npm
  (`npm_`), and PyPI (`pypi-AgE`). Turn this off for a service whose job is
  to hand out tokens like these. This switch only applies to bodies and
  header values. Header names are always checked so they cannot put a
  recognized token into the audit log.

The proxy checks the original bytes and up to three layers of decoded
text. Each layer decodes percent escapes (either hex case), ASCII JSON
escapes, `\xHH` and `\u{…}` (one to six hex digits). It also decodes HTML
numeric references in decimal or hex with or without `;`, and HTML names
for printable ASCII text (including `&lowbar;`, `&period;` and `&fjlig;`).
The legacy names `amp`, `lt`, `gt`, `quot` and their uppercase equivalents
also work without `;`. Escapes can be partial or mixed. A match replaces
its original byte range, leaving unrelated escapes alone. Token formats and
base64 are case-sensitive except in header names, which HTTP can lowercase.

Overlapping matches become one replacement. A header whose **name** matches
is dropped, not renamed. The response gets an `X-Boopie-Redacted` header
with the number of replacements plus these drops. An upstream's copy
of that header is dropped, so a response without it was not changed. When the
body changed, an upstream `Content-Digest`, `Repr-Digest`, `Digest` or
`Content-MD5` is dropped too, because it no longer matches. Each scrubbed
response writes a `response_scrubbed` audit line with the session, service,
method, host, client path, status, a count per kind (`value` or the format's
name, for example `github_token`), and three header fields:

- `headers`: changed values are identified by name only for `location`,
  `content-location`, `link`, `refresh` and `www-authenticate`.
- `other_headers`: number of other fields whose values changed.
- `dropped_headers`: number of fields dropped for matching names.

The audit line never copies an arbitrary upstream header name or value.

The proxy asks for `Accept-Encoding: identity`. A nonempty body with a
`Content-Encoding` other than `identity`, or a `Transfer-Encoding` other
than `identity` or `chunked`, cannot be checked. The agent gets a 502
`upstream_error`. The `response_refused` audit line records session, service,
method, host, client path, upstream status and `reason: content_encoding`.
Empty encoded bodies (including `HEAD` responses) pass through with headers checked.

The proxy drops `Range` and `If-Range`. It refuses upstream 206 responses and
any response with `Content-Range` or a `multipart/byteranges` content type,
even with an empty body (502, `reason: partial_content`). A partial response
could split a credential across several calls.

The proxy checks at most four views of the buffered body, each at most
1 MiB. It runs a fixed set of searches per view, maps match boundaries back
by binary search over escape offsets, then merges matches using a mark per
original byte. At most eight responses are scanned concurrently, off the
async request workers. Each in-flight request still holds its buffered
response (up to 1 MiB) while waiting for a scan slot. Slots are acquired
after the body is read so slow upstreams do not tie them up.

This catches an echo. It does not catch a value the upstream changes in some
other way: hashed, split, reversed, returned in pieces (a `Range` request,
say), or inside content that is itself compressed or encrypted, such as an
archive. More than three layers of escapes, base64 of an already escaped
value, and arbitrary transformations are outside this check.

### Agent routes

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
| `GET /.boopie/v1/session` | The session's `id`, `label`, `vault`, `state` (`open`, `expired`, or `ended`), `ends_unix`, `ends`, and its `services`. Each service has `name`, `host`, `scheme`, `permission`, and `tools` (`name`, `methods`, `path`, `permission`). A session that is not open lists no services |
| `POST /.boopie/v1/check` | The body is `{"method": "GET", "url": "http://<service-host>/<path>"}`, at most 4096 bytes. The URL is parsed exactly as a proxied request line, so a path the proxy would refuse is refused here with 400. The answer is what the policy would do now: `outcome` (`allow`, `approval`, `deny`, or `rate_limited`), the canonical `method`, `host`, and `path`, the `step` and `reason` that decided it, and, when they apply, `service`, `rule`, `rule_scope` (`global`, `vault`, or `service`: where that rule is written), `tools`, `permission`, `retry_after`, and a `message` |

A listed `permission` is the session's: a current grant replaces the
configured value, and a current whole-service grant covers each tool without
its own current grant. Stale restrictions apply to the entire service and
can only tighten these permissions. Rules still apply on top. For a service
with tools, a path no tool matches is `never` unless an allow rule matches.
`check` answers for one call.

`step` is the number in the trust-model order above. `reason` is one of:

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
call it reports as `allow` or `approval` can still get `busy`.

### Agent commands

These ask the agent routes. They use the same proxy and session settings
as `boopie run` (see [Client profiles](#client-profiles)). None of them
prints the token. As a last guard, any copy of the token in text from the
proxy is replaced with `[token]` before it is printed. Control characters in a table or TSV cell become spaces.

```sh
boopie status
boopie services [NAME]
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
| 5 | Denied: `check` reports `deny` or `rate_limited`. For `secrets`, `secret read`, `run --secret`, and `run --bundle`, central boopie refused |

`run` and `exec` exit with the command's own code (see *Run a command*).

### Policy tests

These are for the operator. They check a trust file, and run a file of
calls through the policy, without starting boopie:

```sh
boopie config check [--config PATH] [-o FORMAT]
boopie config test [--config PATH] [--require-coverage] [-o FORMAT] CASES
boopie config test --config examples/trust.json examples/policy-tests.json
```

`PATH` is the trust file, and defaults to `BOOPIE_CONFIG`. Both commands
read the trust file; only `test` reads the cases file. They do not read
a credential file, ask the secret store, open a socket, or need
`STATE_DIRECTORY` or `CREDENTIALS_DIRECTORY`, so they run the same on a
laptop and in CI.

- `boopie config check` validates the trust file (up to 256 KiB) with the
  console's parser. It lists each service with
  its host, scheme, permission, number of tools and rules, and where its
  credential comes from: a file, secret or OAuth app name, never a value.
  For a decoy it lists `canary` and its action instead. It ends
  with the credential files startup will read, and the secrets it will need
  the secret store for. A service made from a template is listed as the
  template fills it in.
- `boopie config test CASES` also runs each case in the `CASES` file and
  says whether it got the outcome it expects. The URL is parsed as the proxy
  parses a request line, the outcome comes from the same policy code the
  proxy runs, and each result uses the `POST /.boopie/v1/check` report format.

**A valid trust file does not guarantee startup.** Neither command checks
that each `value_file` exists, has the right permissions, can be unsealed
if sealed, and contains 1–4096 bytes of visible ASCII after trimming a
trailing newline. Neither checks that canaries have a notifier and any
required switch, that the secret store is configured, or that `sessions.json`
is valid. Startup and [reload](#reload-the-trust-config) reconcile removed
services and changed grants.

Use synthetic inputs, never real tokens in URLs or case names. Reports can
include these inputs, hosts, credential file names and secret names. Protect
CI logs like the trust file.

`examples/policy-tests.json` holds cases for `examples/trust.json`. Four of
them:

```json
{
  "session": {"vault": "agents"},
  "cases": [
    {"name": "reads are allowed", "method": "GET",
     "url": "http://api.example.com/v1/items", "expect": "allow"},
    {"name": "admin paths are blocked", "method": "GET",
     "url": "http://api.example.com/admin/users", "expect": "deny", "rule": "no-admin"},
    {"name": "the 31st write in a minute is refused", "method": "POST",
     "url": "http://api.example.com/v1/items", "sent_before": 30,
     "expect": "rate_limited"},
    {"name": "a grant of always cannot open admin paths",
     "session": {"vault": "agents",
                 "grants": [{"service": "example-api", "permission": "always"}]},
     "method": "DELETE", "url": "http://api.example.com/admin/users",
     "expect": "deny", "reason": "block_rule"}
  ]
}
```

| Case field | |
|---|---|
| `name` | Optional. Defaults to `cases[N]`. No Unicode controls, line or paragraph separators, format characters or default-ignorable code points |
| `method` | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, or `OPTIONS`. Uppercase only, as on the proxy request line |
| `url` | `http://<service-host>/<path>`, as an agent sends it to the proxy, so `http://` even for an `https` service. A query is not matched; GraphQL operation checks refuse a nonempty query |
| `expect` | `allow`, `approval`, `deny`, or `rate_limited`, the outcomes of `boopie check` |
| `reason` | Optional. The `reason` that must decide it, from the table under *Agent routes*. 1–64 lowercase ASCII letters or underscores |
| `rule` | Optional. The rule that must decide it. As in the trust file, use 1–64 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit |
| `body` | Optional string of raw JSON bytes as UTF-8, for example `"{\"action\":\"issues.create\"}"`. Simulates `application/json` without encoding, including for `sent_before`. Omit for the bodyless preview. The report omits this field; use synthetic data only |
| `sent_before` | Optional, 0 to 1000000. How many calls that match the same rate rules were already forwarded in the current window. The default is 0, and no counter is spent |
| `approved` | Optional boolean, default `false`. Set `true` to simulate the proxy's recheck after approval. Block rules, grants of `never` and spent rate limits still apply |
| `session` | Optional. The session to decide the call in. It replaces the file's `session`; the two are not merged |

A `session` has a `vault`, an optional `services` list (by default every
service in the vault), and optional `grants`, each a `service`, an optional
`tool`, and a `permission`. The session must include at least one service.
If you list `services`, list each service only once and include every service
you grant; unlike the admin page, the test does not add it for you. The
session is open and has no token. A case without a `session` uses the one
at the top of the file.
Each case starts from fresh rate counters, so cases do not
depend on their order. Every case is decided at the same moment, the start
of a day, so a `rate_limited` result has the whole window as its
`retry_after` and the output is the same on every run.

Unknown fields are rejected. Before deciding any case, `test` checks the
whole file for unknown vaults, services and tools, grants outside the
session, duplicate grants, and methods or URLs the proxy would refuse.
It reports the location of an invalid case (for example,
`cases[3].url: path is not accepted`). Exit code 1 means the trust file or
the cases file cannot be read or is not valid. A case that runs and gets
another outcome, reason, or rule fails with exit code 4.

**Suite limits** apply even with `-o none`:

- 1 MiB, 1–10,000 cases and at most 200 distinct sessions, including the
  top-level session. Identical session definitions count once. Keep service
  and grant lists in the same order to reuse a definition.
- 50,000,000 estimated work units. Before expanding sessions or deciding
  calls, `test` accounts for session validation, vault and service lookups,
  session membership, method and path matching, sample bodies and body
  conditions, grant scans and reporting.
  The estimate includes all patterns on the target service even if a rule
  would stop the call early. The error identifies the largest cost.
- 250,000 matched tool names across all results, counting each occurrence.
  This is checked as cases run, before any output is written.

Exceeding a limit exits 1 with no partial report. Split the cases into
smaller files, reuse sessions, or narrow their service and grant lists.
`--require-coverage` checks each file separately. Run untrusted inputs in a
resource-limited CI job.

`test` lists uncovered services (`vault/service`), tools (`vault/service/tool/name`)
and rules: a service's (`vault/service/service-rule/name`), a vault's
(`vault/vault-rule/name`), and the top-level ones (`global-rule/name`). A
service counts only if the
case gets past the session check (step 1). A tool must appear in `got.tools`;
a rule must decide a case (`got.rule`).
For a rate rule, include a case that exhausts it. This measures what the policy
reported, not whether every path or outcome was tested. `--require-coverage`
makes any gap fail the run even if all individual cases passed.

`-o` / `--output` is `json`, `table`, `tsv`, or `none`, with the same
default as the agent commands. The table has one line per case (`pass` or
`FAIL`, what it wanted, what it got, and the step, reason, and rule that
decided it), then a line for each failure that says what differed, and a
count. The table lists gaps as `uncovered:` lines; TSV appends rows with
`uncovered` in `result` and the qualified name in `name`.

In JSON, `config check` is an object with `config`, `vaults` (each
with `services`), `credential_files`, and `secrets`. `config test` is an
object with `config`, `cases_file`, `total`, `passed`, `failed`, `uncovered`
(a list of gaps), and `cases`. Each case has `index`, `name`, `vault`, `url`,
`sent_before`, `approved`,
`want` (`outcome`, and `reason` and `rule` when the case sets them), `got`
(the check route's answer), `pass`, and `failures` when it failed. Errors
go to stderr, with nothing on stdout.

| Exit code | Meaning |
|---|---|
| 0 | The trust file is valid, and for `test`, every case passed and any required coverage was met |
| 1 | The trust file or the cases file cannot be read, or is not valid |
| 2 | A usage error, or no `--config` and no `BOOPIE_CONFIG` |
| 4 | `test`: a case failed or required coverage is missing |

In CI, run it on every change to the trust file:

```sh
boopie config test --config trust.json --require-coverage policy-tests.json -o table
```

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
single-use CSRF token on each POST form, and on every response the security headers
and CSP. Request bodies are limited to 16 KiB and must arrive within 30
seconds. The listener is a unix socket, `http1_only`: the one systemd passes
in (`LISTEN_FDS=1`), or else one it binds at `BOOPIE_SOCKET`. It has no TCP
listener of its own. Only [passkey forms](#passkey-step-up) run a script.
Pages: an overview (vaults, waiting
approvals, open approval windows), the list of agent sessions, a new session,
a session (services, grants, approval windows, end time, end session), the
one-time token, an approval, and the OAuth apps with their consent link and
callback (see *OAuth apps*). `GET /healthz` needs no approver. It says
`proxy: yes` or `proxy: no`, then `audit writable: yes` or `audit writable: no`.

The approval page has **Approve once**, **Approve for N minutes**, **Approve
and remember**, and **Deny** (see *Trust model*). The two that cover later
calls are shown only when they apply. All four post to the routes below,
with the same gate and a single-use CSRF token bound to the approval and
the approver. A window's **Revoke** form has its own token, bound to that
session, service, and tool.

| Route | Form fields |
|---|---|
| `POST /approvals/{id}/approve` | `csrf`, and `mode`: `once` (the default), `window` with `minutes` (1 to 120), or `remember`. For `step_up`, only `once` with `assertion`. |
| `POST /approvals/{id}/deny` | `csrf` |
| `POST /sessions/{id}/windows/revoke` | `csrf`, `service`, and `tool` (empty for a whole-service window) |

Optional pushes use the same [notifiers](#pushes) as the broker.
With `BOOPIE_NOTIFIERS` unset, ntfy is on when
`BOOPIE_NTFY_URL` and `BOOPIE_NTFY_TOPIC` are both set, with a credential file
named `ntfy_token`, and the console is quiet when neither is, as before. For
Slack, set `BOOPIE_NOTIFIERS=slack` (or `ntfy,slack`) and provide a credential
file named `slack_webhook_url`. A new approval is pushed at high priority with
a link to its page. For vaults with an approver list and for two-person or step-up calls,
the push leaves request details on the gated page. Otherwise the text names
the session, method, host, path, query, service, body length, and the SHA-256
of the body. It does not include the credential.

For held requests on any proxy route, the waiting page and unrestricted pushes
show a masked preview of complete, uncompressed JSON objects or arrays
(`application/json` or `application/*+json`, UTF-8). The limits are 16 KiB,
8 levels of nesting and 128 JSON values. Malformed, unsupported or over-limit
bodies get only the byte count and digest. The proxy checks keys after JSON
unescaping. It omits the whole preview if any key is non-ASCII or if two keys
in the same object match ignoring ASCII case, at any depth. This avoids
guessing how the upstream matches keys. Unicode values still follow the usual
masking rules. The proxy does not know which command used a session.

The preview shows selected fields, such as `action`, `dryRun` and `limit`,
with only known actions, booleans and small counts. It hides free text,
unknown keys and sensitive subtrees before shortening the result to 800 bytes
on the page and 200 in the push.

For GraphQL, the preview shows only the parsed operation type and explicit
`operationName`, for example `GraphQL mutation ListItems (untrusted)`. A
name must be 1–31 ASCII letters, pass the sensitive-name filter and select a
unique operation in the document. Query source, variables and extra fields
such as `dryRun` are never shown. Bodies with `query`, `operationName`,
`variables` or `extensions` at the top level are treated as possible GraphQL,
even with different capitalization. Batches and envelopes without a clear
selection get just the byte count and digest. Names are client-chosen and
visible to notifiers: never put secrets in them. The preview is not a
policy check. It changes neither the bytes forwarded nor what a window covers,
and isn't copied to approval history, the admin CLI, metrics or audit logs.

#### Activity

Open **Activity** from the overview, or **Session activity** from a session.
`GET /activity` is read-only and requires the same login gate. It lists the
newest 100 matching decisions in the console's `audit.log` and retained
rotations, in reverse append order. Only decisions for vaults you can approve
under the current trust configuration appear. When a record lacks a vault,
the console checks its retained session. Records with unknown or conflicting
vaults are hidden, even when filtered by session ID or service name.
Combine any of these filters (empty means all):

| Parameter | Match |
|---|---|
| `session` | Exact session ID (32 lowercase hex characters), **not** a token |
| `service` | Exact, case-sensitive service name |
| `outcome` | `allowed`, `blocked` (including approval timeouts), `held`, or `rate_limited` |
| `since`, `until` | UTC `YYYY-MM-DDTHH:MM` or `YYYY-MM-DDTHH:MM:SS`, inclusive start and exclusive end |

A hold and its later decision are separate records. **Allowed** means the
proxy decided to forward, not that a human approved or that the upstream
succeeded. Repeated refusals are throttled. Older refusals and those without
a service match still appear without a service filter. They never match a
service filter, even if the host matches a service today. Missing or unsafe
identifiers show as **not recorded**. The page omits request URLs, queries,
values and identities.
Use only non-secret identifiers as filters: the browser puts them in the URL.

The page flags additional matches and incomplete reads. It cannot show
records that were never written or have rotated out. It does not verify the
hash chain; use `boopie audit-verify` for that.

### Admin CLI

`boopie admin` runs the operator's console commands from a terminal on the
console's host. It talks to the console over a second unix socket, the
operator socket, which the console opens only when `BOOPIE_ADMIN_SOCKET` is
set.

How the CLI proves it is an operator: the console reads each connection's
peer from the kernel (`SO_PEERCRED`) and serves only root and the user the
console runs as. Anyone else gets `refused` (exit 5), and an `admin_refused`
line is audited (at most one a minute per user). Those two users can already
read `STATE_DIRECTORY` and the credential files, so the socket gives no one
anything they do not hold. It does not get around the login gate: the gate's
user (the reverse proxy's group, which can open the admin page's socket) is
neither of them, and the operator socket is not served by the reverse proxy.

A socket UID is not a login-gate identity. `boopie admin approvals` omits
and cannot decide approvals with a vault list or a two-person requirement.
Use the gated console for those decisions and for changing grants or the
service list or expiry on sessions in vaults with an approver list.

On top of the peer check, the socket is mode 0600, in a directory that must
belong to the console's user and be mode 0700, or the console does not start.
With systemd, `RuntimeDirectory=boopie-admin` and `RuntimeDirectoryMode=0700`
give it that directory.

```sh
sudo boopie admin --socket /run/boopie-admin/admin.sock sessions list
sudo -u boopie BOOPIE_ADMIN_SOCKET=/run/boopie-admin/admin.sock boopie admin reload
```

| Command | |
|---|---|
| `sessions list` | Every stored session, open and closed |
| `sessions get ID` | One session, with its services and grants |
| `sessions create [--hours N] LABEL VAULT SERVICE...` | A new session (`--hours` defaults to 24). Prints the token once; it is not stored, and is not printed again |
| `sessions extend ID HOURS` | Set the end time HOURS (1 to 2160) from now. Reopens a session that only expired |
| `sessions end ID` | End the session. Final |
| `services add ID SERVICE...`, `services remove ID SERVICE...` | Change the session's services. Removing one drops its grants and windows |
| `grants list ID` | The session's grants, including stale restrictions that apply to the whole service |
| `grants set ID SERVICE[/TOOL] always\|approval\|never` | Set a grant. Socket `always` grants are refused when break-glass is enabled |
| `grants revoke ID SERVICE[/TOOL]` | Remove a grant |
| `approvals list` | Waiting approvals and the last 64 decided, with what each offers (`once`, `window`, `remember`) |
| `approvals approve ID [--minutes N \| --remember]` | Approve once, for N minutes, or with a remembered grant. Refused when break-glass is enabled |
| `approvals break-glass ID` | Approve once using a TOTP code at the terminal, if enabled |
| `approvals deny ID` | Deny |
| `windows list`, `windows revoke SESSION SERVICE[/TOOL]` | Open approval windows, and closing one |
| `secret set NAME [--scope ALIAS]`, `secret rotate NAME [--scope ALIAS]`, `secret delete NAME [--scope ALIAS]` | [Write-only secret changes](#write-only-secret-changes). Set creates, rotate replaces, delete removes. Disabled by default. |
| `kill-switch on`, `kill-switch off`, `kill-switch status` | End all sessions and pause releases, resume, or check the scope and revision |
| `reload` | Read the trust config again (see below) |

Every change is made by the same console code as the admin page, with the
same checks and audit lines. `by` in those lines is `uid:<n>`, the peer's
user. `-o` / `--output` is `json`, `table`, `tsv`, or `none`, with the same
default as the agent commands. `sessions create` rejects `-o none` before
connecting (exit 2) so the one-time token cannot be discarded by the CLI.
The wire format is one JSON line each way;
see `src/admin_api.rs`.

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | An error: the socket cannot be reached, or a change could not be saved |
| 2 | A usage error, or a request the console refused (a bad hours value, say) |
| 3 | Not found: no session, approval, or window has that id |
| 5 | The socket refused this user |

### Write-only secret changes

Operators can create, rotate and delete secrets through the console. This
is **off by default**. A read grant, session, vault permission or access to
an approval page does not authorize a write. A change affects every consumer
of that name in the selected scope, not just one vault. It does not create a
read grant, update running processes or revoke a credential at its issuer.

**Write-only describes the operator interface, not process isolation.** The
agent-facing console holds the read/write token in memory for its lifetime.
A compromised console can read or change **every project the token covers**,
not just the names allowed below. Keep service credentials, OAuth client
secrets and issuer keys in separate projects outside that token's reach.
If you need a process boundary, leave the writer disabled and manage those
changes externally. The emergency pause blocks new writes through Boopie.

#### Enable the writer

1. Give the console a separate secret-store machine token with read and write
   access **only** to the managed projects. It needs to see every name and
   project membership in those projects to check uniqueness. Do not upgrade
   the broker's or proxy's read token. Use one writing console and no competing
   writers: the example provider has no atomic create-if-absent or conditional
   update/delete. An external edit after the final check can still race a write.
2. The example adapter uses the Bitwarden Secrets Manager SDK instead of
   passing a value on a CLI command line. Provision a trusted, isolated Python
   environment accessible to the console, for example:

   ```sh
   python3 -m venv /opt/secret-writer
   /opt/secret-writer/bin/python -m pip install bitwarden-sdk==2.1.0
   ```

   The helper is embedded in `boopie`; the interpreter and SDK are not in the
   standard image. Protect the interpreter and packages from modification.
   The helper runs with an empty environment, private bounded pipes and no
   persistent login cache. The console uses the SDK defaults or a configured
   `BWS_SERVER_URL` (HTTPS origin only, no trailing slash; `/api` and
   `/identity` are appended).
3. On the **console**, configure `BOOPIE_BWS_PROJECTS` with the same
   `alias=UUID` mapping as the broker, and/or `BOOPIE_BWS_PROJECT` for the
   default. Set `BOOPIE_SECRET_WRITER_DIR` to a separate absolute directory
   owned by the console user, mode 0700, outside credentials and state.
   Put `writer_token` (one line) and `writer.json` there, owned by that user,
   mode 0600, no links. Alternatively use `writer_token.sealed` and `seal_key`
   there instead of the plain token. Example `writer.json`:

   ```json
   {
     "python": "/opt/secret-writer/bin/python",
     "organization": "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37",
     "scopes": [
       {"scope": "build", "names": ["BUILD_KEY"],
        "operators": ["operator@example.com"], "uids": [0],
        "approvers": ["review@example.com"]}
     ]
   }
   ```

   The writer is independent of reader aliases. A console using a custom
   reader file for service credentials cannot also use the legacy project
   variables required by this writer. Use separate deployments in that case.
   Each scope must reference a distinct configured project. Its required
   `names` list permits set, rotate and delete only for those exact names,
   including names not yet created. No empty lists, duplicates or wildcards.
   `""` enables the default; unknown aliases never fall back. `operators` are
   login-gate identities; `uids` are numeric operator-socket peers (still
   limited to root and the console user). Omit a channel to deny it. At least
   one operator is required per scope. **Omitting `approvers` permits direct
   writes**; if specified, it must be a nonempty list of gate identities.
   Configure independent people for approvals: the console cannot tell if one
   person controls both a local UID and a gate account. Restart the console
   after changes to these settings or credentials; trust reload does not
   replace them.

#### Submit and review

```sh
# Each producer writes only the new value, not a label or a trailing newline.
secret-producer | boopie admin secret set BUILD_KEY --scope build
secret-producer | boopie admin secret rotate BUILD_KEY --scope build
boopie admin secret delete BUILD_KEY --scope build
```

Replace `secret-producer` with a trusted source. Use a trusted operator socket.
Set and rotate read 1–4096 UTF-8 bytes from non-terminal stdin, including any
newlines, without NUL. Never supply a value in arguments. Names are environment
variable names (up to 64 ASCII characters). Delete takes no value. The CLI
returns status only. Set refuses an existing name; rotate and delete require
exactly one match in scope, not shared with other projects. Rotate keeps the
name, note and project. The writer checks the target and revision again before
committing.

On `GET /`, authorized operators see a masked, blank input and a separate
confirmed deletion form (`POST /secret-changes`). Use the CLI for multiline
values. Keep the request open. If approval is required, a different authorized
login must review the actor, action, scope and name on the overview and vote
once (`POST /secret-changes/{id}/decision`). Both forms require the login gate,
exact Origin, `Sec-Fetch-Site: same-origin` and a single-use CSRF token. Do not log or
spool request bodies at the gate. A configured notifier sends a link, never
the value. Neither approval windows nor socket votes count. Pending values
stay in memory. Denial, expiry (180 seconds), successful trust reload, pause
or restart invalidates a pending change. One change runs at a time; competing
requests are refused, not queued. Allow time for approval and up to 20 seconds
each for lookup, recheck and commit when configuring proxy timeouts.

Authenticated attempts rejected before approval or dispatch (including a busy
writer, invalid input and denied scope access) record `secret_change_refused`
with a fresh ID, actor, action when known and a reason code. Refusals omit the
submitted name, scope, body and parser details.

`secret_change_requested` and `secret_change_decision` share the change ID
with `secret_change_outcome`. Denial, expiry, a failed target recheck or
cancellation of a pending approval closes that request without a write. This
includes the server dropping the submitting request while waiting for a vote
or rechecking an approved target. A durable `secret_change_intent` must
precede the mutation. After dispatch, losing the caller does not cancel the
write: the console records `applied` or `uncertain` under the same ID. No
record includes values, provider IDs or tokens.

**An uncertain outcome, missing outcome after intent, or lost reply
may mean the write succeeded.** Check the store before retrying. The console
never retries a write automatically; pause cannot undo one already dispatched.

### Terminal break-glass approval

If a push doesn't arrive, `boopie admin approvals list` shows the calls
still waiting. With break-glass enabled, they offer only `break-glass` on
this socket. Run `boopie admin approvals break-glass ID` from a trusted
terminal, check the session, target, request and body digest, and enter the
code at the hidden prompt to approve **just that call**. Never put a code
in arguments or an environment variable. The CLI uses the controlling
terminal, not piped stdin. Notification delivery is asynchronous: the
console cannot detect an outage, and a missed push never approves a call.

Off by default. To enable it, while the console is stopped:

1. Configure `BOOPIE_ADMIN_SOCKET` as above. Generate 32 random bytes with a
   cryptographic generator and provision a dedicated authenticator securely:
   RFC 6238, SHA-256, **8 digits**, 30-second period. Keep both clocks in sync;
   only the current step works. Do not reuse this seed across consoles.
2. Supply `CREDENTIALS_DIRECTORY/break_glass_seed` as 52 uppercase unpadded
   Base32 characters with an optional final newline, or `break_glass_seed.sealed`
   and `seal_key` (see *Sealed credential files*). Use private regular files
   owned by the console user, mode 0600 or 0400, no links. The seed name is
   reserved and cannot be a service, issuer or OAuth `value_file`.
3. **Only for a new seed**, as the console user, initialize the replay file
   once in the private state directory. Never truncate an existing file:

   ```sh
   (umask 077; set -C; printf '%s\n' '{"used_step":0,"attempts":[]}' > "$STATE_DIRECTORY/break-glass.json")
   ```

4. Set `BOOPIE_BREAK_GLASS=1` and restart. Missing or invalid configuration
   prevents startup. This **replaces** code-free socket approvals, including
   windows and remembered grants. The socket also refuses `grants set` with
   `always`. Existing grants and windows are not revoked. Web decisions,
   denials, grant revocation and other operator powers are unchanged. A code
   cannot supply a login-gate identity, satisfy a two-person or passkey
   requirement, approve a queued prompt, or
   override the kill switch. This is not protection
   against a compromised operator account: it can already read the seed.

The console allows five attempts per rolling minute across all operators and
requests. `break-glass.json` (0600) stores attempt times and the highest used
step, never a code or seed. A match spends that step before the approval,
even if the call then expires or the audit fails. Wait for a fresh code.
`break_glass` audit events record the peer, known approval ID and check
outcome. `verified` alone does not mean approved: look for the normal
`approve` decision and check for cancellation. State or audit errors fail
closed. After clock rollback, correct the clock and wait until the saved
step has passed, or retire the seed and state together and provision a fresh
pair. Never clear state while retaining the seed.

To rotate, replace the seed and re-enroll the authenticator, keep the state
file and restart (reload does not rotate it). State export excludes this
file. If state is lost, damaged or restored to an earlier version, stop the
console, retire the old seed and state, and provision a fresh pair. Setting
`BOOPIE_BREAK_GLASS=0` or unsetting it restores ordinary socket approvals
on restart; remove the operator socket too if those should not be available.

### Emergency kill switch

Use **End all sessions, close windows and pause releases** on the console
overview (`GET /`), or use the operator socket:

```sh
boopie admin kill-switch on
boopie admin kill-switch status
boopie admin kill-switch off
```

`on` is immediate and destructive. It ends even expired sessions that could
otherwise be extended, removes unclaimed tokens, closes approval windows,
denies waiting requests and blocks new sessions and credential releases.
This includes machine sessions, agent connect (pending tickets are discarded),
intercepted HTTPS and reverse proxy requests. Machine keys remain registered
and can issue fresh sessions after resume. Cached OAuth access tokens and
outstanding consents are discarded, not the stored OAuth connections.
While paused, an operator can still disconnect an app. This removes the local
grant and, if configured, attempts revocation at the provider without following
redirects. A provider failure does not restore the grant. Consent, minting and
forwarding stay blocked.
`off` allows **new** sessions and requests only. Neither command toggles:
repeating the same action does nothing. The overview can **pause only**:
it posts `action=on`, `revision` and a single-use `csrf` to `POST /kill-switch`
behind the usual login, Origin and Fetch Metadata checks. No agent route
controls it. **Resume requires the local operator socket** and the command
`boopie admin kill-switch off`. Set up `BOOPIE_ADMIN_SOCKET` in advance. If it is not
configured, enable it and restart the console before attempting to resume.

**Check scope first.** Without `BOOPIE_CONTROL_DIRECTORY`, the switch covers
only this console and its proxy. A separate `aac-broker` is **not** stopped.
To include the broker item, approval windows and `boopie run` secret grants:

1. Give both services the same absolute `BOOPIE_CONTROL_DIRECTORY` on a
   local filesystem supporting directory `flock`, atomic rename and sync.
   Use an empty, persistent, mode 0700 directory owned by their common
   service UID, without symlinks. Keep their `STATE_DIRECTORY` paths separate
   and private. Never mount the control directory into agents or the login gate.
2. Start one console first to initialize the switch, then start each broker
   with that setting. For broker-only use, run a control console with an empty
   vault list (`{"vaults":[]}`). `status` reports `paused`, `revision` and
   `shared`; shared means brokers **using that directory**, not proof that a
   particular broker is connected. Verify configuration on both sides.
3. A broker checks the revision under a shared lock at release, not just on
   its 250 ms cleanup timer. A change tears down the old relay client and
   requires fresh handshakes, even for a rapid pause and resume. Long-running
   fetches from the old revision cannot release their results. The console
   stops admission and waits up to five seconds for registered proxy sends
   and token exchanges to receive response headers or fail. It does not wait
   for response bodies. Already dispatched calls and credentials already
   handed out cannot be recalled. Stop affected workloads and rotate exposed
   credentials separately.

The sample systemd units use different users and `ProtectSystem=strict`.
Shared control is **not** wired in the stock units, Compose or Helm examples.
For systemd, pre-create the control directory with mode 0700 and add matching
settings to **both** services, for example:

```ini
[Service]
User=boopie
Group=boopie
Environment=BOOPIE_CONTROL_DIRECTORY=/var/lib/boopie-control
ReadWritePaths=/var/lib/boopie-control
```

Keep separate `StateDirectory=` values, each with `StateDirectoryMode=0700`.
Adjust directory and socket ownership for the common service UID. This trades
away Unix-user isolation: unless further sandboxed, either process can access
the other's private files and the operator socket. Only use this arrangement
when the services share a trust boundary.

The console records `kill_switch` in its audit log and queues a high-priority
push through configured console notifiers. Delivery is best effort. A failed
append cannot undo a pause; resume requires successful cleanup and audit.
Reload, restart and `state import` do not turn the switch off. The switch is
not part of `state export`; importing history onto a fresh installation does
not transfer an emergency pause.

`kill-switch.json` (version, installation ID, scope, revision and paused bit),
`kill-switch.writer` (exclusive console lock), `kill-switch.commit` (exact
revision receipt) and temporary `kill-switch.staged` live in the control
directory, or the console state directory for standalone use. Each participant
pins its switch in `kill-switch.binding` in its own state directory. Files are
private (0600). Do not delete, edit or roll back these files.

Pause removes the running receipt and syncs the directory **first**. Only after
cleanup, drain and a synced audit record can the console issue a paused receipt.
Resume requires that receipt. After syncing the resume authorization in the
audit log, the console writes and syncs the new state and stages the matching
receipt. The final directory sync occurs **before** the atomic rename from
`kill-switch.staged` to `kill-switch.commit`, the sole resume commit point.
A crash that loses that last rename leaves releases blocked. Neither service
promotes a staged file on restart. Missing, torn or mismatched receipts never
permit releases, even if the state file says running.

If pause or resume reports an error, isolate the broker immediately. A storage
failure may prevent even the pause intent from being recorded. Repair storage
and permissions, let in-flight calls finish and choose **Retry pause** on the
overview or run `boopie admin kill-switch on`. Check `status` before explicitly
resuming. Startup retries session cleanup, but cannot substitute for a missing
pause audit or receipt. A failed or interrupted transition may skip a revision.
If the control state is lost or you must change scope, stop all participants,
keep traffic isolated, provision fresh state and control directories, pause the
new console, restore history with `state import`, and verify the pause before
reconnecting brokers. Preserve any separate credential and audit backups.

### Reload the trust config

`SIGHUP`, or `boopie admin reload`, reads `BOOPIE_CONFIG` again without a
restart. With systemd, `ExecReload=/bin/kill -HUP $MAINPID` makes
`systemctl reload boopie` do it. Both entry points share one reload lock:
the next reload reads the file only after the previous one has finished
and written its audit entry.

1. The file is parsed and checked as at startup: every `value_file` must be
   readable, and a service that names a `secret` needs the secret store the
   console started with. On any error the old config stays in force, the
   reason is logged, and a `config_reload_failed` line is audited.
2. Otherwise, under the console's lock, each session loses every service
   that is no longer in its vault, along with that service's grants. Grants
   on remaining services follow the rules below. A session whose vault is
   gone loses all services and grants. The operator can add services again
   if a later reload restores the vault. `sessions.json` is saved before the new config takes over;
   if that write fails, nothing changes.
3. Windows close if their service disappears or its definition changes
   (`window_revoke`, `why: reload`). A pending approval from the old
   definition cannot open a window or set a grant. Any change to the resolved
   trust config cancels pending protected approvals and invalidates approved
   calls not yet dispatched. Ordinary pending calls that still match the same
   service and host can be approved once under the current policy.
4. A `config_reload` line names who asked (`SIGHUP`, or `uid:<n>`), the
   vaults, the number of services, and the number of windows closed. For
   each affected session it lists `removed_services`, `removed_grants` and
   `limited_grants` (grants that became service-wide restrictions).
5. An OAuth app that left the config, or whose issuer, token URL or client
   id changed, loses its stored refresh token, as at startup
   (`oauth_disconnect`, `by: reload`). The reload also clears its cached access
   token and pending consents. A refresh or consent already in progress cannot
   restore that connection. Unchanged apps keep their tokens. Restart when
   enabling OAuth for the first time: the console opens the OAuth store at
   startup.

Grants and windows bind to a SHA-256 fingerprint of the resolved service:
name, host, scheme, credential source and placement, permissions, tools,
rules, `two_person`, `step_up` and the normalized vault approver list. Credential
**values** are not included. Reformatting the JSON or rotating a value in
place does not change the fingerprint.

**Upgrade and policy changes.** Startup and reload treat a grant as stale
if its stored `basis` differs from the current fingerprint or is missing
(as in older `sessions.json` files). The console never updates a grant's
fingerprint automatically.

- Stale `always` grants are removed, including remembered approvals. Restoring
  the old configuration does not bring them back.
- Stale `approval` and `never` grants restrict **every call to that service
  in the session**, even if the original tool was renamed or removed. This
  prevents moving a path to another tool from bypassing a restriction.
  `never` denies; `approval` requires approval for otherwise permitted calls
  and cannot open a denied path. The strictest restriction wins.
- The session page and the `sessions get ID` and `grants list ID` admin
  commands mark these grants as stale (`stale: true` in JSON). Revoke the
  original target, even if the tool no longer exists, or set that target
  again against the current definition. Restoring the exact old definition
  restores the original scope of a retained grant with a fingerprint.

Startup saves removals before serving. It audits each removed grant as
`grant_revoke` and each remaining stale restriction as `grant_limited`,
with `by: config` and `why: config_changed`.

A reload changes the trust config only. The environment, the notifiers, and
the secret store are read at startup, so a trust file's first `secret` needs
a restart. With `LoadCredential`, so does a new `value_file`, because
systemd fills `CREDENTIALS_DIRECTORY` when the service starts.

### Files and environment

Credential files are the `value_file` names in the trust file (a service's
credential, a `mint.key`, or an OAuth app's `client_secret`), plus the selected notifier
files (see [Pushes](#pushes)), and the selected reader's credentials when
a service or a client secret names a `secret`. They are separate from the broker's
item, identity, and PSK files.
Each can be sealed as `<name>.sealed` and opened with `seal_key` (see
*Sealed credential files*). A sealed value file is opened again on each
request, and all of them are opened once at startup, so a missing key or a
file that does not open stops the console.
A name is a file name, not a path. The file must not be readable by group or
other, and holds 1 to 4096 bytes of visible ASCII. Notifier credentials are
read at startup; restart after rotation. Each `value_file` is read again on
request, then dropped. Every `value_file` is read once at startup, and a
missing one stops it.

When any service, `mint.key` or OAuth app's `client_secret` names a `secret`, the
console needs `bws_token` in `CREDENTIALS_DIRECTORY` and `BOOPIE_BWS_PROJECT`,
or a `default` in [the reader file](#choosing-secret-store-readers).
A trust file with no `secret` does not initialize a reader.

| Variable | |
|---|---|
| `BOOPIE_ORIGIN` | Exact origin of the admin page, for example `https://boopie.example.com` |
| `BOOPIE_PROXY_BIND` | Specific `ip:port` for the proxy |
| `BOOPIE_METRICS_BIND` | Optional separate `ip:port` for [metrics](#metrics). Requires `metrics_token`. |
| `BOOPIE_ISSUER_BIND` | Optional specific `ip:port` for the separate [HTTPS session issuer](#machine-sessions-and-agent-connect). Off when unset. |
| `BOOPIE_ISSUER_CERT_FILE` | Required when the issuer is enabled. Absolute path to the private PEM certificate chain file, leaf first. |
| `BOOPIE_ISSUER_KEY_FILE` | Required when the issuer is enabled. Absolute path to the matching unencrypted PEM private key file. |
| `BOOPIE_CONFIG` | Path to the trust JSON. `boopie config` reads it when `--config` is not given |
| `BOOPIE_CONTROL_DIRECTORY` | Optional absolute private directory for the [kill switch](#emergency-kill-switch). Holds `kill-switch.json`, `kill-switch.writer`, `kill-switch.commit` and temporary `kill-switch.staged`; defaults to the console state directory for console-only control. |
| `STATE_DIRECTORY` | Absolute path to a private directory, mode 0700. Holds `kill-switch.binding`, the switch files when standalone, `console.lock` (exclusive for the console's lifetime or an import), `sessions.json`, `machines.json`, temporary `sessions.tmp` and `sessions.rollback` (see *Remember and recovery*), `audit.log`, and `oauth.json` (encrypted OAuth grants, see *OAuth apps*). **Upgrade:** even without OAuth, the console now refuses symlinks anywhere in this path, including parent directories. Use a real directory; a `DynamicUser=` unit with a symlinked state directory won't start. |
| `CREDENTIALS_DIRECTORY` | One directory of credential files (`LoadCredential`) |
| `BOOPIE_APPROVAL_SCHEDULE` | Optional JSON [approval schedule](#approval-scheduling) for calls and connections. |
| `BOOPIE_NOTIFIERS` | Optional. Same comma-separated choices as `AAC_BROKER_NOTIFIERS`. Unset, ntfy is on when its two variables are set, and no notifier otherwise |
| `BOOPIE_NTFY_URL`, `BOOPIE_NTFY_TOPIC` | Both, or neither. Both are required when `BOOPIE_NOTIFIERS` lists `ntfy` |
| `BOOPIE_SLACK_MENTION` | Optional, Slack only. `here` adds `@here` to high-priority pushes |
| `BOOPIE_AUDIT_SYSLOG`, `BOOPIE_AUDIT_SYSLOG_CA` | Optional syslog destination and private CA. See *Audit verification and shipping*. |
| `BOOPIE_AUDIT_OTLP_URL` | Optional HTTPS logs endpoint. See *Audit verification and shipping*. |
| `BOOPIE_BWS_PROJECT` | Default secret-store project ID without a reader file; a fetch lists only that project. Also selects the default project for an explicitly enabled writer scope. |
| `BOOPIE_SECRET_STORES_FILE` | Optional absolute path to the private [reader file](#choosing-secret-store-readers). Only `default` supplies console credentials. |
| `BOOPIE_SECRET_WRITER_DIR` | Optional private directory enabling [write-only secret changes](#write-only-secret-changes). `BOOPIE_BWS_PROJECTS` maps named writer scopes to projects. |
| `BWS_SERVER_URL`, `BOOPIE_BWS_BIN` | Optional, as for the broker: the secret-store server, and the `bws` binary |
| `LISTEN_FDS` | `1`, the admin unix socket from systemd. When set, `BOOPIE_SOCKET` is ignored |
| `BOOPIE_SOCKET` | Without `LISTEN_FDS`, the absolute path of the admin socket to bind, as for `AAC_BROKER_SOCKET`: a leftover socket is replaced only when nothing listens on it, and the directory must exist. Also the socket `boopie healthcheck` probes |
| `BOOPIE_SOCKET_MODE` | Octal mode for that socket, 600 to 666 with no execute bit. Default 660 |
| `BOOPIE_ADMIN_SOCKET` | Optional. Absolute path of the operator socket for `boopie admin`, in a directory of mode 0700 that belongs to the console's user. The console binds it (mode 0600). `boopie admin` reads it too, unless given `--socket` |
| `BOOPIE_BREAK_GLASS` | `0` or unset by default. `1` requires [terminal TOTP approval](#terminal-break-glass-approval) on the operator socket, `break_glass_seed` and `STATE_DIRECTORY/break-glass.json`. |

Audit events include session create, grant, revoke, `grant_limited`, service changes, expiry,
end, approve (with `mode`: `once`, `window` with `minutes`, or `remember`),
deny, approval timeout, approval request, proxy forward, proxy deny,
credential unavailable (after a proxy forward, when the value could not be
read, fetched, minted, or placed, so nothing was sent), response scrubbed,
response refused (see *Response scrubbing*), `window_open`,
`window_revoke` (with `why`), `window_end`, `config_reload`,
`config_reload_failed`, `admin_refused`, and the OAuth consent, refresh, and
disconnect events under *OAuth apps*. Initial proxy denials and refused
operator-socket users are at most one line per key per minute. Refusals at
release after a human approval are not throttled. A token or a
credential value is not written.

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
ExecReload=/bin/kill -HUP $MAINPID
Environment=BOOPIE_ORIGIN=https://boopie.example.com
Environment=BOOPIE_PROXY_BIND=127.0.0.1:10255
# Environment=BOOPIE_METRICS_BIND=127.0.0.1:9464
# LoadCredential=metrics_token:/var/lib/boopie-secrets/metrics_token
Environment=BOOPIE_CONFIG=/etc/boopie/trust.json
# Optional: the operator socket for boopie admin.
Environment=BOOPIE_ADMIN_SOCKET=/run/boopie-admin/admin.sock
RuntimeDirectory=boopie-admin
RuntimeDirectoryMode=0700
User=boopie
Group=boopie
Restart=on-failure
LoadCredential=example-api.token:/var/lib/boopie-secrets/example-api.token
LoadCredential=example-reports.password:/var/lib/boopie-secrets/example-reports.password
# Only to push approvals to Slack:
#Environment=BOOPIE_NOTIFIERS=slack
#LoadCredential=slack_webhook_url:/var/lib/boopie-secrets/slack_webhook_url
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

`boopie healthcheck` sends `GET /healthz` to `BOOPIE_SOCKET` and exits 0 on
HTTP 200 with `audit writable: yes`, 1 on probe failure, and 2 when
`BOOPIE_SOCKET` is not set. The Helm chart uses it as the console's probe.

`BOOPIE_PROXY_BIND=127.0.0.1:10255` is documentation. The binary has no
default bind address. Serve the unix socket at `BOOPIE_ORIGIN` behind a login
gate that injects `X-Approver-Email` and strips any copy a client sends.
Point agents at the proxy on loopback, WireGuard, or Tailscale. The proxy is
plain TCP, so a bare LAN is not a place for it. Keep both off the public
internet.

## Client SDKs

`clients/typescript/` (package `boopie-client`) and `clients/python/` (package
`boopie-client`, module `boopie_client`) are clients for the two pages: the
phone page (`ApprovalService`) and the admin page (`ConsoleService`). Each has
one method per Smithy operation, typed inputs and outputs, and one error class
per modeled error. Neither has a runtime dependency: TypeScript uses
`node:http` and `node:https` (Node 22.18 or newer), Python uses `urllib` (3.9 or newer).
Neither is published yet; both packages are marked private.

They are for operator scripts: create or end an agent session, move its end
time, grant a service, approve or deny a request. They talk to the pages the
way a browser does, through your login gate. Whoever holds the gate credential
you give a client can approve requests, so keep it away from agents: an agent
that can approve its own requests defeats the approval.

| Service | TypeScript | Python |
|---|---|---|
| Phone page | `boopie-client/approval`: `ApprovalServiceClient` | `boopie_client.approval`: `ApprovalServiceClient` |
| Admin page | `boopie-client/console`: `ConsoleServiceClient` | `boopie_client.console`: `ConsoleServiceClient` |
| Shared | `boopie-client`: `formFields`, `forms`, `Payload`, `ServiceError`, `TransportError` | `boopie_client`: `form_fields`, `forms`, `Payload`, `ServiceError`, `TransportError` |

```ts
import { ConsoleServiceClient } from "boopie-client/console";
import { formFields } from "boopie-client";

const admin = new ConsoleServiceClient({
  endpoint: "https://boopie.example.com",
  headers: () => ({ authorization: `Bearer ${process.env.GATE_TOKEN}` }),
});
const page = await admin.newSession();
const { location } = await admin.createSession({
  form: { ...formFields(page.body, "/sessions"), label: "ci", hours: "4", service: ["lab/api"] },
});
```

```python
import os
from boopie_client import form_fields
from boopie_client.approval import ApprovalServiceClient

page = ApprovalServiceClient(
    "https://approvals.example.com",
    headers=lambda: {"Authorization": f"Bearer {os.environ['GATE_TOKEN']}"},
)
request_id = "<the id in the push link>"
request = page.get_request(id=request_id)
page.approve_request(
    id=request_id,
    form={**form_fields(request.body, f"/r/{request_id}/approve"), "mode": "once"},
)
```

**How a call works**

- `endpoint` is the page as the login gate serves it. A path prefix is kept. A
  user name or password in the URL is refused; put the gate's credential in
  `headers`, a map or a function called before each request.
- Every POST sends `Origin` and `Sec-Fetch-Site: same-origin`, which the gate in
  `src/gate.rs` requires. `Origin` is the endpoint's origin unless you set
  `origin`; it must equal `AAC_BROKER_ORIGIN` or `BOOPIE_ORIGIN` exactly.
- Each form needs the single-use `csrf` field from the page that showed it.
  `formFields(page, action[, match])` / `form_fields(page, action, match)`
  return the hidden fields of the first form posting to `action` whose hidden
  fields include `match`; merge your own fields over them. Fetch the page again
  for the next post. A repeated field, such as `service`, takes a list.
- Both clients connect directly by default, ignoring `HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY` and their lowercase forms, even with `NODE_USE_ENV_PROXY=1`.
  To use a proxy or custom TLS settings, pass a trusted `agent` for the endpoint
  protocol (TypeScript) or a trusted `opener` that never follows redirects
  (Python). Use HTTPS to protect the gate credential in transit.
- Redirects are never followed. A form POST returns a `303`'s `location` only
  for a single root-relative path matching a GET route of the same service,
  optionally under the endpoint's path prefix. For example, `/sessions/abc/token`
  is valid for the admin page. Absolute URLs, `//`, dot segments, escapes,
  queries, fragments and missing or duplicate locations raise `ServiceError`.
  A login gate must use a distinct sign-in route, not a modeled page.
- Other unexpected statuses raise a modeled error (`NotFound`, `Forbidden`,
  `BadRequest`, `InternalError`) or a plain `ServiceError` for an unmodeled
  status such as a gate's `401`.
- `TransportError` reports a fixed category and `code`, never the underlying
  exception: timeout (`ETIMEDOUT`), cancellation (`ABORT_ERR`, TypeScript),
  connection refused/reset (`ECONNREFUSED`/`ECONNRESET`), host not found
  (`ENOTFOUND`), TLS verification failure (`TLS_ERROR`), malformed reply
  (`INVALID_RESPONSE`), oversized body (`RESPONSE_TOO_LARGE`) or other failure
  (`REQUEST_FAILED`). Defaults are 30 seconds (`timeoutMs` in TypeScript,
  `timeout` in seconds per socket operation in Python) and 1 MiB
  (`maxResponseBytes` / `max_response_bytes`).

**What stays out of output**

- Clients print their endpoint, not their headers. Errors don't print request
  headers or bodies, abort reasons or raw transport errors.
- A `Payload` prints only its size and a known media type without parameters.
  Only `text()` or `bytes()` return the content. Don't log the token page's
  contents or the hidden form fields. Response headers such as `location` are
  accessible by name but omitted from Python `repr` and non-enumerable in
  TypeScript (including JSON and object spread).
- A `ServiceError` prints the operation, error name or `unexpected redirect`,
  and HTTP status. `serverMessage()` / `server_message()` explicitly return
  up to 200 characters of **untrusted** response text. It may echo credentials
  or form fields; don't log it.

**Generated from the models**

`smithy-build.json` has a `clients` projection. Its two `run` plugins call
`scripts/clientgen` with the projected model, and `scripts/regen-server` copies
the output over the files that start with `Code generated by scripts/clientgen`:
`clients/typescript/src/{approval,console}.ts` and
`clients/python/boopie_client/{approval,console}.py`. The runtime that sends the
requests (`runtime.ts`, `_runtime.py`) is hand-written. `--form-payload` names
the blob payloads sent as `application/x-www-form-urlencoded`; the models leave
`FormBody` without a `@mediaType` on purpose.

`scripts/clientgen` supports the HTTP bindings these models use: string
`@httpLabel` (greedy too), `@httpQuery` and `@httpHeader` members, and a blob
or string `@httpPayload`. A JSON body, streaming, auth traits or a host prefix
stop the build with an error, so a model change cannot produce a client that
sends the wrong request. Each generated file records a SHA-256 of
`smithy-build.json`, `scripts/clientgen` and the model sources, plus a separate
hash of the generated body. `cargo test` (`tests/clients.rs`) checks both for
stale inputs and accidental edits. These hashes are not signatures.

The official Smithy generators were not used: smithy-python is not published to
Maven Central and needs JDK 17 and pandoc to build, and the generated clients of
both would read the gate's HTML error pages as unknown errors.

**Tests**

```sh
(cd clients/typescript && npm ci --ignore-scripts && npm run check && npm test)
(cd clients/python && python3 -m unittest discover -s tests)
cargo test --locked --test clients -- --ignored   # needs node and python3
```

The last one serves the real phone page and admin page on loopback behind a
stand-in login gate and runs `clients/typescript/test/e2e.ts` and
`clients/python/tests/e2e.py` against them: create, grant, move and end a
session, read its token page, approve or deny a waiting request, and hit the
modeled errors. A test proxy must receive no connections. The gate captures
traffic in memory so the test can check the exact token, gate credential and
released value against requests, responses, printed output, pushes, both audit
logs and stored sessions. Only the authorization header and the one-time token
page may carry their respective credentials. CI runs all three.

## Metrics

Metrics are off by default. To enable Prometheus scrapes, set
`BOOPIE_METRICS_BIND` for the console or `AAC_BROKER_METRICS_BIND` for the
broker to a specific `ip:port`. Use different ports if running both.
Neither the admin sockets nor the agent proxy serves these metrics.

1. Give each process its own random bearer token in
   `$CREDENTIALS_DIRECTORY/metrics_token` (mode 0400 or 0600), or use
   `metrics_token.sealed` and `seal_key` as in [sealed credential files](#sealed-credential-files).
   Use at least 32 visible ASCII characters, no spaces, optionally one final
   newline. Never reuse a session or service credential. Startup fails on a
   wildcard bind, missing or invalid token, or group or other file access.
2. Restart to enable or rotate. The listener retains only the token's SHA-256.
   Keep the port on loopback or a private encrypted network: this is **plain
   HTTP**. Anyone who can read traffic can copy the token and see activity,
   including vault and service names. Do not publish the port or put it behind
   the public login gate.
3. Scrape `GET /metrics` with `Authorization: Bearer <token>` and no body
   or query. Give the scraper a private copy of the plaintext token, not the
   credentials directory. For example, with `BOOPIE_METRICS_BIND=127.0.0.1:9464`:

```yaml
scrape_configs:
  - job_name: boopie
    static_configs:
      - targets: ['127.0.0.1:9464']
    authorization:
      type: Bearer
      credentials_file: /run/secrets/metrics_token
```

Scrapes return Prometheus text 0.0.4, cached in memory for one second. The
listener accepts four concurrent scrapes (503 when full), at most 8 KiB of
headers in five seconds and one request per connection. Missing or invalid
credentials get 401. The start audit entry includes the bind address, not
the token. Scrapes do not produce audit entries or notifications.

Counters and histograms reset on restart. Labels come from fixed sets, the
build version and the first 256 configured vault/service pairs at startup;
a config reload adds none. Additional pairs share `vault="_other",service="_other"`. No request host,
method, path, query, header, free text, identity, session identifier, secret
name or credential becomes a label. Use non-sensitive vault and service names.

| Console metric | Type and meaning |
|---|---|
| `boopie_proxy_requests_total` | Counter by final `outcome`: `forwarded` or an `X-Boopie-Decision` (including `rate_limited`). Only matched calls have `vault` and `service`. Includes proxy refusals, not successful agent reports. |
| `boopie_upstream_responses_total` | Counter by `vault`, `service` and response `class` (`2xx` through `5xx`, `other`) |
| `boopie_upstream_duration_seconds` | Histogram by `vault`, `service`, from send through body read or failure |
| `boopie_credential_fetch_duration_seconds` | Histogram by `source` (`file`, `secret_store`, `oauth`, `mint`; an OAuth access token is timed whether it comes from memory or is minted) |
| `boopie_approvals_total` | Counter by `outcome` (`requested`, `approved`, `denied`, `timed_out`) |
| `boopie_approval_wait_seconds` | Histogram from hold to decision or timeout |
| `boopie_approvals_pending`, `boopie_approvals_pending_limit` | Gauges of waiting approvals and capacity |
| `boopie_proxy_in_flight`, `boopie_proxy_in_flight_limit`, `boopie_proxy_up` | Gauges of occupied slots, capacity and listener state (1 when up) |
| `boopie_sessions` | Gauge by `state` (`open`, `expired`, `ended`) |

| Broker metric | Type and meaning |
|---|---|
| `aac_broker_relay_up`, `aac_broker_relay_transitions_total` | Connected gauge (1 when up) and counter by new `state` (`up`, `down`) |
| `aac_broker_requests_total` | Item decision counter by `outcome` (`approved`, `denied`, `auto_released`, `expired`, `refused`) |
| `aac_broker_refusals_total` | Counter by `reason` (`search`, `unknown_item`, `no_reason`, `replay`, `deny_listed`, `renamed`, `busy`, `identity_credential`, `other`) |
| `aac_broker_releases_total` | Relay reply counter by `outcome` (`sent`, `deny_sent`) |
| `aac_broker_approval_wait_seconds` | Histogram from receipt to decision or expiry for waiting item requests |
| `aac_broker_requests_waiting`, `aac_broker_requests_waiting_limit` | Gauges of waiting item requests and capacity |
| `aac_broker_windows_open`, `aac_broker_pairings`, `aac_broker_deny_list_entries` | Gauges of active windows, pairings and deny-list entries |
| `aac_broker_secret_requests_total` | Grant event counter by `outcome` (`held`, `approved`, `denied`, `expired`, `released`, `refused`). One request can be held, approved and then released. |
| `aac_broker_secret_grants_pending` | Gauge of live grant waiters |

Both expose `process_start_time_seconds`, a `build_info{version}` gauge
and a `metrics_refused_total` counter of rejected scrapes. The last two use
the process prefix (`boopie_` or `aac_broker_`).

## License

MIT. See [LICENSE](LICENSE).
