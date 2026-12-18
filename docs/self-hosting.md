# Self-hosting

This walkthrough runs the approval broker, `aac-broker`. The image also
contains `boopie`, but Compose does not start the console or include the
secret-store CLI. See the [handbook](README.md) for the console, secret
releases and other deployment options.

`compose.yaml` starts three services:

- **aac-broker**, uid 65532. It listens on a unix socket and publishes no
  port. The entrypoint may start as root only to lock down the state
  directory, then it drops to that user and clears its capabilities.
- **caddy**, the login gate. It is the only service with a host port
  (`AAC_BROKER_PORT`, 443 unless you change it). It turns a basic-auth
  login into `X-Approver-Email`. The image is `caddy:2.11.9`, pinned by
  digest in `compose.yaml`.
- **postgres**, Postgres 19, as a sibling. The broker does not connect to
  it. No host port is published. The image is pinned by digest in
  `compose.yaml`.

Keep that published port on a LAN or a VPN. Do not forward it from your router.

You need:

- Docker with Compose v2
- A hostname that resolves to this host on every device that will open an
  approval link, including your phone
- One or more [notifiers](#notifiers) for approval pushes, for example an
  ntfy server you run or a private webhook
- The `aac` CLI on each machine that requests approval

See [credential formats](reference/broker.md#credential-files),
[pairing rules and page routes](reference/requests.md) and [image mounts](reference/deployment.md#container).

## Configure

The steps below use basic auth. For [OIDC or Tailscale](#login-gate), skip
`caddy.env` and password setup, prepare the same broker secrets, and use the
chosen recipe's Compose command **instead** of the default `up`.

From the repository root:

```sh
cp .env.example .env
cp caddy.env.example caddy.env
```

Edit `.env`. `AAC_BROKER_HOST` is a lowercase host and, only when it is not
443, a `:port`. No scheme and no path. The broker's origin is `https://`
plus that value, and push links use it, so the phone must open that exact
name. Caddy's site address is that same value, so it listens on the port
in the host (443 when there is none). `AAC_BROKER_PORT` is published on
the host and forwarded to that same port inside the container. Leave it
at 443 when the host has no port. When the host is `aac.example.com:8443`,
set `AAC_BROKER_PORT=8443`. If `.env` is absent, Compose uses the
example host, notifier, ntfy server, topic, and relay.

`AAC_APPROVER_EMAIL` and `AAC_APPROVER_HASH` go in `caddy.env`, not `.env`.
Compose reads `.env` while filling in `compose.yaml`. A bcrypt hash is
`$2a$14$` plus the salt and hash. When the salt starts with a letter,
Compose reads `$<salt>` as a variable, replaces it with nothing, and warns
on the terminal with part of the hash. Caddy then gets a short hash and
every login is rejected. `caddy.env` is loaded with `format: raw`, which
leaves those `$` signs alone. Caddy has no approver until that file exists.

`AAC_BROKER_NOTIFIERS` lists where pushes go, for example `ntfy,webhook`.
It defaults to `ntfy`. See [Notifiers](#notifiers) below.
`AAC_BROKER_NTFY_URL` is your ntfy server (`https://`, no trailing slash).
`AAC_BROKER_NTFY_TOPIC` is the topic. Both are needed only when ntfy is
listed. `AAC_BROKER_RELAY_URL` must start with
`wss://`. The example uses `wss://ap.lesspassword.dev`, the relay `aac` uses.
Replace it when the broker and every requester use a relay you run. An empty
value is not the same as leaving it unset: the broker rejects `""`.

`AAC_APPROVER_EMAIL` in `caddy.env` is the basic-auth username. It is stored
as the approver in the audit log. Add further users by editing `deploy/Caddyfile`.

Hash a password and paste the one line into `AAC_APPROVER_HASH` in
`caddy.env`. No quotes:

```sh
# caddy:2.11.9
docker run --rm -it caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7 caddy hash-password
```

## Secrets

`secrets/` is mode `0700` and is not committed. The broker files are
mounted read-only at `/credentials`. The entrypoint does not change that
mount. It copies them to `/run/aac-broker-private` only when that path is a
tmpfs. It empties the directory first, then installs each file mode `0400`,
owned by uid 65532. The copy is not a file on disk, and it is gone when the
container stops. `compose.yaml` mounts a tmpfs there. If the path is not a
tmpfs, nothing is copied and the broker reads `/credentials` directly: those
files have to be readable by uid 65532, and they stay where you put them,
including on disk.

`deploy/init-secrets.sh` creates the directory, an identity key, one
requester PSK named `laptop`, and `postgres_password`. It will not overwrite
those files. A local `cargo build --release --locked` is used when the
binary is already built. Otherwise the script builds the image and runs
`init-identity` with `--log-driver none`, so the key is not stored in
Docker's log. Do not allocate a terminal for that command: stdout must not
be a tty, or the broker refuses to print the key.

Then write the files the script cannot invent: `items.json`, and the
credential of each notifier you listed.

`secrets/items.json`, exactly one item. Replace the item id, the label, and
the secret. The id is what a requester passes to `aac-broker-run`.

```json
{"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37": {"label": "example item", "fields": {"password": "<secret>"}}}
```

`secrets/ntfy_token`, one line, the ntfy access token for that topic, when
ntfy is a notifier.

`secrets/slack_webhook_url`, one line, the Slack incoming webhook URL, when
Slack is a notifier. Mode `600`.

For each other selected notifier, write `secrets/<name>.json`, mode `600`.
See [Notifiers](#notifiers) for the file names and formats.

```sh
./deploy/init-secrets.sh
```

The script asks for the notifier files that `AAC_BROKER_NOTIFIERS` names, read
from the environment or from `.env` (default `ntfy`). Run it again after
writing `items.json` and those files if the first run stopped to ask for
them. The script prints the broker fingerprint.
`secrets/laptop.token` is `<psk hex>_<fingerprint>`. Copy that file to the
requester only. Deleting `secrets/identity` and generating another changes
the fingerprint, and every existing token stops working.

`secrets/postgres_password` is one line, mode `0400`. The script writes it
and does not print it. Postgres reads that file and nothing else from
`secrets/`. The entrypoint's copy step ignores it, so it is not a broker
credential.

A restart picks up edits to the broker files. The broker reads them once at
start.

### Sealed files (optional)

`secrets/` holds the broker's item and tokens in the clear, so a copy of that
directory, or a backup of the host, is a copy of them. Sealed files keep it
ciphertext. See [sealing rules](reference/sealing.md); this is the
compose setup.

Make the unseal key on the Docker host. With a TPM, encrypt it in the same
pipe so the private key is not written in the clear:

```sh
target/release/aac-broker seal-key 2> secrets/seal.pub \
  | systemd-creds encrypt --with-key=tpm2 --name=seal_key - /etc/credstore.encrypted/boopie.seal_key
```

Without a local build, the image has the same commands:
`docker run --rm --log-driver none -i aac-broker seal-key`, and
`docker run --rm -i aac-broker seal --to "$pub" <name>` with the value on
stdin. `--log-driver none` keeps the private key out of Docker's log.

Seal each file, including the credentials of the notifiers you use:

```sh
pub=$(cat secrets/seal.pub)
for f in items.json identity psks.json ntfy_token slack_webhook_url \
    gotify.json pushover.json matrix.json signal.json email.json webhook.json; do
  [ -f "secrets/$f" ] || continue
  target/release/aac-broker seal --to "$pub" "$f" < "secrets/$f" > "secrets/$f.sealed"
  chmod 600 "secrets/$f.sealed"
done
```

Then move the plain copies out of `secrets/`: the broker refuses to start
when a file is there in both forms. Once it starts with the sealed files,
delete the plain ones in a way that suits your disk (`shred` does little on
a copy-on-write or SSD filesystem). `seal.pub` is not a secret.

The key must not sit in `secrets/`, or a copy of that directory opens
everything again. Decrypt it at boot to a tmpfs on the host, for example
with a oneshot unit that runs before compose:

```ini
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/install -d -m 0700 /run/boopie-seal
ExecStart=/usr/bin/systemd-creds decrypt --name=seal_key /etc/credstore.encrypted/boopie.seal_key /run/boopie-seal/seal_key
ExecStop=/usr/bin/rm -f /run/boopie-seal/seal_key
```

Give it to the container as a compose secret, and tell the entrypoint where
it is. The commented lines in `compose.yaml` show this. The entrypoint copies
the key into the private tmpfs as `seal_key`, beside the sealed files.

```yaml
services:
  aac-broker:
    environment:
      AAC_BROKER_SEAL_KEY_FILE: /run/secrets/seal_key
    secrets:
      - seal_key
secrets:
  seal_key:
    file: /run/boopie-seal/seal_key
```

Without a TPM, `--with-key=host` still keeps the key encrypted at rest, but
its key is `/var/lib/systemd/credential.secret` on the same disk, so a full
backup holds both. See [rotation and recovery](operations.md#seal-credentials).

## Run

```sh
docker compose up -d --build
```

| Service | Published port | Reaches |
|---|---|---|
| `aac-broker` | none | Its unix socket, its selected notifiers, and the relay. Not Postgres. |
| `caddy` | `AAC_BROKER_PORT` (443 by default) | `aac-broker-sock` (`/run/aac-broker/web.sock`) |
| `postgres` | none | Other containers in this file, at `postgres:5432` |

The proxy must use `AAC_BROKER_SOCKET_GID`. In this file it is `1000`, and
Caddy is in that group. The socket directory is then setgid to that group
(mode `2710`). The socket is mode `0660`, so other users cannot open it.
Mount `aac-broker-sock` into the proxy only. Anything that can open the
socket can set `X-Approver-Email` itself. A leftover socket is replaced only
when nothing is listening on it. A socket that accepts a connection stops
startup, so a second broker cannot take a live socket.

State is the `aac-broker-state` volume at `/var/lib/aac-broker`, mode `0700`:
the audit log, `broker.lock`, the replay cache, the deny-list, and pairings.
`broker.lock` is empty. The process holds an exclusive lock on it for as
long as it runs, so a second broker cannot use this directory. The volume
is not shared with Caddy or Postgres.

Caddy uses a local CA (`tls internal`). Copy the root and trust it on each
device that opens the page, including the phone:

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt
```

To use a certificate you already have, replace `tls internal` in
`deploy/Caddyfile` with `tls /path/cert.pem /path/key.pem` and mount those
files into the Caddy container.

Check the broker. `relay connected: no` means the process is up and the relay
is not; the broker keeps retrying. `yes` means the relay connection is held.
The image health check tolerates either relay state but requires `audit
writable: yes`. If the last local write failed, check disk space and file
permissions; the next write retries automatically.

```sh
docker compose exec aac-broker healthcheck.sh
```

Open `https://<AAC_BROKER_HOST>/`. The browser asks for the basic-auth user.
A request that does not go through that login gets no `X-Approver-Email` and
is refused. `/healthz` stays open and reports relay and local audit status.

## Optional audit sinks

Uncomment either or both destinations under `aac-broker.environment` in
`compose.yaml`. For a private syslog CA, mount a readable PEM and set
`AAC_BROKER_AUDIT_SYSLOG_CA` to its path inside the container. For OTLP
put any authorization headers in `./secrets/audit_otlp_headers` (or its
`.sealed` form), never in the URL or environment. Recreate the broker to
pick up changes. Use a separate, access-controlled collector: it receives
the same sensitive metadata as the local log.

Run `docker compose exec --user aac-broker aac-broker aac-broker audit-verify`
to check the retained files. Compare the final sequence and head hash with
an independent copy at the same sequence. Keep `audit.lock` and the
`audit-ship-*.json` cursors in the private state volume. Restoring an older
volume can fork the chain; preserve both histories and check the collector
before resuming. See [audit verification and shipping](reference/audit.md#audit-verification-and-shipping) for
export format, outage events and retention limits.

## Login gate

Choose **one** gate. Anyone it admits can approve; membership in an identity
provider or a private network alone is not enough. Only Caddy may open
`web.sock`. Never hard-code `X-Approver-Email`, append a login to a client
header, or publish the socket through a second listener. The broker and
console reject missing, blank, repeated and comma-joined values. Both
alternative recipes pass only the authenticated identity and the form and
origin headers to the broker. Neither needs provider support in boopie.

Use current Docker Compose (2.30+). Run from the repository root, and use
**both** `-f` arguments for all operations with an override. Check `config`
and `ps` for unexpected published ports. Stop the old stack with its own
`down` before switching gates; don't use `-v` (that deletes state). Keep
`gate-secrets/` private, separate from `secrets/` which the broker mounts.
Never put keys in `.env`. Don't enable request, debug or callback URL logging.

### Basic auth (default)

`deploy/Caddyfile` takes one user from `caddy.env`. Caddy replaces any
`X-Approver-Email` the client sent with the authenticated username. Do not
also delete that header in the same `reverse_proxy` block: the delete runs
on the value just set. This is a password check, not a second factor.

### OIDC forward-auth

Use this if the phone can reach the site and a trusted OIDC issuer. Register
a confidential authorization-code client with PKCE (S256), nonce support
and exactly `https://example.com/oauth2/callback` as its redirect URI.
Replace `example.com` throughout with `AAC_BROKER_HOST`, including any port.
Use an issuer that supplies a verified, stable `email` and `email_verified`
claim and doesn't let users choose another person's address. The client
rejects `false` but a missing verification claim isn't proof of ownership.

1. Set `AAC_LOGIN_ISSUER` (the exact HTTPS issuer URL) and
   `AAC_LOGIN_CLIENT_ID` (the public client ID) in `.env`. Set the broker
   host and port as above. Keep this port on the LAN or VPN.
2. Create `gate-secrets/` with mode 0700. Write the client secret without a
   trailing newline to `client_secret` there. Put **only** allowed addresses
   in `approvers`, one per line (for example `approver@example.com`). The
   comparison is case-insensitive. Never add `--email-domain=*` or a domain
   alongside the file: these are alternative ways to get in.
3. In Bash, generate a fresh cookie key once, then make the three files
   readable only by the login container's uid (adjust for user namespaces):

   ```sh
   (
     set -eC -o pipefail
     umask 077
     openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n' > gate-secrets/cookie_secret
     chmod 400 gate-secrets/approvers gate-secrets/client_secret gate-secrets/cookie_secret
     sudo chown 65532:65532 gate-secrets/approvers gate-secrets/client_secret gate-secrets/cookie_secret
     docker compose -f compose.yaml -f deploy/login-gates/oidc/compose.yaml up -d --build
   )
   ```

Trust Caddy's local CA on the phone as above. oauth2-proxy listens only
inside Caddy's network namespace. Caddy sends a bodyless GET to `/oauth2/auth`
before forwarding the original request. The expanded `forward_auth` accepts
only a 202 with `X-Auth-Request-Email` to set `X-Approver-Email`. Never add
trusted IPs, skip-auth rules or bearer-token bypasses: even trusting loopback
would trust **every** request Caddy sends to the login service. A 401
starts login at `/oauth2/start` with a local return path, not the query or
POST body. Reopen the page before submitting again after a login.

The secure, HTTP-only `__Host-approvals` cookie has `SameSite=Lax` and a
**fixed one-hour lifetime** (`--cookie-expire=1h`, `--cookie-refresh=0`).
The server checks the signed timestamp on every request. Activity never
extends it. The first request after expiry goes back through the issuer. If
its own session is still active, this can be just a redirect. Otherwise the
approver has to finish signing in before the pending request expires.

| Event | When access stops |
|---|---|
| Remove an address from `approvers` and recreate `login` | Next request, even with an otherwise valid cookie. |
| Issuer disables an account and refuses new logins | At session expiry, within one hour. |
| Issuer unavailable | No new logins; existing sessions expire within one hour. |
| Stolen cookie, even if the client ignores `Expires` | At most one hour from issuance, not from theft. |
| Rotate `cookie_secret` and recreate `login` | All existing cookies are invalid immediately. |

An outage or account change alone **doesn't** block an existing session
within that window. `/oauth2/sign_out` clears the browser cookie, not the
issuer session or a stolen copy. For immediate revocation, edit the allowlist
or rotate the key, then load the new file:

```sh
docker compose -f compose.yaml -f deploy/login-gates/oidc/compose.yaml up -d --no-deps --force-recreate login
```

**Verify:** In a fresh browser, `/healthz` works and `/` requires login. A
forged `X-Approver-Email` or `X-Auth-Request-Email` must not change that.
Try an unlisted user (403), then follow a test approval link as a listed
user, deny it and check the audit identity. Sign out and retry in a fresh
browser. Stopping `login` must block the page, not bypass it.

For another forward-auth gateway (such as Authelia or Authentik), enforce
the same allowlist and verified identity there. For example, the equivalent
identity mapping for a gateway returning `Remote-Email` on success is
`copy_headers Remote-Email>X-Approver-Email` inside `forward_auth`. Do not
trust a client-supplied `Remote-Email`.

### Tailscale Serve identity headers

Use this when the phone is a user-owned device on a private tailnet. Enable
MagicDNS and HTTPS certificates. Restrict TCP 443 on the destination to
approvers with a tailnet grant; remove broader grants. Don't share the node
or enable Funnel. The certificate name is public in transparency logs.

1. In `.env`, set `AAC_LOGIN_NODE` to the short node name and
   `AAC_BROKER_HOST` to its full MagicDNS name (no scheme, port or path).
   Set `AAC_APPROVER_LOGINS` to exact, space-separated ASCII login names,
   for example `approver@example.com backup@example.com`. Use plain logins,
   not Caddy expressions, quotes within the list or wildcards. They are
   inserted into the Caddyfile as configuration. Matching is case-sensitive.
2. Write a short-lived, single-use enrollment key to `gate-secrets/auth_key`
   (directory 0700, file 0400, readable by container root). Start the stack:

   ```sh
   docker compose -f compose.yaml -f deploy/login-gates/tailscale/compose.yaml up -d --build
   docker compose -f compose.yaml -f deploy/login-gates/tailscale/compose.yaml exec login tailscale serve status
   ```

Serve substitutes the actual certificate name for `${TS_CERT_DOMAIN}` in
`serve/serve.json`. Check it matches the broker host exactly; correct `.env`
and recreate the stack if the name was disambiguated. HTTPS ends at Serve,
so no local CA is needed. No host port is published. Protect `gate-state`
like a credential: it holds node keys across restarts. Only Serve and Caddy
share the mode-0600 `gate.sock` on `gate-sock`. Anyone who can open it can
impersonate Serve. Don't replace it with a host loopback TCP port.

Serve strips incoming identity headers and supplies `Tailscale-User-Login`.
Caddy checks the whole login before mapping it. Missing identities (including
tagged sources), encoded non-ASCII logins and Funnel requests are refused
for approvals. This authenticates the device owner, not the person currently
using an unlocked device. Revoke a lost device in the tailnet immediately.

**Verify:** Check `serve status` for private HTTPS only. From a listed
device, open a test approval, deny it and verify the audit identity. From
an unlisted or tagged source, expect a network refusal or 403 even with
`Tailscale-User-Login: approver@example.com` and `X-Approver-Email` supplied
by the client. Only `/healthz` should work without identity on the tailnet.
The automated tests exercise Caddy at the socket; this real-device check
also verifies Serve's header stripping and your network policy.

## Postgres

Postgres 19 is in the same compose file so later boopie services have a
database beside the broker. This image's broker does not open a connection
to it, and the audit log stays in `aac-broker-state`.

- Image `postgres:19`, pinned in `compose.yaml` as
  `postgres:19@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e`.
  User `boopie`, database `boopie`.
- Password file `./secrets/postgres_password`, mounted only at
  `/run/secrets/postgres_password`.
- No published port. Another container in this file uses `postgres:5432`.
- Data is the `postgres-data` volume, mounted at `/var/lib/postgresql`
  (Postgres 18 and newer keep the files under a versioned directory there).

A backup of that volume plus `secrets/postgres_password` is a copy of the
database. A backup of `secrets/` is also a copy of the broker's item, unless
the files are sealed (see *Sealed files* above). Rotate the item to retire an
old copy.

## Requesting

On the requester, install `aac` and the token. The token file must be mode
`600` or stricter. `AAC_BROKER_PROXY_URL` is `AAC_BROKER_RELAY_URL` from
`.env`. `scripts/aac-broker-run` stays on that machine. It is not in the image.

```sh
mkdir -p ~/.aac-broker
install -m 600 laptop.token ~/.aac-broker/pair-token
AAC_BROKER_PROXY_URL=wss://ap.lesspassword.dev \
  ./scripts/aac-broker-run --id "<item id>::<reason>" --env VAR=password -- sh -c 'test -n "$VAR"'
```

This test checks that the variable is set without printing its value.
Replace `<item id>` with the key in `secrets/items.json`. The reason is shown on the
page and in the push. Approve or deny from the phone. The link in the push is
`https://<AAC_BROKER_HOST>/r/...`.

Rotating that requester means a new line in `secrets/psks.json` and a restart
of the broker. Removing the old PSK is the revoke.

## Notifiers

Each push goes to every notifier in `AAC_BROKER_NOTIFIERS`, and the broker
needs at least one. Pushes name the requester, the item label, and the
reason, with a link to the page. They do not contain the secret. A notifier
that fails or is slow does not stop the others, and does not hold up a
request: each has its own small queue and timeout.

| `AAC_BROKER_NOTIFIERS` | Needs |
|---|---|
| unset, or `ntfy` | `AAC_BROKER_NTFY_URL`, `AAC_BROKER_NTFY_TOPIC`, `secrets/ntfy_token` |
| `slack` | `secrets/slack_webhook_url` |
| `gotify`, `pushover`, `matrix`, `signal`, `email`, `webhook` | One private file per selection: `secrets/gotify.json`, `secrets/pushover.json`, `secrets/matrix.json`, `secrets/signal.json`, `secrets/email.json`, `secrets/webhook.json` respectively |

Combine names with commas. For example, set `AAC_BROKER_NOTIFIERS=email,webhook`
in `.env`, then write `secrets/email.json` and `secrets/webhook.json` using the
[one-line examples](reference/broker.md#json-notifier-credentials-both-binaries).
The console uses `BOOPIE_NOTIFIERS` and the same files in its own credentials
directory. Only selected files are read. Use `.sealed` instead of plain files
if desired. Restart after changes and revoke replaced credentials.

Choose only destinations you trust with requester names, reasons, page URLs
and console paths and queries. Check membership, retention and previews.
Use HTTPS endpoints without redirects, an unencrypted private Matrix room,
a protected Signal bridge with a registered sender, or authenticated implicit
TLS for SMTP. See [delivery details and limits](reference/notifications.md). A
message only links to the page: never give a receiver approval privileges.

### ntfy

Pushes are plain text. Run ntfy yourself. Pointing the broker at a public
ntfy server would send those approval notices, and the link, to whoever runs
it.

Create a user, a token, and write access to the topic, then put the token in
`secrets/ntfy_token` and restart the broker. The ntfy docs cover `ntfy user`,
`ntfy token`, and `ntfy access`.

### Slack

Pushes are Slack messages with an **Open** button that links to the page.
Approve and deny on the page as before. Slack has no approve or deny button,
because that would need a public endpoint for Slack to call.

1. Create a Slack app for your workspace, turn on **Incoming Webhooks**, and
   add a webhook for the channel approvals should go to. Use a private channel
   that only approvers are in. Leave **Interactivity** off.
2. Write the webhook URL to `secrets/slack_webhook_url`, one line, mode `600`.
   Check for the `hooks` subdomain of Slack's public domain and a `/services/`
   path (`https://hooks.example.com/services/...` is a placeholder). The host
   is configurable; only HTTPS without user info or fragments is accepted.
   Do not put the URL in `.env`.
3. Set `AAC_BROKER_NOTIFIERS=slack` in `.env`, or `ntfy,slack` to keep ntfy as
   well, and restart the broker.

Anyone with the URL can post as the app. Check the origin before signing in:
only sign in at your own approval page. To rotate, revoke the old webhook,
generate a new one, replace the credential file and restart the broker (and
the console if it uses the same webhook).

High-priority pushes start with 🚨. Set `AAC_BROKER_SLACK_MENTION=here` to
add `@here` to those pushes only. Requester text is escaped and sent as plain
text, not markup. Approval prompts go ahead of informational notices. Repeated
immediate denials share the audit throttle, including for ntfy.

Slack receives what an ntfy server would: requester names, labels, reasons,
page links and, for console prompts, request paths and **query strings**.
Slack keeps messages according to workspace retention settings. Use ntfy alone
if those details must stay on your servers. The notifier honors `HTTPS_PROXY`;
a CONNECT proxy sees the host and port, not the webhook path or the message,
unless it intercepts TLS.

Slack rate-limits webhooks. When it answers 429, the broker waits for the
`Retry-After` it sends (at most 30 s) and tries that push once more. Failures
are logged as `push failed: slack ...` with the status only, never the URL. A
`404 (no_service)` or `403` means the webhook was removed or revoked: write a
new one to `secrets/slack_webhook_url` and restart.

## Relay

The default relay is Bitwarden's public one. To run your own, use `ap-proxy`
from the [agent-access](https://github.com/bitwarden/agent-access) repository,
serve it as `wss://` (it has no TLS of its own), set `AAC_BROKER_RELAY_URL`,
and point every requester's `AAC_BROKER_PROXY_URL` at the same URL. The relay
has no authentication. Keep it on the LAN or VPN as well.

## Upgrade

```sh
git pull
docker compose up -d --build
```

The state volume, the Postgres volume, and `secrets/` stay. A new identity is
not generated unless you delete `secrets/identity` and run
`deploy/init-secrets.sh` again.

Binaries installed from a release with `install.sh` update with
`boopie update`, which checks the release signature first (see [signed updates](reference/downloads.md#boopie-update)).

## systemd

The same binary runs under systemd without this image. It can inherit one
unix socket (`LISTEN_FDS=1`) instead of binding `AAC_BROKER_SOCKET`. See the [example units](reference/deployment.md#systemd-socket-activation). Use one packaging on a host. Only optional
[metrics](reference/metrics.md) open a TCP port. For the image, set
`AAC_BROKER_METRICS_BIND` in Compose and add a private `secrets/metrics_token`
(or its sealed form). Scrape loopback from the same network namespace;
do not publish that port.

`require_dir` refuses a symlinked `STATE_DIRECTORY`, so a `DynamicUser=`
unit will not start. The state directory has to be a real directory.
