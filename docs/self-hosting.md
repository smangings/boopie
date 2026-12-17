# Self-hosting

This repository today is the approval broker, `aac-broker`. The image runs
that broker. Pulling secrets to run commands, and hosting MCP servers, are
not in this image yet.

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
- An ntfy server you run, reached over HTTPS, and a token for one topic
- The `aac` CLI on each machine that requests approval

Credential shapes, pairing rules, and the page's routes are in the
[README](../README.md). This file is how to run the compose file.

## Configure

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
example host, ntfy server, topic, and relay.

`AAC_APPROVER_EMAIL` and `AAC_APPROVER_HASH` go in `caddy.env`, not `.env`.
Compose reads `.env` while filling in `compose.yaml`. A bcrypt hash is
`$2a$14$` plus the salt and hash. When the salt starts with a letter,
Compose reads `$<salt>` as a variable, replaces it with nothing, and warns
on the terminal with part of the hash. Caddy then gets a short hash and
every login is rejected. `caddy.env` is loaded with `format: raw`, which
leaves those `$` signs alone. Caddy has no approver until that file exists.

`AAC_BROKER_NTFY_URL` is your ntfy server (`https://`, no trailing slash).
`AAC_BROKER_NTFY_TOPIC` is the topic. `AAC_BROKER_RELAY_URL` must start with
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

`secrets/` is mode `0700` and is not committed. The four broker files are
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

Then write the two files the script cannot invent.

`secrets/items.json`, exactly one item. Replace the item id, the label, and
the secret. The id is what a requester passes to `aac-broker-run`.

```json
{"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37": {"label": "example item", "fields": {"password": "<secret>"}}}
```

`secrets/ntfy_token`, one line, the ntfy access token for that topic.

```sh
./deploy/init-secrets.sh
```

Run it again after writing `items.json` and `ntfy_token` if the first run
stopped to ask for them. The script prints the broker fingerprint.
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
ciphertext. The README's *Sealed credential files* has the rules; this is the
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

Seal each file:

```sh
pub=$(cat secrets/seal.pub)
for f in items.json ntfy_token identity psks.json; do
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
backup holds both. Rotation and recovery are in the README.

## Run

```sh
docker compose up -d --build
```

| Service | Published port | Reaches |
|---|---|---|
| `aac-broker` | none | Its unix socket, ntfy, and the relay. Not Postgres. |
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
before resuming. See *Audit verification and shipping* in the README for
export format, outage events and retention limits.

## Login gate

`deploy/Caddyfile` is HTTP basic auth, one user, taken from `caddy.env`. The proxy
replaces any `X-Approver-Email` the client sent with the authenticated
username. Do not also delete that header in the same `reverse_proxy` block:
the delete runs on the value just set, and the broker then sees no approver.

To use an identity provider instead, replace the `basic_auth` block with that
provider's forward-auth, and still set the upstream header from the
authenticated user only. For Authelia that is `Remote-Email`:

```
handle {
	forward_auth authelia:9091 {
		uri /api/authz/forward-auth
		copy_headers Remote-Email
	}
	reverse_proxy unix//run/aac-broker/web.sock {
		header_up X-Approver-Email {http.request.header.Remote-Email}
	}
}
```

Do not hard-code the header to a constant. Anyone who could open the port
could then approve.

TODO: introduce a login-gate trait. boopie only reads the approver header a
proxy sets. Still missing: native OIDC in boopie, and documented
forward-auth setups for Authelia, Authentik, oauth2-proxy, and Caddy with an
OIDC plugin.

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
  ./scripts/aac-broker-run --id "<item id>::<reason>" --env VAR=password -- <command>
```

`<item id>` is the key in `secrets/items.json`. The reason is shown on the
page and in the push. Approve or deny from the phone. The link in the push is
`https://<AAC_BROKER_HOST>/r/...`.

Rotating that requester means a new line in `secrets/psks.json` and a restart
of the broker. Removing the old PSK is the revoke.

## ntfy

The broker will not start without `AAC_BROKER_NTFY_URL`, a topic, and
`secrets/ntfy_token`. Pushes are plain text: requester name, item label, and
reason. They do not contain the secret. Run ntfy yourself. Pointing the broker
at a public ntfy server would send those approval notices, and the link, to
whoever runs it.

Create a user, a token, and write access to the topic, then put the token in
`secrets/ntfy_token` and restart the broker. The ntfy docs cover `ntfy user`,
`ntfy token`, and `ntfy access`.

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
`boopie update`, which checks the release signature first (see *Download a
release* in the README).

## systemd

The same binary runs under systemd without this image. It can inherit one
unix socket (`LISTEN_FDS=1`) instead of binding `AAC_BROKER_SOCKET`. The unit
shape is in the README. Use one packaging on a host. Only optional
[metrics](../README.md#metrics) open a TCP port. For the image, set
`AAC_BROKER_METRICS_BIND` in Compose and add a private `secrets/metrics_token`
(or its sealed form). Scrape loopback from the same network namespace;
do not publish that port.

`require_dir` refuses a symlinked `STATE_DIRECTORY`, so a `DynamicUser=`
unit will not start. The state directory has to be a real directory.
