# Deploy the broker

[Handbook](../README.md) · [Reference](README.md) · [Installation](../install.md)

The broker listens on a unix socket. Only optional metrics use TCP. Run the
image below, the Helm chart, or the release binaries under the systemd units
further down. Either way it needs its credential files (three, plus one for
each notifier), a state directory of mode 0700, and the environment under
[Running](broker.md#running).

## Container

The image runs the broker as uid 65532 (`aac-broker`). It may start as root
to prepare state, socket permissions and private credential copies, then it
drops to that user and clears its capabilities. The image also
holds `boopie`, the console, at `/usr/local/bin/boopie`; the entrypoint runs
the broker.

Prepare the [Compose files, credentials and login gate](../self-hosting.md#configure)
before starting. Check the published HTTPS port is restricted to trusted devices.

```sh
docker build -t aac-broker .
docker compose up -d --build
```

`compose.yaml` is an example. Hostnames come from `.env`. The approver
email and password hash come from `caddy.env` (copy `.env.example` and
`caddy.env.example`; the steps are in
[self-hosting](../self-hosting.md)). Create `./secrets` (mode
0700, and not committed) with the files from [Credential files](broker.md#credential-files):
`items.json`, `identity`, `psks.json`, and the credential of each notifier
(`ntfy_token`, `slack_webhook_url` or `<name>.json`, see [Pushes](notifications.md)).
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

Each file may be sealed instead (`<name>.sealed`, see [Sealed credential files](sealing.md)). The entrypoint copies the sealed form, and `seal_key` when the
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
volume. [self-hosting](../self-hosting.md) is the walkthrough.
Do not publish the socket as a TCP port. `/healthz` may stay open for
monitoring. The image runs `aac-broker healthcheck` on `AAC_BROKER_SOCKET`.
It requires HTTP 200 and `audit writable: yes` (exit 0); `audit writable: no`
or a failed probe gives exit 1. Relay downtime alone is not unhealthy.

## Alternative login gates

Choose one `Caddyfile` and `compose.yaml` pair under `deploy/login-gates/`.
Prepare the files and approver list in the [login gate walkthrough](../self-hosting.md#login-gate)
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

## Broker identity

Use a fresh private directory and never overwrite an existing identity.
The key is stdout and the fingerprint is stderr. Do not pass
`-t`: stdout must not be a terminal, or the broker refuses to print the key.

```sh
(
  set -eC
  umask 077
  docker run --rm --log-driver none -i aac-broker init-identity > key.hex 2> fingerprint
)
```

`--log-driver none` keeps the key out of Docker's log.

`scripts/aac-broker-run` stays on the machine that runs commands. It is not in
the image.

If you set a container `user` of `65532:65532`, the entrypoint cannot fix
ownership. The state directory then has to already be mode 0700 and owned by
that uid, and the socket directory has to be writable by it.

## Kubernetes (Helm)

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

[The chart reference](../../deploy/helm/boopie/README.md) lists every value and the Secrets' keys.
Check rollout status and [test the gate](../install.md#protect-the-pages) before
admitting traffic. If rollout stalls, check the digest, required Secret keys,
volume claim and network policies. For a trial, uninstall the release, revoke
test credentials and account for the retained claims and Secrets separately.

## systemd socket activation

The same binary accepts one inherited unix socket (`LISTEN_FDS=1`) and then
ignores `AAC_BROKER_SOCKET`. A minimal pair of units follows. Adjust the
names, user and paths to suit; the details of each input are under [Running](broker.md#running).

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

Install each pair under `/etc/systemd/system/` on a systemd host. With the
service account and credential sources in place, reload units and start both:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now aac-broker.socket aac-broker.service
sudo env AAC_BROKER_SOCKET=/run/aac-broker/web.sock aac-broker healthcheck
```

Expect exit 0; [check relay status separately](../operations.md#check-health).
For the [console units](console.md#systemd-units) use `boopie.socket`,
`boopie.service`, `BOOPIE_SOCKET=/run/boopie/web.sock` and `boopie healthcheck`.
If the broker was skipped, check the `ConditionPathExists` paths. To retire
a test instance, disable and stop **both** socket and service with
`systemctl disable --now`, remove the test units and reload systemd. Preserve
audit history and revoke credentials before disposing of test state.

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
