# Install and operate the services

[Handbook](README.md) · [First request](first-request.md) · [Health checks](operations.md)

## Install the binaries

For the code in this checkout, use a trusted source tree, Rust 1.94.1 or
later and the platform build dependencies (on Debian, include `pkg-config`
and `libssl-dev`). From the root:

```sh
cargo build --locked --release --bins
export PATH="$PWD/target/release:$PATH"
boopie --version
aac-broker --version
```

Build once, then install the needed executable in a trusted directory. Do
not run Cargo as the service user or point a privileged service at a
requester-writable checkout. The wrapper and `aac` are separate [requester
requirements](broker.md#request-an-item).

**Check for an actual signed release before choosing a download.** The
[public key file](../release/public-key.pem) in this checkout is a placeholder,
not a trust anchor. The release workflow targets Linux x86-64/arm64 (glibc
2.35+, OpenSSL 3) and Intel/Apple silicon macOS (not notarized). Don't assume
an image or tag exists or that a version example is current.

For a published version, use the [installer or archive instructions](reference/downloads.md).
Inspect `install.sh` first. It needs awk, curl and OpenSSL 3. Set
`BOOPIE_VERSION` to pin, `BOOPIE_INSTALL_DIR` for the destination (default
`~/.local/bin`, or `/usr/local/bin` for root) and `BOOPIE_BINARIES` for a
space-separated subset (default both). `BOOPIE_RELEASE_URL` changes the
mirror; `BOOPIE_VERIFY_ATTESTATION=1` adds a `gh` provenance check. Use only
an independently authenticated release public key (`BOOPIE_RELEASE_KEY_FILE`
if not embedded). Verify the signed checksums **before** extracting archives;
the archive also contains the wrapper. A missing key or failed signature is
a stop, not a reason to skip verification. Maintainers: [release procedure](releasing.md).

## Run the services

| Packaging | What starts and what to supply |
| --- | --- |
| [Compose walkthrough](self-hosting.md#configure) | Docker Compose 2.30+; the image entrypoint starts the broker, **not** the console. Set `.env`, prepare the gate and `secrets/`, then follow [Run](self-hosting.md#run). The gate alone publishes HTTPS by default. The [Postgres sibling](self-hosting.md#postgres) has its own volume and password; neither service uses it for state or secrets. |
| Native or Linux systemd | Run `aac-broker` and/or `boopie` with **no arguments**. Adapt the [broker units](reference/deployment.md#systemd-socket-activation) and [console units](reference/console.md#systemd-units). Remove unused example credential loads. Enable the services as well as sockets: the broker needs the relay and the console needs the proxy even before a page visit. Supply a separate HTTPS login gate. |
| [Kubernetes chart](../deploy/helm/boopie/README.md) | Broker on, console off by default. Set each enabled origin, credentials Secret names, gate Secret and notifier settings; for `console.enabled`, supply `console.trust` or `console.existingTrustConfigMap`. Verify and pin the **image index digest** before `helm install`. No secret values in Helm values. One replica per component; a gate sidecar fronts each page. Allow only the TLS ingress in `networkPolicy.gateFrom` and trusted agents in `networkPolicy.proxyFrom` (both default empty). Use an enforcing CNI and encrypt the plain hops separately. |

Both binaries need these inputs in **their own** environment:

- `STATE_DIRECTORY`: real absolute directory, service-owned, mode `0700`.
  One writer per directory. Don't share state, follow symlinks (including
  parents), use `..`, or remove live lock files. Use a fixed service user.
- `CREDENTIALS_DIRECTORY`: separate protected mount per service. Prefer
  regular single-link files owned by that user, `0400` or `0600`. Put values
  here, **not** in trust JSON or command arguments. See [sealing](operations.md#seal-credentials).
  Compose copies broker files to a private tmpfs for uid 65532; without it,
  mounted files must already be readable by that uid. The chart's init
  container copies Secret keys into memory as regular files. Neither stock
  image setup supplies the [secret-store CLI](broker.md#connect-a-secret-store).
- `AAC_BROKER_ORIGIN` or `BOOPIE_ORIGIN`: exact browser origin, e.g.
  `https://approvals.example.com`, lowercase host, non-default port if any,
  no path or trailing slash. Use distinct origins: both pages own `/`.
- `AAC_BROKER_SOCKET` or `BOOPIE_SOCKET`: absolute Unix page socket path in
  an existing directory. Set the corresponding `_SOCKET_MODE` if needed
  (default `660`, octal `600`–`666`, no execute bits). Give the gate group
  access, not the world. Compose uses `AAC_BROKER_SOCKET_GID`. One inherited
  Unix stream socket (`LISTEN_FDS=1`) replaces binding; configure permissions
  in the socket unit instead. Probes still need the socket path.

**Broker:** add [one item, identity and requester keys](broker.md), a
[notifier](#send-notifications) and optionally `AAC_BROKER_RELAY_URL`.
[Full broker inputs](reference/broker.md#running).

**Console:** set `BOOPIE_CONFIG` to the [trust file](console.md) and
`BOOPIE_PROXY_BIND` to a specific IP and port (no wildcard or default).
Use loopback or an encrypted private network: this listener is **plain HTTP**.
The chart defaults to the pod IP and port 10255. Configure the strictly local
`BOOPIE_ADMIN_SOCKET` before rollout: it's optional at startup but **required
for emergency resume**. Decide whether to [share pause control with the
broker](operations.md#pause-and-recover) before initializing state.
[Full console inputs](reference/console.md).

For [process-bound runs](process-runs.md#operator-setup), configure a
separate `BOOPIE_RUN_SOCKET` on Linux and restart. Keep its directory
separate from both admin sockets. It's off by default.

Two other opt-ins need a restart: [session issuance](console.md#obtain-a-session-over-https)
adds a private HTTPS listener; [HTTPS interception](proxy.md#use-an-https-client)
adds authenticated CONNECT on the proxy. Don't reuse their keys or assume
one protects the other.

## Protect the pages

A process with page socket access can impersonate an approver. Share it
**only** with the gate. Authenticate and authorize on every request, strip
client identity claims and set exactly one `X-Approver-Email` from the
login. Never trust a constant header. The console gate admits operators
who can issue sessions, manage machines, pause releases and connect apps,
not just approve one call. [Vault lists](approvals.md#who-can-vote) aren't
an admin boundary. For two-person votes use distinct accounts with one
stable identity per person; a single shared Basic login won't work.

| Gate | Setup and revocation |
| --- | --- |
| [Basic auth](self-hosting.md#basic-auth-default) | Default Compose gate: `AAC_APPROVER_EMAIL` and bcrypt `AAC_APPROVER_HASH` in raw `caddy.env`, not `.env`. Trust the local CA on each device. Change the password hash and recreate the gate to revoke. No second factor. |
| [OIDC forward-auth](self-hosting.md#oidc-forward-auth) | Use the override, a verified email claim, exact `/oauth2/callback`, explicit allowlist and private client and cookie secrets. Fixed one-hour cookie, no refresh. Disabling the issuer account alone need not end an existing session. Remove the address or rotate the cookie key and recreate `login`. |
| [Private network identity](self-hosting.md#tailscale-serve-identity-headers) | The Serve override needs private HTTPS, exact login names and restricted device access. No host ports. Protect node state and the internal socket. Revoke lost devices at once; this identifies their owner, not whoever unlocked them. |

The overrides are broker Compose recipes, not automatic console gates. Use
one at a time, with both Compose files on every command. Before switching,
stop the old stack without deleting volumes. Keep gate credentials separate
from broker credentials. The [chart gate](../deploy/helm/boopie/README.md#the-login-gate)
can also be replaced.

**Test before granting access:** `/healthz` can be open, but `/` must require
login even with a forged approver header. Try an unlisted identity. Then
sign in as an allowed approver, deny a harmless test and verify the audit
identity. If a bypass works, take the gate offline and fix it before retrying.

## Send notifications

Use `AAC_BROKER_` or `BOOPIE_` plus these suffixes. The broker requires a
notifier and defaults to `ntfy`. The console is quiet by default, but enables
ntfy when both ntfy variables are supplied (only one is a startup error).
Set `NOTIFIERS` to a comma-separated list, e.g. `BOOPIE_NOTIFIERS=email,webhook`.
Every selected destination gets prompts; this isn't per-vault routing.
Use the binary's environment settings, not arbitrary names in the chart's
ntfy fields.

- ntfy: set `NTFY_URL` (HTTPS, no trailing slash) and `NTFY_TOPIC` (e.g.
  `approvals`); give `ntfy_token` write access to that topic. Restrict readers.
- Slack: put the HTTPS incoming webhook URL in `slack_webhook_url`, not the
  environment. Use a private channel, no interactivity. `SLACK_MENTION=here`
  adds a mention on high priority only; default none.

For each of the following supply `<name>.json` in the service credentials
directory. Use the [one-line templates](reference/broker.md#json-notifier-credentials-both-binaries),
not environment variables for secrets. Use a service-owned private regular
file (`0600`, up to 4096 bytes), or its sealed form, never both. An unknown
field, duplicate or empty selection, or invalid selected file stops startup.

| Name | Check before enabling |
| --- | --- |
| `gotify` | HTTPS message endpoint and dedicated application token. |
| `pushover` | HTTPS messages endpoint, application token and user key. Links over 512 bytes are omitted. |
| `matrix` | HTTPS homeserver, room ID and joined account token. Dedicated private **unencrypted** room only. Unreadable or encrypted room state stops delivery. Stop the sender before changing encryption. |
| `signal` | Operator-controlled HTTPS bridge at `/v2/send` with bearer authentication, registered sender and fixed recipients. The bridge reads plaintext. |
| `email` | Authenticated SMTP with implicit TLS (typically 465), one sender and recipient. No STARTTLS fallback. Mail systems can read the message. |
| `webhook` | Exact secret HTTPS URL accepting JSON POST and returning 2xx. Treat `title`, `body`, `priority` and optional `click` as untrusted data, not markup or commands. |

HTTP destinations require HTTPS and don't follow redirects. The six JSON
senders shorten titles/bodies to 240/1024 bytes. [Delivery details](reference/notifications.md).
Restart or recreate the service. Trigger a test and check **each** destination
and the link origin. Prompts can include reasons, names, links, paths and
query data. Keep secrets out of these fields and consider provider retention.
A push is a link, not approval authority. Delivery is asynchronous: each
sender has a 32-entry queue, a 10-second timeout and one retry on 429.
If a push is missing, check the page, sender status in stderr, topic access,
`HTTPS_PROXY` and revoked webhooks. See [provider setup](self-hosting.md#notifiers).
To disable a sender remove it from the list, remove unused settings/files
and restart. Before silencing the console, retire canaries and stop relying
on connect prompts, then unset the list and both ntfy settings. Revoke unused
tokens at the provider.

## Upgrade or roll back

1. Record both versions and save the configuration. [Back up state and keys](operations.md#back-up-and-restore).
   Read migration notes: use real state paths, check [template, rate and grant changes](console.md#change-a-running-policy),
   and upgrade the broker before using aliases, bundles or stdout reads.
   Upgrade clients too: the broker masks older command previews, but an old
   client can still send raw arguments. Restart discards pending secret grants;
   startup must be able to clean their old files. In chart
   values use `broker.notifier` and `console.notifier`, not the older `ntfy` keys.
2. Test the new binary against your policy. For signed installs run
   `boopie update --check`, then `boopie update` with the same trusted key
   and mirror options. It updates itself and a sibling `aac-broker`, not the
   wrapper. See [verification and recovery](reference/downloads.md#boopie-update).
   Run one updater at a time. Restart the affected services.
3. For source builds replace the binaries from the chosen revision. For
   [Compose](self-hosting.md#upgrade) rebuild/recreate; for Helm use `helm upgrade`
   with a verified digest. After Secret rotation restart every affected
   Deployment and check rollout status. Old copies work until processes stop.
4. Verify versions, [local health](operations.md#check-health), gate rejection,
   policy previews and a harmless approval. On failure stop traffic, preserve
   logs and restore a known-compatible binary/image **and** config. An explicit
   `--version` can downgrade; never trust an older release implicitly. Don't
   roll back state blindly: a snapshot may reinstate revoked access. Keep
   volumes (`down` without `-v`; Helm retains PVCs) until recovery is verified.

**Before downgrading:** isolate traffic and stop issuance. Compare the target's
state formats first. Older consoles can't read [metered state](reference/spend.md);
don't erase it or lower recovery/reset counters. Versions predating machine
usage tracking reject `machines.json` rows with `usage`: [revoke those keys](reference/sessions.md)
on the current console and provision replacements only after rollback.
Versions predating machine issuance reject
`sessions.json` rows with `machine_id`. Revoke machines to remove rows, or end
the sessions and wait for the current console's seven-day purge; verify no such
rows remain. Remove `readable` even if `false` for older brokers. Check both
configs for unsupported fields, notifier files and reserved variable mappings.
Never strip protections to make a parser happy: withdraw affected access first.
An old binary may ignore a pause, bypass scope or quorum, or lack a body
check. Keep traffic isolated until equivalent restrictions are independently
verified. Withdraw client trust before retiring an interception CA.
