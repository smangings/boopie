# Broker configuration

[Handbook](../README.md) · [Reference](README.md) · [Use the broker](../broker.md)

## Running

The broker refuses to start unless all of this holds. Paths are absolute, must
not contain `..`, and must not be symlinks.

| Input | What |
|---|---|
| Socket | Either `LISTEN_FDS=1` (one inherited unix stream socket; `AAC_BROKER_SOCKET` is then ignored) or `AAC_BROKER_SOCKET` (an absolute path this process binds). Any other `LISTEN_FDS` count is an error. A leftover socket is replaced only when nothing is listening on it. A socket that accepts a connection stops startup. A symlink or any other file is left alone and startup fails. The parent directory must already exist. This listener never serves TCP. |
| `AAC_BROKER_METRICS_BIND` | Optional separate `ip:port` for [metrics](metrics.md). Requires `metrics_token`. |
| `AAC_BROKER_SOCKET_MODE` | Optional octal mode for a socket this process binds, from 600 to 666, no execute bit. Default 660. Ignored when a socket is inherited. The proxy must use `AAC_BROKER_SOCKET_GID` rather than a mode that lets other users connect. |
| `AAC_BROKER_SOCKET_GID` | Optional. Read by the container entrypoint, not by the binary: the proxy's numeric group id. The socket directory becomes setgid to that group. |
| `AAC_BROKER_SEAL_KEY_FILE` | Optional. Read by the container entrypoint, not by the binary: an absolute path to the unseal key, copied into the private tmpfs as `seal_key`. |
| `$CREDENTIALS_DIRECTORY` | One directory with the files below: `items.json`, `identity`, `psks.json`, and the credential of each notifier in use. Any missing or malformed file stops startup. The image mounts this at `/credentials`. |
| `AAC_BROKER_AUDIT_SYSLOG`, `AAC_BROKER_AUDIT_SYSLOG_CA` | Optional syslog destination and private CA. See [Audit verification and shipping](audit.md#audit-verification-and-shipping). |
| `AAC_BROKER_AUDIT_OTLP_URL` | Optional HTTPS logs endpoint. See [Audit verification and shipping](audit.md#audit-verification-and-shipping). |
| `BOOPIE_CONTROL_DIRECTORY` | Optional absolute private directory shared with the console for the [kill switch](pause.md). Contains `kill-switch.json`, `kill-switch.commit`, `kill-switch.writer` and optionally `kill-switch.staged`. Never share the state directories. |
| `$STATE_DIRECTORY` | One directory, no group or other access (mode 0700). Holds `kill-switch.binding` when using shared control. The image uses `/var/lib/aac-broker`. `require_dir` refuses a symlinked `STATE_DIRECTORY`, so a `DynamicUser=` unit won't start. |
| `AAC_BROKER_ORIGIN` | Required. The page's public origin, exactly as a browser sends it in `Origin`: `https://` + lowercase host (and `:port`), no path, no trailing `/`. Every POST must carry it, and push links start with it. |
| `AAC_BROKER_APPROVAL_SCHEDULE` | Optional JSON [approval schedule](scheduling.md) for items and secret grants. |
| `AAC_BROKER_NOTIFIERS` | Optional. The primary notifiers pushes go to, comma-separated, lowercase: `ntfy`, `slack`, `gotify`, `pushover`, `matrix`, `signal`, `email`, `webhook`. Default `ntfy`, so a setup from before this setting works unchanged. Only these and an optional scheduled backup are started. Other settings and files are ignored. See [Pushes](notifications.md). |
| `AAC_BROKER_NTFY_URL` | Required when ntfy is a notifier. The ntfy server, `https://` only, no trailing `/` (a path is allowed, e.g. `https://example.com/ntfy`). |
| `AAC_BROKER_NTFY_TOPIC` | Required when ntfy is a notifier. The topic approval pushes go to: 1-64 of `A-Z a-z 0-9 _ -`. |
| `AAC_BROKER_SLACK_MENTION` | Optional, Slack only. `here` adds `@here` to high-priority pushes. Unset or empty, nobody is mentioned. |
| `AAC_BROKER_RELAY_URL` | Optional, must start with `wss://`. Default `wss://ap.lesspassword.dev`, the same relay `aac` uses. |

The default notifier choice is `ntfy`, not a configured destination. A
missing or malformed required setting stops startup and names the variable.

Startup and errors go to stderr (the container log, or the journal) without
secrets or long hex runs.

## Credential files

All read once at start. Errors name the file, never its content. Any of them
can be supplied sealed as `<name>.sealed` (see [Sealed credential files](sealing.md)).

### `items.json`

Exactly one item. The ID is 1-64 letters, digits or `-`; the label 1-128
characters; field names are any of `username`, `password`, `totp`, `uri`,
`notes`, each non-empty.

```json
{"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37": {"label": "example item (agent token)", "fields": {"password": "<token>"}}}
```

### `ntfy_token`

When ntfy is a notifier. The raw ntfy access token, one line (a trailing
newline is fine), 1-256 visible ASCII characters. Sent as
`Authorization: Bearer <token>`.

### `slack_webhook_url`

When Slack is a notifier. The incoming webhook's URL, one line (a trailing
newline is fine), 1-2048 visible ASCII characters. It must start with
`https://`, and must not carry a user name, a password or a `#fragment`. The
host is not fixed. Expect the `hooks` subdomain of Slack's public domain
and a `/services/` path, for example `https://hooks.example.com/services/...`.
Anyone holding the URL can post to that channel, so it is a credential: it is
never an environment variable, and it is not logged, pushed or shown. Errors
about it say what is wrong without quoting it.

### JSON notifier credentials (both binaries)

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
and revoking the old credential. See [Pushes](notifications.md) for the transport,
routing and privacy requirements.

### `audit_otlp_headers` (optional, both binaries)

Collector authorization for OTLP only, read at startup. One to eight distinct
`Name: value` lines, visible ASCII, LF separators, optional final LF, at most
4096 bytes total. For example `Authorization: Bearer <collector token>`.
No blank lines, CR, folded values, host or framing overrides. Give the service
user a private regular file (mode 0400 or 0600), or use
`audit_otlp_headers.sealed` and `seal_key`. Do not use it as a service credential.

### `identity`

The broker's identity key: lowercase hex of the key's COSE encoding (an Ed25519
key from `ap-proxy-protocol`'s `IdentityKeyPair::to_cose()`). Surrounding
whitespace is ignored. Make one with [`init-identity`](pairing.md#aac-broker-init-identity).

### `psks.json`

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
provide the [identity registry and matching `identity_psks.json`](identities.md)
and [configure the secret-store reader](readers.md). The registry holds hashes;
`identity_psks.json` holds **live pairing keys**, not the values to be released.
