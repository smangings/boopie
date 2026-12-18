# Console files and environment

[Handbook](../README.md) · [Reference](README.md) · [Installation](../install.md)

## Credential directory

Keep console credentials separate from the broker's item, identity and PSKs.
A service credential, `mint.key` or OAuth `client_secret` can use a `value_file`:
a filename, not a path. Supply 1–4096 bytes of visible ASCII in a private
file unreadable by group or others. The console checks each file at startup
and reads it again when needed, then drops the value. A missing or unreadable
file stops startup. Alternatively [seal the file](sealing.md) as `<name>.sealed`
and provide `seal_key`; it must open at startup and on each use.

Also supply the selected [notifier credentials](notifications.md) and any
reader credentials. Restart after rotating notifier credentials or any files
copied at startup.

When any service, `mint.key` or OAuth app's `client_secret` names a `secret`, the
console needs `bws_token` in `CREDENTIALS_DIRECTORY` and `BOOPIE_BWS_PROJECT`,
or a `default` in [the reader file](readers.md#choosing-secret-store-readers).
A trust file with no `secret` does not initialize a reader.

## Environment

| Variable | Purpose |
|---|---|
| `BOOPIE_ORIGIN` | Exact origin of the admin page, for example `https://boopie.example.com` |
| `BOOPIE_PROXY_BIND` | Specific `ip:port` for the proxy |
| `BOOPIE_METRICS_BIND` | Optional separate `ip:port` for [metrics](metrics.md). Requires `metrics_token`. |
| `BOOPIE_ISSUER_BIND` | Optional specific `ip:port` for the separate [HTTPS session issuer](sessions.md). Off when unset. |
| `BOOPIE_ISSUER_CERT_FILE` | Required when the issuer is enabled. Absolute path to the private PEM certificate chain file, leaf first. |
| `BOOPIE_ISSUER_KEY_FILE` | Required when the issuer is enabled. Absolute path to the matching unencrypted PEM private key file. |
| `BOOPIE_CONFIG` | Path to the trust JSON. `boopie config` reads it when `--config` is not given |
| `BOOPIE_CONTROL_DIRECTORY` | Optional absolute private directory for the [kill switch](pause.md). Holds `kill-switch.json`, `kill-switch.writer`, `kill-switch.commit` and temporary `kill-switch.staged`; defaults to the console state directory for console-only control. |
| `STATE_DIRECTORY` | Absolute path to a private directory, mode 0700. Holds `kill-switch.binding`, the switch files when standalone, `console.lock` (exclusive for the console's lifetime or an import), `sessions.json`, `machines.json`, temporary `sessions.tmp` and `sessions.rollback` (see [Remember and recovery](votes.md#remember-and-recovery)), `audit.log`, and `oauth.json` (encrypted OAuth grants, see [OAuth apps](oauth.md)). **Upgrade:** even without OAuth, the console now refuses symlinks anywhere in this path, including parent directories. Use a real directory; a `DynamicUser=` unit with a symlinked state directory won't start. |
| `CREDENTIALS_DIRECTORY` | One directory of credential files (`LoadCredential`) |
| `BOOPIE_APPROVAL_SCHEDULE` | Optional JSON [approval schedule](scheduling.md) for calls and connections. |
| `BOOPIE_NOTIFIERS` | Optional. Same comma-separated choices as `AAC_BROKER_NOTIFIERS`. Unset, ntfy is on when its two variables are set, and no notifier otherwise |
| `BOOPIE_NTFY_URL`, `BOOPIE_NTFY_TOPIC` | Both, or neither. Both are required when `BOOPIE_NOTIFIERS` lists `ntfy` |
| `BOOPIE_SLACK_MENTION` | Optional, Slack only. `here` adds `@here` to high-priority pushes |
| `BOOPIE_AUDIT_SYSLOG`, `BOOPIE_AUDIT_SYSLOG_CA` | Optional syslog destination and private CA. See [Audit verification and shipping](audit.md#audit-verification-and-shipping). |
| `BOOPIE_AUDIT_OTLP_URL` | Optional HTTPS logs endpoint. See [Audit verification and shipping](audit.md#audit-verification-and-shipping). |
| `BOOPIE_BWS_PROJECT` | Default secret-store project ID without a reader file; a fetch lists only that project. Also selects the default project for an explicitly enabled writer scope. |
| `BOOPIE_SECRET_STORES_FILE` | Optional absolute path to the private [reader file](readers.md#choosing-secret-store-readers). Only `default` supplies console credentials. |
| `BOOPIE_SECRET_WRITER_DIR` | Optional private directory enabling [write-only secret changes](writer.md). `BOOPIE_BWS_PROJECTS` maps named writer scopes to projects. |
| `BWS_SERVER_URL`, `BOOPIE_BWS_BIN` | Optional, as for the broker: the secret-store server, and the `bws` binary |
| `LISTEN_FDS` | `1`, the web page Unix socket from systemd. When set, `BOOPIE_SOCKET` is ignored |
| `BOOPIE_SOCKET` | Without `LISTEN_FDS`, the absolute path of the page socket to bind, as for `AAC_BROKER_SOCKET`: a leftover socket is replaced only when nothing listens on it, and the directory must exist. Also the socket `boopie healthcheck` probes |
| `BOOPIE_SOCKET_MODE` | Octal mode for that socket, 600 to 666 with no execute bit. Default 660 |
| `BOOPIE_ADMIN_SOCKET` | Optional. Absolute path of the operator socket for `boopie admin`, in a directory of mode 0700 that belongs to the console's user. The console binds it (mode 0600). `boopie admin` reads it too, unless given `--socket` |
| `BOOPIE_BREAK_GLASS` | `0` or unset by default. `1` requires [terminal TOTP approval](emergency.md) on the operator socket, `break_glass_seed` and `STATE_DIRECTORY/break-glass.json`. |

Audit events include session create, grant, revoke, `grant_limited`, service changes, expiry,
end, approve (with `mode`: `once`, `window` with `minutes`, or `remember`),
deny, approval timeout, approval request, proxy forward, proxy deny,
credential unavailable (after a proxy forward, when the value could not be
read, fetched, minted, or placed, so nothing was sent), response scrubbed,
response refused (see [Response scrubbing](scrubbing.md)), `window_open`,
`window_revoke` (with `why`), `window_end`, `config_reload`,
`config_reload_failed`, `admin_refused`, and the OAuth consent, refresh, and
disconnect events under [OAuth apps](oauth.md). Initial proxy denials and refused
operator-socket users are at most one line per key per minute. Refusals at
release after a human approval are not throttled. A token or a
credential value is not written.

## systemd units

Use a dedicated service user and a separate gate account. Adapt the file
names to the trust file and remove unused `LoadCredential` lines. For a
local probe, set `BOOPIE_SOCKET=/run/boopie/web.sock` in the probe environment.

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
