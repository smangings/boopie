# Metrics

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

Metrics are off by default. To enable Prometheus scrapes, set
`BOOPIE_METRICS_BIND` for the console or `AAC_BROKER_METRICS_BIND` for the
broker to a specific `ip:port`. Use different ports if running both.
Neither the admin sockets nor the agent proxy serves these metrics.

1. Give each process its own random bearer token in
   `$CREDENTIALS_DIRECTORY/metrics_token` (mode 0400 or 0600), or use
   `metrics_token.sealed` and `seal_key` as in [sealed credential files](sealing.md).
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
