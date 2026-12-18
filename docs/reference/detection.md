# Canaries and anomaly detection

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

## Canary grants and services

A canary is a decoy, not a credential. Choose a name that no legitimate
command uses. Add `canary` to a grant in `BOOPIE_IDENTITIES_FILE`:

```json
{"secret":"ARCHIVE_KEY", "permission":"approval", "canary":"alert"}
```

Or use `canary` **instead of** `credential` on a service in `BOOPIE_CONFIG`:

```json
{"name":"archive", "host":"archive.example.com", "scheme":"https", "permission":"approval", "canary":"alert"}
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
  [Emergency kill switch](pause.md). The trigger withdraws the
  running receipt immediately. The console completes cleanup and drains active
  sends on its next housekeeping pass (normally within 15 seconds). If the
  console was offline or cleanup failed, use `kill-switch on` to complete
  recovery before resuming. If activation fails, the triggering process
  blocks releases in memory. Broken storage may leave peers running and a
  restart can lose this local protection. Isolate the services, repair the
  storage and complete a durable pause before resuming.

## Unusual activity alerts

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
