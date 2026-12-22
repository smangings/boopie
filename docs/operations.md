# Health, audit and recovery

[Handbook](README.md) · [Deploy and upgrade](install.md) · [Proxy errors](proxy.md#diagnose-a-failure)

## Pause and recover

**Prepare the return path first.** Configure [the operator socket](console.md#operator-socket)
with `BOOPIE_ADMIN_SOCKET` on the console and operator terminal before rollout.
Run `boopie admin -o json kill-switch status` and record `paused`, `shared` and
`revision`. The gated overview can **pause only**. If the socket wasn't
configured, enable it and restart the console under isolation before resuming.
No web, SDK or agent action can resume releases.

**Check scope.** By default this persistent switch covers the console and
proxy only. **Stop or isolate a separate broker yourself.** To include item
and named-secret releases from the outset:

1. Set the same `BOOPIE_CONTROL_DIRECTORY` on both. Use an empty, absolute,
   persistent local directory without symlinks (`0700`, common service UID,
   directory locks, sync and atomic rename). Keep separate private state
   directories. Never expose the control directory to agents or the gate.
   This sacrifices OS user isolation: either service could access the other's
   files or operator socket. Only combine services you trust equally.
2. Start one console first (even `{"vaults":[]}` for broker-only control),
   then the brokers. Stock units, Compose and Helm don't wire this together.
   `shared` describes scope, **not** broker connectivity. Verify the setting
   on every participant and rehearse with disposable sessions and items.
   Existing installations pin scope; don't just change the directory.

**To stop releases**, choose **End all sessions, close windows and pause
releases** on the overview or run:

```sh
boopie admin kill-switch on
boopie admin kill-switch status
```

- Confirm paused status, scope, revision and `kill_switch` audit; test that
  new sessions and covered releases fail. A push isn't confirmation. `on`
  ends even expired sessions, closes windows, cancels waiting approvals and
  connect tickets, clears unclaimed tokens, OAuth access cache and pending
  consents. It blocks issuance and proxy calls, including intercepted HTTPS.
  Machine keys and stored OAuth grants survive; revoke or disconnect as needed.
- The console closes admission and waits up to five seconds for registered
  sends and token exchanges to fail or reach response headers, **not** for
  bodies. Shared brokers check the revision at release; a change forces a new
  relay handshake and prevents old fetches releasing after resume. Nothing
  recalls already dispatched calls, delivered credentials or certificates.
  Isolate affected workloads and [rotate exposed access](#revoke-access).
- **Error or incomplete pause:** isolate **all** participants immediately.
  A failed [canary pause](#set-a-canary) latches releases off in memory in
  **the triggering process only**. Broken storage may leave a peer running;
  restarting can lose the latch. Don't restart as a fix. Repair storage,
  permissions and audit, allow in-flight work to finish and use **Retry pause**
  or repeat `on`. Verify a durable pause before any resume. A successful
  `kill` trigger withdraws the running receipt first; the console normally
  starts cleanup on its next housekeeping pass (within 15 seconds). If offline
  or incomplete, finish the pause explicitly.
- Missing or mismatched receipts block release even if a file says running.
  Don't edit, delete or roll back `kill-switch.*` files. For lost state or
  a scope change, stop and isolate everyone, prepare fresh state and control
  directories, pause the new console, restore history while stopped, then
  verify the pause before reconnecting brokers. See [control recovery](reference/pause.md).

**Only after containment**, an operator can run `boopie admin kill-switch off`.
This requires completed cleanup, a durable pause receipt and working audit.
Check `status` again; a failed transition requires isolation and a fresh
pause, not repeated resumes. Old sessions **stay ended**. Issue new ones
selectively and verify denied and allowed paths. Restart, reload and state
import do not clear an existing durable pause.

## Check health

Probe locally as a user allowed to open **that service's page socket**.
Set the actual path even with socket activation. Example paths:

```sh
AAC_BROKER_SOCKET=/run/aac-broker/web.sock aac-broker healthcheck
BOOPIE_SOCKET=/run/boopie/web.sock boopie healthcheck
```

Both commands require HTTP 200 **and** `audit writable: yes`. Exit 1 is a
failed probe; 2 indicates missing settings or bad usage. Read `/healthz`
through the gate for details. It needs no approver and reveals operational
state; restrict who can reach it. The audit flag describes local writes, not
remote delivery. Don't rely on HTTP status alone.

| Symptom | What to do first |
| --- | --- |
| Won't start | Read stderr for the variable or file name. Check absolute real paths, directory ownership/modes, one writer, existing socket listener, copied vs mounted files and duplicate sealed/plain names. Never delete a live lock or clear state to force startup. |
| `audit writable: no` | Check disk space, read-only mounts and ownership. The writer retries on the next write. Check for `yes`, then verify the chain and investigate any gap. |
| `relay connected: no` despite healthy probe | The broker retries. Compare broker and requester relay URLs, DNS, TLS and network access. No relay means no new broker requests. |
| `proxy: no` or `status` says `proxy_down` | Check process, specific bind address, port, encrypted route and firewall. Don't expose the page socket as a substitute. |
| Page 403 or missing notification | [Test the gate and notifier](install.md#protect-the-pages). A direct page visit can work despite a full sender queue or revoked webhook. |
| Bad policy after reload | Check `config_reload_failed`, removed services, stale grants and [migration rules](console.md#change-a-running-policy). Verify with a current session, not just offline cases. |
| Missing value or 502 | Check actual file names, seal key, [store](broker.md#connect-a-secret-store), [OAuth](oauth.md#troubleshoot-renewal) and [response restrictions](proxy.md#what-comes-back). Don't dump credentials for diagnosis. |

## Review Activity

Open **Activity** (`/activity`) or **Session activity** behind the console gate.
This read-only view shows the newest 100 matching proxy decisions in retained
local logs, newest append first. Try `outcome=held`, then clear it and look
for a later decision with the same session. **Allowed** means authorized to
forward, not approved by a person, sent or successful. A held call can later
be blocked. This page doesn't verify the [audit chain](#verify-and-ship-audit-logs).

- Filter by exact `session` (32 lowercase hex **ID**, never a token), exact
  case-sensitive `service`, `outcome` (`held`, `allowed`, `blocked` including
  timeouts, or `rate_limited`), and UTC `since` inclusive / `until` exclusive
  (`YYYY-MM-DDTHH:MM` with optional `:SS`). Use each parameter once. These
  fields enter browser URLs; don't include secrets.
- **Current vault eligibility** applies before filtering, reflecting matches,
  counting or indicating overflow. Test with a second gate identity outside
  the [vault list](approvals.md#who-can-vote): even an exact ID or a shared
  service name must not reveal those rows. Authenticated denials retain vault
  attribution after session cleanup. Legacy rows without a vault need a
  retained session; conflicting or unknown vaults stay hidden.
- If empty, re-enter cleared filters, remove the service filter for records
  lacking service attribution, check the time range and membership, and
  retry after a reload. Repeated refusals may be throttled. Narrow filters for
  older matches; check warnings for incomplete reads and retention gaps.

## Watch for unusual activity

Add `anomalies` to a vault as in the [offline fixture](console.md#match-a-request-body),
validate and reload. Each option defaults off. These are advisory, **not**
rate limits. Each session tracks all its services together at final dispatch,
including calls that later fail upstream. Checks, denials, pending holds and
failed credential fetches don't count.

- `new_host`: first call to each configured host including non-default port.
- `requests_per_minute` (1–10000): crossing **above** a rolling 60-second
  limit. At 120, call 121 triggers. Another alert requires dropping back to
  120 or below, a new crossing and a **60-second per-session cooldown**.
- `off_hours_utc`: first call per interval, start inclusive, end exclusive,
  distinct UTC hours 0–23. `22` to `6` spans midnight without a second alert.

With a disposable session, send a harmless first call and check the configured
[notifiers](install.md#send-notifications). Detections on that call share a
lower-priority push. The next ordinary audit entry can carry `proxy_anomalies`
even without a notifier: use **each detection's** time, session, vault and
service, not the enclosing event. Up to 12 detections per summary; check
`omitted_detections` and `dropped_push_batches` (local losses, not delivery
failures). A quiet console can delay evidence; restart loses pending summaries,
queued pushes and history. End/expiry clears session history. Remove unwanted
checks and reload; changed checks reset.

## Set a canary

Choose a plausible unused name, never a real credential. Start with `alert`.
Configure a notifier first. For a console service put `"canary":"alert"`
**instead of** `credential`, reload and include the service in a test session
([example](console.md#match-a-request-body)). For the broker add a grant like
`{"secret":"ARCHIVE_KEY","permission":"approval","canary":"alert"}` to a
[test identity](broker.md#grant-named-secrets) and restart. Normal store
configuration still applies but no decoy value is needed.

| Action | Expected result |
| --- | --- |
| List access or use agent `boopie check` | Advertised permissions and simulated policy, possibly `allow` or `approval`. No flag or alert. |
| Operator `boopie config test` | Actual denial, no push or pause. |
| Fresh authenticated use of an included decoy | Deny before approval, fetch or forwarding. A broker read, alias or bundle containing a decoy denies the whole set. Check `canary` in audit and the high-priority alert; notification failure never grants access. |

Verify live behavior only in an isolated disposable setup. `kill` also
requests [emergency pause](#pause-and-recover) and wins over `alert` in a
mixed set. It requires a connected switch: console-local by default, **shared
control required for the broker**. If activation fails, isolate all services:
the in-memory block covers only the triggering process and won't survive a
restart. Repair storage and complete a durable pause before resuming.
To retire the trap, remove the whole service or grant and dependent mappings,
reload or restart and verify the listing. Removing just the flag from a
broker grant could enable real access.

## Scrape metrics

Off by default. Set `AAC_BROKER_METRICS_BIND` or `BOOPIE_METRICS_BIND` to
a **specific** IP and port, different for each service. Use loopback or an
encrypted private network. This is a separate plain HTTP listener, not the
page, proxy or login gate. Don't publish it. Give each process an independent
random `metrics_token` (at least 32 non-space visible ASCII characters,
private file or sealed) and restart. Give only its matching plaintext token
to the scraper via a private credentials file.

Use the [Prometheus example and metric list](reference/metrics.md). Send
`GET /metrics` with bearer authorization, no query or body. Verify text
metrics with the token and 401 without it. A 503 can indicate four concurrent
scrapes. Results cache for one second; counters reset on restart. Watch
`aac_broker_relay_up`, `boopie_proxy_up`, waiting approvals against capacity,
refusals and credential latency (`boopie_credential_fetch_duration_seconds`
with `source="mint"` for per-request issuers). Vault/service labels can disclose names;
only the first 256 pairs at startup get individual labels, others use
`_other`. Scrapes aren't audited. Restart to rotate or unset the bind and
restart to disable, then remove the token from both ends.

## Verify and ship audit logs

Each service writes JSON lines to its own `STATE_DIRECTORY/audit.log` under
an exclusive writer lock. Keep the directory private: identities, labels,
reasons and paths may be sensitive. Retention is size-based: current plus
ten rotations at 16 MiB each. Repeated refusals can be throttled. Distinguish
`approve` from `release`, `secret_list` from a value release, and
`proxy_forward` (authorization) from actual upstream delivery.

```sh
aac-broker audit-verify /var/lib/aac-broker
boopie audit-verify /var/lib/boopie
```

Use the matching state path or omit it for `$STATE_DIRECTORY`. Save the
final sequence and head hash **independently**. The SHA-256 links detect
inconsistency, not a complete rewrite or truncation by someone controlling
state. Exit 0 means the retained chain is internally consistent, 1 broken or
absent chain, 2 usage or I/O error. Review warnings even on success, including
foreign appends or unvouched tail bytes. Legacy history before `chain_start`
isn't protected. Inspect `chain_resume` and torn/failed counts. Recheck a
stable snapshot if rotation raced the check. Preserve damaged originals;
don't edit records to make verification pass.

**Remote copies are optional.** Set one or both destinations using the
component prefix `AAC_BROKER_` or `BOOPIE_` and restart:

| Suffix | Example and requirements |
| --- | --- |
| `AUDIT_SYSLOG` | `tls://logs.example.com:6514` or `unix:/run/collector/syslog.sock` (trusted datagram socket). Optional `AUDIT_SYSLOG_CA` PEM for TLS only. |
| `AUDIT_OTLP_URL` | `https://logs.example.com/v1/logs` (OTLP/HTTP JSON). No credentials, query or fragment in URL. Put authorization in private `audit_otlp_headers` (1–8 distinct `Name: value` lines, LF only, 4096 bytes total). |

Look for the configured sink types in `start`, then confirm receipt at the
collector. New cursors start at this process's first record, not the backlog.
Delivery is asynchronous; syslog write doesn't prove storage. Check
`sink_down`, `sink_up`, `sink_gap`, `sink_break` and `sink_cursor_reset`.
Compare independent copies ending at the same sequence. For `audit-verify -`
feed the original ordered JSON lines, not reserialized records or transport
envelopes. Separate installations and binaries; deduplicate only identical
retries. [Audit verification and shipping](reference/audit.md#audit-verification-and-shipping)
explains recovery and cursor behavior.

Before changing a destination, account for unsent records: cursors follow
the sink **kind**, not URL. Clear destination and associated settings and
restart to stop shipping. Remove and revoke collector credentials separately.

## Seal credentials

Plain files work by default. To protect a credentials mount or disk backup
on its own, install `<name>.sealed` **instead of** `<name>` and provide
`seal_key` separately at runtime. Both binaries support the same commands.
This doesn't protect against root, the running service user, or a backup
that includes the usable key. Control writes too: anyone with the public key
can seal replacements.

For practice in a new empty private directory on temporary memory storage:

```sh
(
  set -eC
  umask 077
  boopie seal-key > seal_key 2> seal.pub
  boopie seal-pub < seal_key
  printf '%s\n' demo-only | boopie seal --to "$(cat seal.pub)" demo.token > demo.token.sealed
)
```

`seal-pub` should show the public key from `seal.pub`. Keep private stdout
and values off terminals and out of arguments. `seal` takes 1 byte to 64 KiB
from stdin; the original file's format must still validate. The name is
authenticated. Keep `value_file` as `demo.token`; install only its sealed
form, not the plaintext too. Use private service-owned regular files without
links. Verify startup and a harmless read. For production see the [TPM and
systemd recipe](reference/sealing.md) or [Compose private
key mount](self-hosting.md#sealed-files-optional). The latter uses
`AAC_BROKER_SEAL_KEY_FILE` and requires the private tmpfs.

- **Rotate a value:** seal its replacement with the same name, replace
  atomically and restart the broker. Console file credentials read directly
  change on the next use. Restart for notifier credentials and copied mounts.
  To return to plaintext, stop first and replace the sealed file with a
  protected original from the issuer. There is no unseal command.
- **Rotate the key:** first [disconnect OAuth apps](oauth.md#disconnect-or-change-an-app)
  under the old key. `reseal` doesn't migrate `oauth.json`. Generate a new
  pair separately. With the old `seal_key` in `CREDENTIALS_DIRECTORY`, run
  `boopie reseal --to "$(cat new.pub)" demo.token < demo.token.sealed > demo.token.sealed.new`
  for each file. Verify all commands succeeded. Install the new key and
  ciphertexts together while stopped. Restart, retest and reconnect apps.
  Retire old keys securely; old backups still need them.
- **Lost key:** check the key ID and any authorized offline recovery copy.
  Otherwise reissue values from their sources. Revoke OAuth grants remotely,
  stop the console and move the unreadable `oauth.json` out of state into
  protected storage. Start with a new key and reconnect. A lost public key
  alone can be derived with `seal-pub`.

## Back up and restore

Before restoring, inventory [machine keys](reference/sessions.md), [passkey trust](reference/passkeys.md),
[terminal replay state](reference/emergency.md) and [shared spending](reference/spend.md).
A state export is not a backup of these controls. Keep issuance and traffic
isolated until you've checked them. Don't reuse a terminal seed with rolled-back
state or reset a budget to clear an unknown charge.

Use the owning service account, its private state directory, a **new** backup
path outside it and the matching binary. Example for the console:

```sh
export STATE_DIRECTORY=/var/lib/boopie
export BOOPIE_CONFIG=/etc/boopie/trust.json
boopie state export --to /private/backup/console.json
```

Save the stderr SHA-256 separately in trusted storage. Exports are versioned,
private JSON with sensitive hashes and metadata. They can run live but are
atomic per file only. Stop writes for a consistent snapshot. Back up trust
and identity configuration, credentials, gate material, protected keys and
audit history **separately**. Neither state export includes raw tokens, keys,
audit records, pending approvals, windows or OAuth connections. Console
exports also exclude the interception CA pair, machine registry/key hashes,
`passkeys/`, `break-glass.json`, [secret rotation metadata](console.md#recover-missing-ages)
(`secret-ages.json`) and emergency switch. Never roll back the
break-glass replay state while retaining the same seed. Plan separate trust
rotation, re-provision machines on a fresh host and establish the intended
pause **before** admitting traffic.

1. Stop the target and prevent automatic restart/socket activation. Preserve
   the existing directory and checkpoint the audit chain. Prepare correct
   ownership, real paths, mode `0700` for state and `0600` for the regular
   backup file. Console import requires the current `BOOPIE_CONFIG`.
2. Set `digest` to the independently saved hex digest and preview:

   ```sh
   boopie state import /private/backup/console.json --dry-run --sha256 "$digest"
   ```

   For the broker use `aac-broker` for both commands, its own state and
   backup. Limits: 2 MiB console, 8 MiB broker. Wrong role, digest, invalid
   service references or oversized merges fail. Resolve mismatches before
   importing, never bypass validation.
3. Check the counts. Missing sessions import **ended**, not active;
   `open_before` and `open_after` should agree. Current sessions aren't
   revoked by import. Broker denials combine, current pairings win, and
   recent replay IDs and secret nonces merge within retention limits.
4. Repeat without `--dry-run` only when satisfied. Check exit status and
   summary. `state_import` records an **attempt** before writes. A failure
   may leave some files changed; fix it and repeat while stopped. See
   [merge details](reference/backup.md).
5. Restart, verify health, audit continuity and denials, reissue needed
   sessions, and reconnect OAuth on a new host. Reconcile any revocations
   since the backup before accepting traffic. Never substitute an older raw
   state volume without reviewing its effect on access and audit history.

## Revoke access

| Exposure | Immediate action | Verify and finish |
| --- | --- | --- |
| Machine key | [Revoke the machine](console.md#obtain-a-session-over-https), not just pause issuance. | Check its session rows are gone, issuance fails and no in-flight work needs containment. Reusing a name creates a different identity. |
| Session token | End the session, not just its windows. | Check `ended`, remove local copies and issue a narrower replacement if needed. |
| Item or identity pairing | [Deny-list and rotate](broker.md#suspend-or-revoke-a-pairing); stop the broker if necessary. | Verify the old token fails after restart. Rotate released values at the issuer. A new broker identity requires re-pairing everyone. |
| Gate account or cookie | [Remove access or invalidate sessions](install.md#protect-the-pages). | Test rejection. Review decisions, OAuth grants, newly created sessions and standing access made under that identity. |
| API, store, webhook, scrape or collector credential | Revoke at its issuer or replace the accepted token; stop the affected path while unsafe. | Replace files and restart affected consumers. Test old access fails and new access works. |
| Unseal key or service host | Isolate the host and assume accessible values were copied. | Recover on a trusted host, rotate **values** as well as keys, revoke remote grants and check independent audit copies. |

Preserve evidence privately. In support requests use versions, failure codes,
counts and sanitized event names, not raw logs, URLs, headers, tokens or state.
