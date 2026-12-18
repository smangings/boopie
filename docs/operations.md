# Health, audit and recovery

[Handbook](README.md) · [Deploy and upgrade](install.md) · [Proxy errors](proxy.md#diagnose-a-failure)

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

## Scrape metrics

Off by default. Set `AAC_BROKER_METRICS_BIND` or `BOOPIE_METRICS_BIND` to
a **specific** IP and port, different for each service. Use loopback or an
encrypted private network. This is a separate plain HTTP listener, not the
page, proxy or login gate. Don't publish it. Give each process an independent
random `metrics_token` (at least 32 non-space visible ASCII characters,
private file or sealed) and restart. Give only its matching plaintext token
to the scraper via a private credentials file.

Use the [Prometheus example and metric list](../README.md#metrics). Send
`GET /metrics` with bearer authorization, no query or body. Verify text
metrics with the token and 401 without it. A 503 can indicate four concurrent
scrapes. Results cache for one second; counters reset on restart. Watch
`aac_broker_relay_up`, `boopie_proxy_up`, waiting approvals against capacity,
refusals and credential latency. Vault/service labels can disclose names;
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
retries. [Audit verification and shipping](../README.md#audit-verification-and-shipping)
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
umask 077
set -C
boopie seal-key > seal_key 2> seal.pub
boopie seal-pub < seal_key
printf '%s\n' demo-only | boopie seal --to "$(cat seal.pub)" demo.token > demo.token.sealed
```

`seal-pub` should show the public key from `seal.pub`. Keep private stdout
and values off terminals and out of arguments. `seal` takes 1 byte to 64 KiB
from stdin; the original file's format must still validate. The name is
authenticated. Keep `value_file` as `demo.token`; install only its sealed
form, not the plaintext too. Use private service-owned regular files without
links. Verify startup and a harmless read. For production see the [TPM and
systemd recipe](../README.md#sealed-credential-files) or [Compose private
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
audit records, pending approvals, windows or OAuth connections.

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
   [merge details](../README.md#back-up-and-restore).
5. Restart, verify health, audit continuity and denials, reissue needed
   sessions, and reconnect OAuth on a new host. Reconcile any revocations
   since the backup before accepting traffic. Never substitute an older raw
   state volume without reviewing its effect on access and audit history.

## Revoke access

| Exposure | Immediate action | Verify and finish |
| --- | --- | --- |
| Session token | End the session, not just its windows. | Check `ended`, remove local copies and issue a narrower replacement if needed. |
| Item or identity pairing | [Deny-list and rotate](broker.md#suspend-or-revoke-a-pairing); stop the broker if necessary. | Verify the old token fails after restart. Rotate released values at the issuer. A new broker identity requires re-pairing everyone. |
| Gate account or cookie | [Remove access or invalidate sessions](install.md#protect-the-pages). | Test rejection. Review decisions, OAuth grants, newly created sessions and standing access made under that identity. |
| API, store, webhook, scrape or collector credential | Revoke at its issuer or replace the accepted token; stop the affected path while unsafe. | Replace files and restart affected consumers. Test old access fails and new access works. |
| Unseal key or service host | Isolate the host and assume accessible values were copied. | Recover on a trusted host, rotate **values** as well as keys, revoke remote grants and check independent audit copies. |

Preserve evidence privately. In support requests use versions, failure codes,
counts and sanitized event names, not raw logs, URLs, headers, tokens or state.
