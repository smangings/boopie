# State and audit log

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

In `$STATE_DIRECTORY`, each file mode 0600:

| File | Holds |
|---|---|
| `audit.log` | JSON lines, below |
| `audit.lock` | Exclusive writer lock for this directory (also used by the console) |
| `audit-ship-syslog.json`, `audit-ship-otlp.json` | Per-sink cursor (`seq` and `hash`), only for configured sinks |
| `kill-switch.binding` | Local installation and revision pin for a participating broker. The console owns the switch and commit files in `BOOPIE_CONTROL_DIRECTORY`. |
| `broker.lock` | Empty. An exclusive `flock` is held for the life of the process, so a second broker cannot use this directory. |
| `replay.json` | Request IDs of the last 24 h, with the time seen |
| `secret-nonces.json` | Recent nonces and identity hashes for secret requests |
| `deny-list.json` | Deny-listed fingerprints and PSK names, when and by whom |
| `pairings.json` | Paired fingerprints with their PSK name, first and last seen. The newest 256 rows are kept. |

A missing replay cache, deny-list or pairings file starts empty. Damage to
one of those stops the broker rather than, say, emptying the deny-list.

Each audit line has `ts` (UTC), `unix`, `seq`, `prev`, `event` and the event's fields: `start`,
`stop`, `relay_up`, `relay_down`, `pairing`, `request`, `approve`, `deny`,
`auto_release`, `release` (the SDK sent the item), `secret_list` (the SDK
sent a `boopie secrets` listing, which holds names only), `deny_sent`, `expire`,
`window_open`, `window_revoke`, `window_end`, `deny_list_add`,
`deny_list_remove`, `throttled`, `state_import`. Fingerprints are written as four 16-character
groups joined by `:`, so the log holds no 64-hex run. No credential value, PSK,
identity key, token or environment is ever logged, pushed or shown.

An approved reply is logged as `secret_list` only when both the query and
the sent credential ID identify a listing; all other approvals log a `release`.
For stdout reads, `secret_read` records the pending grant and its outcome
(approved, denied, expired or binding failed), with the identity, secret name
and decision maker. If the broker cannot audit the request or approval, it
does not fetch the value. After fetching, the broker rechecks revocation
and writes `secret_read_release_authorized` with the same `request_id`,
`grant_id` and `destination: stdout`. It must sync this record to local
storage before handing the value to the SDK. A write or sync failure denies
the read and consumes the approval.

Neither approval nor authorization proves delivery: a line can remain even
if the sync or send failed. Match `request_id` to the separate SDK `release`
or `deny_sent` event with `operation: secret_read` and `destination: stdout`.
A `release` confirms an SDK send, not a successful write to client stdout.

Listings (`secret_list`) and refusals (`deny` lines the broker writes without
anyone deciding, and `deny_sent`) are rate-limited per fingerprint and reason:
the first is written, then at most one `throttled` line a minute with `of`,
`why`, `count`, `first` and `last`. A count still owed when a flood stops is
written by the 15 s housekeeping. Past 64 such keys at once, events share
one key per reason.
Requests, decisions, releases, expiries, windows, pairings and deny-list changes
are never throttled.

The log rotates by size: `audit.log` and `audit.log.1` to `.10`, 16 MiB each,
176 MiB in all. At about 1.2 KB per approved request, 300 requests a day
fit for over a year. Refusal throttling does not cover a new `pairing` per
fingerprint or `request` and `expire` lines; a flood shortens retention.

## Audit verification and shipping

The broker and console each need their **own state directory**. Each writer
holds `audit.lock` and increments `seq` across rotation and restart. `prev`
is SHA-256 of the preceding line's exact bytes **excluding LF**, encoded
as unpadded base64url. The first `chain_start` has `seq` 1 and `why`:
`new` links to the hash of empty input, `upgrade` to the last parseable
legacy line, `unlinked` reports a lost chain and fails verification. Only
an `upgrade` can follow a legacy prefix. That prefix includes malformed
old lines in the `legacy` count; earlier history is not protected.

Recovery adds a missing final LF. After a chained record, the verifier
holds up to eight non-record lines. Only a correctly linked
`chain_resume` listing their exact SHA-256 digests in order (`torn`) can
account for them. An inserted fragment before an ordinary record fails.
The collector receives the resume record but never the fragments.

`chain_resume.why` distinguishes `torn_tail` on restart, `write_error` on
retry (including an empty `torn` list if nothing landed), and `foreign` for
unexpected appends. `failed` counts failed writes. If the file shrinks,
`shrunk` records the loss against the in-memory head and verification fails.
Excessive damage produces `chain_start` with `why: unlinked`.

```text
aac-broker audit-verify [DIR|-]
boopie audit-verify [DIR|-]
```

With no argument these read `$STATE_DIRECTORY`, oldest retained file first.
`-` reads one stream of raw records from stdin. The check takes no lock,
never prints line contents, and reports files, line count, sequence range,
head hash and counts (`legacy`, `torn`, `failed`, `unvouched_tail`). Exit 0
means the chained records are internally consistent, 1 a break or no
verifiable chain, 2 usage or I/O error. A `foreign` resume or an unvouched
trailing fragment produces a warning on stderr, not a failure. Investigate
these warnings: trailing bytes are not part of the verified head. If a write
or rotation races a live check, repeat on a stable snapshot.

**An intact local chain does not authenticate the history.** The oldest
retained line is the trust root. Someone able to rewrite state can recompute
hashes, edit the last line or truncate the log. Compare the head and sequence
with an independently retained checkpoint or a protected collector export
ending at the same sequence. Separate streams by installation and binary;
extract the syslog MSG or OTLP `body.stringValue` without reformatting JSON,
remove only byte-identical retries, and check in order with `audit-verify -`.
Different records at one sequence can indicate a rewrite or a restored backup.

Shipping is off by default. Set either or both destinations using the
`AAC_BROKER_` or `BOOPIE_` prefix for the respective process:

| Suffix | Destination |
|---|---|
| `AUDIT_SYSLOG` | `unix:/absolute/path` for a trusted local datagram socket, or `tls://example.com:6514` for certificate-verified TLS. RFC 5424 messages, octet-counted over TLS. No UDP or cleartext TCP. |
| `AUDIT_SYSLOG_CA` | Optional PEM root certificate path, only for TLS syslog. |
| `AUDIT_OTLP_URL` | Full OTLP/HTTP JSON endpoint, e.g. `https://example.com/v1/logs`. HTTPS only, no redirects, userinfo, query or fragment. Use `audit_otlp_headers` for credentials, never the URL. |

Invalid settings stop startup. `start.sinks` lists kinds only. A collector
sees all local audit metadata, including requester and approver identities,
reasons, services, hosts and paths. Protect access and retention accordingly.
Shipping never gates approvals or releases; the local write still does where
required. If an append fails, `/healthz` reports `audit writable: no`.
Check disk space and permissions. The writer reopens and retries recovery
on the next write without a restart. A successful write restores `yes`;
changes are logged to stderr. This flag does not measure collector health.
Each sink tails the files in batches of up
to 100 records or 1 MiB of raw JSON. A new cursor starts at this process's
first record, not the existing backlog. Cursors are per kind, **not** per URL:
changing destinations can send pending records to the new collector.

On failure the worker records `sink_down` once per outage and retries with
1–60 s backoff. `sink_up` reports recovery and remaining lag. A mismatched
cursor produces `sink_cursor_reset` with `cursor_seq` and `why` (`missing`
or `hash mismatch`) and replay from the oldest retained record. `seq` always
identifies the event itself. If unsent records rotate away, `sink_gap` reports
the missing range. For a broken link inside the queue, the sink sends the
valid prefix, then records `sink_break` locally with `sink`, `after`, `why`
and up to eight `skipped` digests before sending the breaking record as-is.
Subsequent records continue to ship. Investigate any such event.
Retries can duplicate records. OTLP advances on successful acceptance;
syslog advances on transport write, not a storage acknowledgement. Check for
gaps at the collector as well. A long outage, an oversized record for a
collector, or a backup restore can leave gaps that local state cannot repair.
