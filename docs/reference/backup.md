# Back up and restore

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

Run each command as the user that owns that service's `STATE_DIRECTORY`
(absolute path, mode 0700). Use separate directories and backups for the
broker and console. Neither command needs `CREDENTIALS_DIRECTORY`.

```text
aac-broker state export [--to FILE]
boopie state export [--to FILE]
aac-broker state import FILE [--dry-run] [--sha256 HEX]
boopie state import FILE [--dry-run] [--sha256 HEX]
```

For example, with the paths and service user supplied by the operator:

```sh
sudo -u "$service_user" STATE_DIRECTORY="$broker_state" aac-broker state export --to "$backup"
# Save the digest separately. Stop the broker before previewing or restoring.
sudo -u "$service_user" STATE_DIRECTORY="$broker_state" aac-broker state import "$backup" --sha256 "$digest" --dry-run
# Check the counts, then repeat without --dry-run and restart the broker.
```

**Export** writes version 1 JSON to a new 0600 file (never overwrites), or
stdout when redirected. Use `umask 077` for redirection. Stderr gives the
SHA-256 of the exact bytes. Export can run while serving: each file is atomic,
but stop the service first for a single point in time across files. Keep the
backup private and protect its integrity. It contains token and identity
hashes, fingerprints, PSK names, approver identities and policy metadata.
It does **not** copy secret values, tokens, keys, pending grants, audit logs,
locks, trust configuration or credential files. Back up configuration and
credentials separately. Labels and other free text are copied as written;
never put secrets in them.

**Import** needs the service stopped (`broker.lock` or `console.lock`), and
for the console, `BOOPIE_CONFIG` pointing to the current trust file. Use a
trusted backup owned by the service user, mode 0600, without links or `..`
in the path. Limits are 8 MiB for the broker and 2 MiB for the console.
`--sha256` compares against the digest you saved; a digest stored with an
untrusted file is not proof of origin. `--dry-run` validates the merge and
prints counts without changing state. For sessions, `imported_ended` counts
new history rows; `open_before` and `open_after` show that access is unchanged.

- Denials are combined. Current pairings win; the newest missing rows fill
  remaining slots up to 256. Recent replay IDs and nonces are merged for 24 h,
  retaining current entries first (16 nonces per identity). A combined replay
  set over 50,000 is refused. A backup cannot recover changes made after it.
- **Shared budgets:** local ledgers win. Restored ledgers can be missing
  later charges and start blocked. [Reconcile before resuming](spend.md#recover-or-reset).
  Also check [separately protected state](../operations.md#back-up-and-restore)
  including machine keys, passkeys and terminal replay protection.
- **Approval windows stay in memory.** They are neither exported nor imported.
  After a restart or restore, approve a new request to open a window.
- **OAuth connections are not in the console backup.** `oauth.json` is sealed
  to this host's key and is neither exported nor imported. After restoring
  to a new host, give consent again on the [OAuth apps](oauth.md) page.
- **Imported sessions are history only.** Existing sessions are unchanged.
  Missing sessions are always imported ended, even on a fresh host: an old
  backup cannot tell whether a token was revoked later. Create new sessions
  to issue fresh tokens after recovery. Invalid vaults, services, tools,
  duplicate hashes, more than 200 sessions or a merged `sessions.json` over
  1 MiB fail the import.

After validation, import records `state_import` in `audit.log` (planned counts,
export time and grouped digest) before writing state. The audit entry records
an attempt, not completion. Each file
is replaced atomically, not the whole directory. If a write fails, check the
reported files, fix the error and repeat the import before restarting.
