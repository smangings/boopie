# Reload the trust config

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

`SIGHUP`, or `boopie admin reload`, reads `BOOPIE_CONFIG` again without a
restart. With systemd, `ExecReload=/bin/kill -HUP $MAINPID` makes
`systemctl reload boopie` do it. Both entry points share one reload lock:
the next reload reads the file only after the previous one has finished
and written its audit entry.

1. The file is parsed and checked as at startup: every `value_file` must be
   readable, and a service that names a `secret` needs the secret store the
   console started with. On any error the old config stays in force, the
   reason is logged, and a `config_reload_failed` line is audited.
2. Otherwise, under the console's lock, each session loses every service
   that is no longer in its vault, along with that service's grants. Grants
   on remaining services follow the rules below. A session whose vault is
   gone loses all services and grants. The operator can add services again
   if a later reload restores the vault. `sessions.json` is saved before the new config takes over;
   if that write fails, nothing changes.
3. Windows close if their service disappears or its definition changes
   (`window_revoke`, `why: reload`). A pending approval from the old
   definition cannot open a window or set a grant. Any change to the resolved
   trust config cancels pending protected approvals and invalidates approved
   calls not yet dispatched. Ordinary pending calls that still match the same
   service and host can be approved once under the current policy, **unless**
   [quiet hours or a backup](scheduling.md) are configured. In that case a
   change cancels all held calls. A successful reload also clears connect
   tickets and invalidates pending [secret changes](writer.md), even without
   a policy change. It cannot recall a write already dispatched.
4. A `config_reload` line names who asked (`SIGHUP`, or `uid:<n>`), the
   vaults, the number of services, and the number of windows closed. For
   each affected session it lists `removed_services`, `removed_grants` and
   `limited_grants` (grants that became service-wide restrictions).
5. An OAuth app that left the config, or whose issuer, token URL or client
   id changed, loses its stored refresh token, as at startup
   (`oauth_disconnect`, `by: reload`). The reload also clears its cached access
   token and pending consents. A refresh or consent already in progress cannot
   restore that connection. Unchanged apps keep their tokens. Restart when
   enabling OAuth for the first time: the console opens the OAuth store at
   startup.

Grants and windows bind to a SHA-256 fingerprint of the resolved service:
name, host, scheme, credential source and placement, permissions, tools,
rules, response scrubbing, [spending settings](spend.md), `two_person`,
`step_up` and the normalized vault approver list. Credential
**values** are not included. Reformatting the JSON or rotating a value in
place does not change the fingerprint.

**Upgrade and policy changes.** Startup and reload treat a grant as stale
if its stored `basis` differs from the current fingerprint or is missing
(as in older `sessions.json` files). The console never updates a grant's
fingerprint automatically.

- Stale `always` grants are removed, including remembered approvals. Restoring
  the old configuration does not bring them back.
- Stale `approval` and `never` grants restrict **every call to that service
  in the session**, even if the original tool was renamed or removed. This
  prevents moving a path to another tool from bypassing a restriction.
  `never` denies; `approval` requires approval for otherwise permitted calls
  and cannot open a denied path. The strictest restriction wins.
- The session page and the `sessions get ID` and `grants list ID` admin
  commands mark these grants as stale (`stale: true` in JSON). Revoke the
  original target, even if the tool no longer exists, or set that target
  again against the current definition. Restoring the exact old definition
  restores the original scope of a retained grant with a fingerprint.

Startup saves removals before serving. It audits each removed grant as
`grant_revoke` and each remaining stale restriction as `grant_limited`,
with `by: config` and `why: config_changed`.

A reload changes the trust config only. The environment, the notifiers, and
the secret store are read at startup, so a trust file's first `secret` needs
a restart. With `LoadCredential`, so does a new `value_file`, because
systemd fills `CREDENTIALS_DIRECTORY` when the service starts.
