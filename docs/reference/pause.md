# Emergency kill switch

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

Use **End all sessions, close windows and pause releases** on the console
overview (`GET /`), or use the operator socket:

```text
boopie admin kill-switch on
boopie admin kill-switch status
boopie admin kill-switch off
```

`on` is immediate and destructive. It ends even expired sessions that could
otherwise be extended, removes unclaimed tokens, closes approval windows,
denies waiting requests and blocks new sessions and credential releases.
This includes machine sessions, agent connect (pending tickets are discarded),
intercepted HTTPS and reverse proxy requests. Machine keys remain registered
and can issue fresh sessions after resume. Cached OAuth access tokens and
outstanding consents are discarded, not the stored OAuth connections.
While paused, an operator can still disconnect an app. This removes the local
grant and, if configured, attempts revocation at the provider without following
redirects. A provider failure does not restore the grant. Consent, minting and
forwarding stay blocked.
`off` allows **new** sessions and requests only. Neither command toggles:
repeating the same action does nothing. The overview can **pause only**:
it posts `action=on`, `revision` and a single-use `csrf` to `POST /kill-switch`
behind the usual login, Origin and Fetch Metadata checks. No agent route
controls it. **Resume requires the local operator socket** and the command
`boopie admin kill-switch off`. Set up `BOOPIE_ADMIN_SOCKET` in advance. If it is not
configured, enable it and restart the console before attempting to resume.

**Check scope first.** Without `BOOPIE_CONTROL_DIRECTORY`, the switch covers
only this console and its proxy. A separate `aac-broker` is **not** stopped.
To include the broker item, approval windows and `boopie run` secret grants:

1. Give both services the same absolute `BOOPIE_CONTROL_DIRECTORY` on a
   local filesystem supporting directory `flock`, atomic rename and sync.
   Use an empty, persistent, mode 0700 directory owned by their common
   service UID, without symlinks. Keep their `STATE_DIRECTORY` paths separate
   and private. Never mount the control directory into agents or the login gate.
2. Start one console first to initialize the switch, then start each broker
   with that setting. For broker-only use, run a control console with an empty
   vault list (`{"vaults":[]}`). `status` reports `paused`, `revision` and
   `shared`; shared means brokers **using that directory**, not proof that a
   particular broker is connected. Verify configuration on both sides.
3. A broker checks the revision under a shared lock at release, not just on
   its 250 ms cleanup timer. A change tears down the old relay client and
   requires fresh handshakes, even for a rapid pause and resume. Long-running
   fetches from the old revision cannot release their results. The console
   stops admission and waits up to five seconds for registered proxy sends
   and token exchanges to receive response headers or fail. It does not wait
   for response bodies. Already dispatched calls and credentials already
   handed out cannot be recalled. Stop affected workloads and rotate exposed
   credentials separately.

The sample systemd units use different users and `ProtectSystem=strict`.
Shared control is **not** wired in the stock units, Compose or Helm examples.
For systemd, pre-create the control directory with mode 0700 and add matching
settings to **both** services, for example:

```ini
[Service]
User=boopie
Group=boopie
Environment=BOOPIE_CONTROL_DIRECTORY=/var/lib/boopie-control
ReadWritePaths=/var/lib/boopie-control
```

Keep separate `StateDirectory=` values, each with `StateDirectoryMode=0700`.
Adjust directory and socket ownership for the common service UID. This trades
away Unix-user isolation: unless further sandboxed, either process can access
the other's private files and the operator socket. Only use this arrangement
when the services share a trust boundary.

The console records `kill_switch` in its audit log and queues a high-priority
push through configured console notifiers. Delivery is best effort. A failed
append cannot undo a pause; resume requires successful cleanup and audit.
Reload, restart and `state import` do not turn the switch off. The switch is
not part of `state export`; importing history onto a fresh installation does
not transfer an emergency pause.

`kill-switch.json` (version, installation ID, scope, revision and paused bit),
`kill-switch.writer` (exclusive console lock), `kill-switch.commit` (exact
revision receipt) and temporary `kill-switch.staged` live in the control
directory, or the console state directory for standalone use. Each participant
pins its switch in `kill-switch.binding` in its own state directory. Files are
private (0600). Do not delete, edit or roll back these files.

Pause removes the running receipt and syncs the directory **first**. Only after
cleanup, drain and a synced audit record can the console issue a paused receipt.
Resume requires that receipt. After syncing the resume authorization in the
audit log, the console writes and syncs the new state and stages the matching
receipt. The final directory sync occurs **before** the atomic rename from
`kill-switch.staged` to `kill-switch.commit`, the sole resume commit point.
A crash that loses that last rename leaves releases blocked. Neither service
promotes a staged file on restart. Missing, torn or mismatched receipts never
permit releases, even if the state file says running.

If pause or resume reports an error, isolate the broker immediately. A storage
failure may prevent even the pause intent from being recorded. Repair storage
and permissions, let in-flight calls finish and choose **Retry pause** on the
overview or run `boopie admin kill-switch on`. Check `status` before explicitly
resuming. Startup retries session cleanup, but cannot substitute for a missing
pause audit or receipt. A failed or interrupted transition may skip a revision.
If the control state is lost or you must change scope, stop all participants,
keep traffic isolated, provision fresh state and control directories, pause the
new console, restore history with `state import`, and verify the pause before
reconnecting brokers. Preserve any separate credential and audit backups.
