# Vault approvers and two-person approval

[Handbook](../README.md) · [Reference](README.md) · [Decide a request](../approvals.md)

In the trust config, set `approvers` on a vault to restrict who can see and
decide its approvals and change session grants, services or expiry. This
is not general admin isolation: the login gate still controls access to
session creation, session metadata and other console operations. Omit the
list to keep the existing audience. Set `two_person` on a service (default
`false`) to require a fresh pair of votes for **every** otherwise allowed
call, even with `always`, an allow rule, or a window. For example:

```json
{"vaults": [{
  "name": "restricted",
  "approvers": ["first@example.com", "second@example.com"],
  "services": [{
    "name": "publish", "host": "example.com", "scheme": "https",
    "credential": {"header": "authorization", "value_file": "publish.token"},
    "permission": "approval", "two_person": true
  }]
}]}
```

For both the console and the broker, configure the login gate to strip any
client-supplied `X-Approver-Email` and supply **one stable identity per
person**. Aliases or multiple accounts for one person defeat this rule. For
protected approvals use 1–254 visible ASCII characters, no spaces or commas;
`uid:` is reserved. Membership and distinctness ignore ASCII case. A vault
list must be nonempty, without duplicates, with at least two entries if any
service requires two. Without a list, any two distinct gate identities qualify.

Each person opens the same link. Only **Approve once** and **Deny** apply
to two-person requests. The first vote leaves the page at **1 of 2**; it
fetches nothing and does not extend the original deadline (by default 3 minutes
on the console, 100 seconds for broker secrets). One eligible denial ends the request.
Only the second distinct approval can release it. The [policy order](policy.md)
still applies at release. An `allow` rule can override configured `never`,
not a `never` grant, block or spent rate limit. Partial votes do not survive a restart, a
change to a session grant on that service, or removal of the service.
With [quiet hours or backup prompts](scheduling.md), a changed trust
config also cancels ordinary holds, including those on unchanged services.

Each vote must reach the local audit log before it counts: `approval_vote`
on the console or `secret_vote` on the broker, with `id`, `by`, `count` and
`required`. Broker denials use `secret_deny`.

The console syncs `approval_vote` with the requested `mode` for each voter.
At quorum it prepares any standing access, checks the deadline and session,
then writes and syncs `approve`. That event records the **decision**, not
its application. A failed vote or decision write cannot authorize a call,
open a window or grant access. The console rechecks liveness after the
write and after installing a provisional session file. The waiter must
still accept the result. Only then does the decision take effect. A
`window_open` or `grant` event with the approval ID reports standing access.

Expiry before the decision ends in `approval_timeout`. A failed Remember
preparation ends in `approval_cancelled` with reason `remember_save_failed`.
If a decision cannot be applied (for example, the final rename fails or the
request expires), `approval_cancelled` links the failure to the same ID.
Cancellation does not depend on a working log. Grant, service or policy
changes can also cancel pending approvals. Cancellation history shows only
status; after a membership change only people eligible under both lists can
see it. A mismatched, expired or superseded proof at release produces
`proxy_deny` with the approval ID and reason, not a second decision.

The last access check is just before the proxy hands the request to the
HTTP client, after it fetches and places the credential. If access was
withdrawn or the required credential or destination changed during that
work, the proxy returns 403 and audits `proxy_deny` with reason
`changed_before_send`. For a human-approved call this denial is unthrottled,
includes the approval ID and changes its history entry to cancelled. The
earlier `proxy_forward` records authorization, not delivery. The call
already consumed its rate slot; this check does not
count it again. Calls past this point are not cancelled.

An approval can also cover later calls. Both kinds below are offered only
when the call maps to one *target*: a service with no tools, or one tool of
a service (a call that several tools match, or none, can only be approved
once). And both stand in only for a permission that asks (steps 5 and 8).
An approval rule (step 6) asks every time, so a call it holds can only be
approved once.

- **Approve for N minutes** (1 to 120) opens a window keyed by session,
  service, and tool. While it is open, a call from that session to that
  target that would wait for permission approval is sent without asking.
  A window cannot turn a denial into access or replace a passkey or paired votes. Each call sent under a window is audited as
  `proxy_forward` with `window_until`; no approval prompt is sent. Windows are listed on
  the overview and on the session page, and can be revoked there. They are
  held in memory and are not kept across a restart, as with the broker's.
  A window closes when it runs out, when the session ends or loses that
  service, when a grant on that service or tool changes, and when a reload
  removes or changes its service definition.
- **Approve and remember** adds a session grant of always for that target
  (the tool, or the whole service when it has no tools), as the *Grant* form
  on the session page would. It is audited as a `grant` line that names the
  approval, and it is kept with the session.

## Remember and recovery

In `STATE_DIRECTORY`, the console stages a private
`sessions.tmp` and syncs it before the decision. It keeps the previous
`sessions.json` as `sessions.rollback` while installing and checking the new
file. After commit, other session writers wait until the console has removed
the rollback file, synced the directory and released the directory lock.
An abandoned temporary file is never loaded. State export and import refuse
provisional state; retry after the update.

If cleanup fails, **the grant already took effect**. The overview and
approval page warn that session writes are paused. The audit event
`remember_cleanup_failed` links the approval ID to `rollback_unlink_failed`
or `rollback_sync_failed`. Do not repeat the approval or delete the rollback
file. Check storage, restart the console, verify the grants and retry any
failed revocations. Until recovery, existing access continues but session
changes, including revocations, cannot be saved.

Startup restores `sessions.rollback` if present. If the unlink succeeded
but the directory sync failed, the file may be absent; in that case the
console keeps `sessions.json`. It must sync the directory before resuming
writes or it refuses to start. An interrupted cleanup may therefore lose a
just-approved grant, but never loads a provisional grant in place of a
remaining recovery file.

One session belongs to one vault and lists services from that vault. Creating
one requires at least one service. The token is 32 random bytes, shown once
as 64 hex characters, and only its SHA-256 is stored. For a session created
on the admin page, it is kept in memory for the creator for 5 minutes, and the create form redirects
to the page that shows it so a refresh does not create another session.
Ending a session is final. Moving the end time (1 to 2160 hours) reopens a
session that only expired, except for machine sessions. At most 200 sessions
are stored. Closed sessions are removed after 7 days, or earlier for machine
sessions as described under [machine sessions](sessions.md). A damaged or inconsistent `sessions.json` stops
startup. Changes to the trust config are handled separately: startup and
reload both remove obsolete services and revalidate grants before serving
(see [Reload the trust config](reload.md)).
