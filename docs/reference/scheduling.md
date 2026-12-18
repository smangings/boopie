# Approval scheduling

[Handbook](../README.md) · [Reference](README.md) · [Decide a request](../approvals.md)

By default approvals ring immediately, with no backup or daily summary.
Set `BOOPIE_APPROVAL_SCHEDULE` for console calls and connection requests,
or `AAC_BROKER_APPROVAL_SCHEDULE` for broker items, secret grants and stdout
reads. Each takes one JSON object at startup. All four fields are optional.
For example, with `email` as the primary notifier and `webhook` reserved for
the backup:

```json
{
  "quiet": {"start":"22:00", "end":"07:00", "action":"queue"},
  "auto_deny_seconds": 90,
  "backup": {"after_seconds":30, "notifier":"webhook", "approver":"backup"},
  "digest": "08:00"
}
```

- Times are `HH:MM` **UTC**, every day. Quiet hours include `start` but not
  `end`; the times must differ and may cross midnight.
  `deny` refuses a new approval immediately. `queue` holds it in the usual
  bounded pending slots, hidden and not actionable until the next nonquiet
  tick. Only requests close enough to the end of quiet hours will ring.
  A queued request that runs out of time expires silently. No queue survives
  a restart. Replay protection and audit still apply.
- `auto_deny_seconds` caps the **whole** wait, including queue time. Use a
  positive integer up to 180 for the console or 100 for the broker. Without
  the cap, connections have 300 seconds, console calls 180 and broker requests
  100. Expiry never grants access. Neither escalation nor a first vote buys
  extra time. An approved connection must also be redeemed before its deadline.
- `backup` sends one high-priority gated page link if still waiting after
  `after_seconds` from the first prompt (a positive integer below the effective
  wait). This replaces the broker item reminder. Set `approver` to the backup's
  existing login-gate identity. Boopie checks vault membership and skips a
  backup who already voted. It does not add a voter or change the quorum.
  Use one notifier **not** in the primary list. Configure its usual settings
  and [credential file](broker.md#credential-files) for a private destination controlled by that
  approver. Check the destination yourself: Boopie cannot verify who receives
  a message. Both backup and deferred prompts omit request details.
- `digest` sends one default-priority summary to the primary notifiers of
  that process. It counts final approval decisions (approved, denied including
  cancellations, timed out), not votes, retries, releases or automatic access.
  Up to eight public labels have counts: unrestricted service names (1–40
  ASCII letters, digits, `_` or `-`) and the categories `connection` and `item`.
  Protected calls and secret grants contribute only to totals. No values,
  identities, commands, reasons, IDs or links. A changed trust config clears
  the label breakdown. Counts cover the time since startup or the last summary;
  restart loses counts and starts at the next scheduled time, without backfill.

Backup and digest require a primary notifier. Invalid settings or missing
selected credentials stop startup. Restart to change the schedule. The
scheduler checks about once per second. Quiet hours defer the digest and
backup, not decisions on already presented requests. Before each delivery
attempt, including a retry after a 429, each notifier drops a queued deferred
or backup prompt if the request is no longer live, the recipient is no longer
eligible or quiet hours have begun. A message already handed to the provider
cannot be recalled. Unrelated alerts (including canaries and pairing notices),
automatic permissions and open windows are not scheduled. A dropped push
never authorizes a request.

With `quiet` or `backup` configured, **any change to the console trust config
cancels all held calls** on reload, even if only an unrelated service changed.
The caller receives a denial and must retry under the new policy. A reload
with identical trust settings does not cancel held calls.

## Check the schedule

Use an isolated test deployment with private test destinations. Put the JSON
in the appropriate schedule variable, restart, and check startup before sending
a harmless call outside quiet hours. Expect the primary prompt first. Leave it
waiting for 30 seconds; verify only an eligible backup gets the extra link,
then deny it and check the audit decision. Try a request with more than 90
seconds of quiet time left: it should expire without a prompt. If it rings,
check UTC, the process environment and any existing window. Restore the old
environment and restart; retire test credentials and sessions.
