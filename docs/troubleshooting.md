# Troubleshoot a failed request

[Handbook](README.md) · [CLI exit codes](commands.md#output-and-exit-status) · [Health probes](operations.md#check-health)

**Unexpected approval or suspected exposure?** Deny it. Use the [pause and
recovery procedure](operations.md#pause-and-recover) and [revoke the affected
access](operations.md#revoke-access). Check scope: a standalone console pause
doesn't stop a separate broker. Nothing recalls an already delivered secret.

For a support report record the binary version, UTC time, operation, ID (not
token), exit code and decision header. Don't attach raw requests, session files,
command arguments, logs or screenshots containing credentials. A lost reply
isn't evidence that a write failed. Check audit and the destination before
trying again.

## I can't start or connect

| Symptom | Next check |
| --- | --- |
| Service refuses startup | Check the named input against the [broker](reference/broker.md) or [console](reference/console.md) table. Use the service UID, real private state directory and a single writer. Check both plain and sealed filenames. Don't delete locks or state. |
| Probe fails | Set the page socket path even with systemd. Inspect `/healthz` via the gate. Check audit storage and [verify the chain](operations.md#verify-and-ship-audit-logs); a healthy probe alone doesn't prove relay or proxy availability. |
| `status` says `not_configured` or `proxy_down` | Match the [session source and proxy URL](reference/profiles.md). Check file owner, mode and parent paths. Test the private network route. Never send the token to a different proxy to try it. |
| `connect` or machine issuance refused | Check issuer TLS, key expiry, selected services, row limits and [issuer throttles](reference/sessions.md#issuer-api). A refusal can leave the **old** session file intact. End stranded sessions before issuing another. |
| Git helper, CA or attachment rejected | Check the [exact proxy and CA](reference/attach.md), conflicting inherited settings and [supported Git transports](reference/git.md). Don't disable certificate verification. |

## Nothing is waiting

1. `boopie check` previews policy; it never submits a call. A block, exhausted
   rate limit or missing body evidence can deny before a prompt. Compare the
   [decision reason](reference/agent.md) and [policy order](reference/policy.md).
   An open window, grant or matching `allow` can also explain a missing prompt.
2. For a broker request, check [the item ID and reason](reference/requests.md),
   relay, pairing type, device blocks and [identity grants](reference/identities.md).
   A missing or denied bundle member refuses the whole request. An approved
   fetch can still fail: check reader scope, exact key, uniqueness, expiry and
   [reader limits](reference/readers.md), not a broader fallback token.
3. Open the expected gate directly. Check the logged-in identity and
   [voting requirements](approvals.md#who-can-vote); the operator socket is
   not a substitute. Check [quiet hours](reference/scheduling.md) in UTC and
   the [delivery queue](reference/notifications.md). The deadline runs while
   queued. Don't send repeated calls to force a notification.
4. If a form fails, [refresh and verify the request again](approvals.md#when-a-button-fails).
   For passkeys check the exact HTTPS origin, trusted owner and challenge age.
   For terminal codes check the clock and replay state. Never promote an
   unverified candidate or truncate the replay file.

## The decision succeeded, but the operation didn't

- **Proxy:** compare `X-Boopie-Decision` with the [failure table](proxy.md#diagnose-a-failure).
  `approve` records a decision; even `proxy_forward` isn't proof of delivery.
  Review [Activity](operations.md#review-activity) and correlated cancellations.
  Disconnected waits can still occupy the four per-session and sixteen total
  approval slots until their deadlines.
- **Budget blocked:** reconcile usage before [recovering a shared budget](reference/spend.md#recover-or-reset).
  Raising `recover` preserves recorded totals. Raising `reset` clears them.
- **Secret change:** check `secret_change_intent` and `secret_change_outcome`
  under the same ID. If uncertain, [inspect the store before another write](reference/writer.md#submit-and-review).
- **After repair:** try one harmless operation, confirm its audit outcome and
  verify a disallowed operation still fails. Close test windows, remove test
  grants, end temporary sessions and delete private test material.
