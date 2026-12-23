# Decide a request

[Handbook](README.md) · [Login and notifications](install.md#protect-the-pages)

Open the known HTTPS origin, not an unfamiliar sign-in link. A push can be
late, truncated, redacted or forged. Find the waiting request on the page
and compare the requester and operation with work you actually expect. If
in doubt **deny** and confirm separately. Denying a request doesn't revoke
the caller's credential.

| Page | Check before deciding | Time to decide |
| --- | --- | --- |
| Broker `/r/{id}` | Requester name, fingerprint, item label and reason. The caller supplies the reason; it doesn't constrain what happens to the item. | 100 seconds from receipt; reminder at 45 seconds |
| Broker `/g/{id}` | Identity, destination, bundle if any, every variable and secret name, masked command and digest for a run. **Stdout** sends a value to the requester directly. | 100 seconds, single use |
| Console `/approvals/{id}` (requested window) | Session, service or tool, duration and untrusted reason. No call is waiting. | Up to 3 minutes |
| Console `/approvals/{id}` (held call) | Session, service, method, host, full normalized path and query, body length and SHA-256. A digest alone doesn't tell you what a body does. | Up to 3 minutes |
| Console `/approvals/{id}` (SSH or git) | Session, key, host or repository, and what would be signed. For git, the repository name is the requester's claim. | Up to 3 minutes |

These are default waits. [Approval scheduling](reference/scheduling.md)
can shorten them. Queued requests are not actionable during quiet hours;
the deadline still runs. A backup notification does not grant voting rights.

The broker home page shows relay state, recent item requests, windows,
pairings, deny-list and pending secret grants. The console overview shows
vaults, rules, waiting calls and windows; **Agent sessions** and **OAuth apps**
are operator actions. Keep the two login audiences separate if necessary.
Refresh the page for current state; no push is required to decide.

## What the preview leaves out

**Verify the work independently or deny.** Compare with a trusted job
specification or contact the requester over a known channel. A digest can
help compare known inputs, not prove what a program will execute. Never ask
someone to paste secrets or raw arguments into a ticket or push.

- **Broker:** for `--secret` and `--bundle` the current client sends only a
  masked summary alongside the full argument digest. Even the gated page
  doesn't receive raw arguments; the broker masks again for older clients.
  Known paths remain distinct from bare program names. Unknown programs or
  ambiguous arguments and the rest are hidden. Two unrelated scripts can both
  appear as `bash -c [redacted]`. The 200-character summary can also be marked
  truncated or possibly truncated. A custom client can misreport the command
  or use returned values elsewhere. Ordinary pushes can include the summary.
- **Proxy:** the console doesn't know which program sent a call. The waiting
  page and unrestricted pushes can show selected masked fields from valid,
  uncompressed JSON objects or arrays (`application/json` or `application/*+json`,
  UTF-8; 16 KiB, eight levels, 128 values; preview up to 800 bytes on page,
  200 in push). Non-ASCII keys, duplicate
  keys ignoring ASCII case or ambiguous input can leave only length and hash.
  GraphQL shows at most a type and an untrusted explicit operation name,
  never the document or variables. A name like `ListItems` can label a
  mutation. Keep names non-sensitive. This is **not** [body enforcement](console.md#match-a-request-body);
  the preview doesn't change forwarded bytes, narrow a window or enter
  approval history, CLI output, metrics or audit logs.

## Who can vote

By default one gate identity suffices. For either gate, strip supplied headers
and set **one stable identity per person**. Aliases defeat two-person control;
a shared login cannot supply two distinct votes. Protected voter IDs use
1–254 visible ASCII characters without spaces or commas; `uid:` is reserved.
Comparison ignores ASCII case.

- **Console:** add `approvers` to a vault and `"two_person": true` to each
  service requiring a pair. [Example and offline check](console.md#match-a-request-body).
  A list must be nonempty and unique, with at least two entries for paired
  voting. Without a list, any two distinct eligible gate identities qualify.
  A list alone restricts the audience, not the number of votes. It limits
  approval visibility and decisions, [Activity](operations.md#review-activity),
  and grant, service and expiry edits. It **doesn't** isolate session metadata,
  session creation, machine management or other admin powers. Gate accordingly.
  The local socket can't list or decide protected approvals or make restricted
  edits. Protected pushes leave details on the page.
- **Broker:** [protect secret names across identities](broker.md#grant-named-secrets).
  Console lists don't apply.

[Passkey step-up](reference/passkeys.md) requires a fresh verified
assertion for each approval. If paired voting also applies, both people
verify, even when separate members of a bundle trigger the two requirements.
An operator code is never a substitute for a passkey or a second voter.
With [break-glass](reference/emergency.md) enabled, the
operator socket refuses code-free approvals and new `always` grants. Existing
grants and windows do not change.

Two-person pushes carry only the approval link, not a command or request
contents. Every two-person request requires fresh votes even with `always`,
a proxy allow rule or an open window.

For a harmless test, have two eligible people open the same request. Only
**Approve once** or **Deny** apply. Check **1 of 2** after the first vote:
no fetch, no release, no extended deadline. A repeated voter can't finish it;
one eligible denial ends it. Check `approval_vote` or `secret_vote` in audit
for distinct voters and counts. Votes require successful audit writes and
partial votes don't survive restart. Verify an unlisted account cannot see
the restricted approval. To change membership, review the new list and
[reload](console.md#change-a-running-policy); omitting it broadens access.

## Items and secret grants

- **Approve once** releases this item request or authorizes this exact set of
  secrets. **Deny** releases nothing. An approval is not proof of delivery;
  check the item `release` event or the requesting command's result.
- For an **item** only, **Approve for N minutes** (1–120) covers the same
  fingerprint, proved requester key name and item. A different reason or
  command doesn't force another approval. Each automatic release is pushed
  and audited. Don't open a window just to rescue a slow request.
- For a **secret grant**, there's no window or remember option. One decision
  covers **all** listed mappings. Ask for a smaller request if necessary.
  [Standing grants](broker.md#grant-named-secrets) can skip the page for an
  ordinary run, never for [stdout](broker.md#read-one-value), passkeys or paired votes.

## Proxy calls

**Approve once** releases one held call for a policy recheck. **Deny**
rejects that call. Prefer those buttons. Two broader options may appear:

| Choice | Applies to | Persists after restart? |
| --- | --- | --- |
| **Approve for N minutes** | Future permission prompts from this session to this target for 1–120 minutes. Calls are audited but not pushed. | No |
| **Approve and remember** | Saves an `always` grant for this session and target. | Yes, subject to session and policy changes |

A target is **one tool**, or a **whole service** if it has no tools. It can
cover many URLs, methods and bodies, not just the displayed request. A call
matching several tools or none on a service with tools can't create standing
access. An `approval` rule asks every time. A window or remembered decision
can't bypass a block, revoked access or a spent rate limit. Policy may have
changed while the call waited. [How the proxy decides](console.md#predict-the-decision).

A successful vote isn't a send. The waiting proxy consumes a **one-use proof**
bound to the held request, session, policy revision and deadline. Check for
`approval_cancelled` or `proxy_deny` against the same approval ID after an
`approve`. A grant edit or service removal can cancel a partial vote. Policy
and access are rechecked through dispatch; `changed_before_send` means the
final check failed even after authorization and rate charging. Verify standing
access via `window_open` or `grant`, not `approve` alone.

**Session writes paused after Remember?** The grant can already be active
while even revocations fail to save. Isolate traffic, check storage and
`remember_cleanup_failed`, restart the console and verify actual grants before
retrying revocations. Don't repeat the approval or delete `sessions.rollback`.
Startup restores it if present; otherwise the committed grant may remain.
Export/import refuse provisional state. [Recovery details](reference/votes.md#remember-and-recovery).

## Requested windows

A [request for temporary access](proxy.md#request-an-approval-window) is
not a preview of any specific call. Open the gated console's waiting list
or the notification link. Check the session ID, service, tool and duration.
Treat the reason as untrusted text, **not a restriction**. Any holder of
that session can use the window for repeated calls matching the target,
including different bodies. With no tools this covers the whole service.
If that is too broad, **Deny** and ask for individual calls instead.

Only **Approve for up to N minutes** or **Deny** is offered. The duration
is fixed by the request, starting at approval and capped by the session end.
There is no Approve once or Remember. The reason is omitted from the push,
activity and decision history. Verify the window on the session page;
[revoke it](#stop-standing-access) when the work is complete.

## Stop standing access

- Broker: close the item window on `/`. For a lost requester, also
  [deny-list the pairing and rotate the key](broker.md#suspend-or-revoke-a-pairing).
- Console: **Revoke** the window on the overview or session page. For a
  remembered decision, revoke the **grant** on the session, not just a window.
  Standing `always` from the trust config, including SSH hosts and repos, is
  listed on **Always** with a revoke button.
  Check the underlying policy: removing a restriction can *increase* access.
  Remove the service or end the session for a hard stop on future calls.
  Operators can also use [admin commands](commands.md#console-operator).
- Verify the window or grant is gone. Preview again with `boopie check` for
  the affected session. Neither revocation nor restart recalls a delivered
  value or undoes an upstream operation. [Incident checklist](operations.md#revoke-access).

## When a button fails

A stale form, another decision, expired login or mismatched origin can all
prevent a POST. Sign in again and reopen the request. Forms require the exact
configured `Origin`, `Sec-Fetch-Site: same-origin` and a fresh single-use
CSRF token bound to the action and approver. Don't replay the POST or relax
the gate. An expired request needs a new call. If delivery is uncertain,
check audit and upstream state before retrying anything with side effects.
