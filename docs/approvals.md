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
| Broker `/g/{id}` | Identity, bundle if any, every environment variable and secret name, command preview and digest. | 100 seconds, single use |
| Console `/approvals/{id}` | Session, service, method, host, full normalized path and query, body length and SHA-256. A digest alone doesn't tell you what a body does. | Up to 3 minutes |

The broker home page shows relay state, recent item requests, windows,
pairings, deny-list and pending secret grants. The console overview shows
vaults, rules, waiting calls and windows; **Agent sessions** and **OAuth apps**
are operator actions. Keep the two login audiences separate if necessary.
Refresh the page for current state; no push is required to decide.

## Items and secret grants

- **Approve once** releases this item request or authorizes this exact set of
  secrets. **Deny** releases nothing. An approval is not proof of delivery;
  check the broker's `release` audit event.
- For an **item** only, **Approve for N minutes** (1–120) covers the same
  fingerprint, proved requester key name and item. A different reason or
  command doesn't force another approval. Each automatic release is pushed
  and audited. Don't open a window just to rescue a slow request.
- For a **secret grant**, there's no window or remember option. The command
  preview is reported by the client, may stop at 200 characters and can be
  misleading. The digest binds the full argument vector, not the executable's
  contents or the client's behavior. One decision covers **all** the listed
  mappings. Ask for a smaller request instead of approving a subset in your
  head. [Standing identity grants](broker.md#grant-named-secrets) can skip
  this page entirely.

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

## Stop standing access

- Broker: close the item window on `/`. For a lost requester, also
  [deny-list the pairing and rotate the key](broker.md#suspend-or-revoke-a-pairing).
- Console: **Revoke** the window on the overview or session page. For a
  remembered decision, revoke the **grant** on the session, not just a window.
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
