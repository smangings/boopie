# Broker requests, devices and page API

[Handbook](../README.md) · [Reference](README.md) · [Decide a request](../approvals.md)

## Requests

Requesters call `aac run --id "<item id>::<reason>" …`. The broker splits on the
first `::`. It denies at once and reports the refusal (see [Pushes](notifications.md)) when:

- the ID part isn't the item in `items.json`, or the request is `--domain`/search;
- the reason is missing or blank (control characters are removed; it's cut to
  200 characters);
- the request ID was seen in the last 24 hours (kept across restarts);
- the requester's fingerprint, or the PSK name its request decrypted under, is
  on the deny-list;
- the fingerprint proved a different PSK name before (see [Pairing](pairing.md#pairing));
- 16 requests are already waiting.

Otherwise it pushes (priority high) and waits. Each request runs in its own task.
By default, without an [approval schedule](scheduling.md):

- **45 s** after receipt, a reminder push if nobody answered.
- **100 s** after receipt, a hard expiry: the reply is dropped (the SDK sends
  "Request denied") and the request is marked expired under the same lock a tap
  takes, so a later tap does nothing and the page shows it expired. Callers must
  not pass `aac run --timeout` under 100.

On the page: **Approve once**, **Approve for N minutes** (1-120), or **Deny**.
A window is keyed by (requester fingerprint, PSK name, item); while it's open,
requests from that fingerprint that decrypt under that same PSK are released at
once, each one pushed (default priority) and audited. The fingerprint is only
the relay's word, the PSK name is not, so another PSK holder sending under the
same fingerprint can't ride the window. Windows are listed and closable on the
page and are not kept across a restart.

### How a request is matched to its request ID

The SDK hands the app each request without the protocol's `request_id`; the ID
only reaches the `AuditLog` hook. Both come from the SDK's event loop, a single
task that handles one message at a time: for each request it first awaits
`AuditLog::write(CredentialRequested)` and then sends the request on a FIFO
channel. The hook appends to a FIFO queue and the consumer pops one entry per
request, so the n-th entry belongs to the n-th request. The entry's fingerprint
and query must also equal the request's; if not, or if the queue is empty, the
request is denied and the queue cleared. The queue is cleared whenever a new SDK
client starts. See `src/broker.rs`.

## How pairings are tracked

There is no pairing step on the broker: a requester holding a PSK from
`psks.json` pairs on its first `aac run`. The broker treats a fingerprint as
paired once a request from it decrypts (only then has the requester proved it
holds the PSK; the handshake alone doesn't prove it). Every new pairing of a
requester PSK is pushed (high) and audited with name and fingerprint. An
identity credential is different: `run --secret`, `secrets` and `secret read`
derive a stable client key from it, so one credential is one fingerprint and
one pairing row. The row is recorded, and it does not send a pairing push,
because that name is already configured. A later fingerprint under the same
identity name is recorded the same way, still without a push. The list keeps
the 256 most recently seen rows. A fingerprint that turns up under a
different PSK name is a sign that the relay, or another PSK holder, is posing as it:
that request is denied at once and the fingerprint's windows are closed. For a
requester PSK it is pushed (high) and audited with the old and new name. An
identity name is audited and not pushed. Its next request under the
new name is asked as usual.

On the broker's `GET /`, **Pairings** shows each retained fingerprint, its
latest proven PSK name, whether that name is configured as a secret identity
or a requester, and its deny-list status. First and last seen are UTC times
for the fingerprint, not the name. They include decrypted requests even if
access was denied. After eviction from the 256-row history, a returning
fingerprint starts a new row. Eviction does not lift a block.

**Revoke** blocks the fingerprint *and* the PSK name it proved. That also
blocks other devices sharing the name, closes matching approval windows and
denies waiting item requests. Delayed secret releases check both the original
fingerprint and identity, even if the pairing has since changed names.
**Allow again** on a pairing unblocks the fingerprint and the **currently
displayed PSK name** for all devices sharing it. It leaves a block on a former
name in place. Allowing just the PSK name leaves individually revoked
fingerprints blocked. Reload if the pairing changed since you opened the page. Blocks
survive restarts but don't erase a copied key: **rotate a compromised PSK
before allowing access again**.

Broker pairings and console machines are separate. A relay fingerprint does
not identify a console session issuer, even if their names match. To stop
machine-issued sessions, revoke the machine on the console too.

The SDK's connection cache is replaced by a store that never returns a cached
session. With the normal cache, a requester seen before may re-handshake with no
PSK, and only the relay's word says who it is. Here every session needs a PSK
handshake, so a relay can't pose as a paired requester, and no session keys are
written to disk. `aac run` with `AAC_TOKEN` set does a PSK handshake on every
run, so requesters notice no difference.

## The page

Served over the activation socket to a reverse proxy (Caddy, for example), which
must add `X-Approver-Email` from its login session and strip any copy a client sends.

| Route | |
|---|---|
| `GET /healthz` | `relay connected: yes` or `no`, then `audit writable: yes` or `no`. The only route without `X-Approver-Email`. |
| `GET /` | Relay state, requests of the last hour, open windows, pairings, deny-list. |
| `GET /r/<id>` | One request: requester, fingerprint, item, reason, status, buttons. |
| `POST /r/<id>/approve` | `csrf`, `mode=once` or `mode=window` with `minutes`. |
| `POST /r/<id>/deny` | `csrf`. |
| `POST /windows/revoke` | `csrf`, `fp`, `item`. |
| `POST /deny-list/add`, `/deny-list/remove` | `csrf`, `fp`. Revoke or allow the fingerprint and its proven PSK name. The single-use form is bound to the approver, action and displayed pairing. |
| `POST /deny-list/remove-psk` | `csrf`, `psk`. Takes a PSK name alone off the deny-list. |

For named secrets, open `GET /g/{id}` and use the gate's `POST /g/{id}/approve`
or `POST /g/{id}/deny` form with its single-use `csrf` (and [assertion](passkeys.md) where
required for approval). These and `/passkeys` are browser routes, not generated
[SDK](sdk.md) operations.

- Every route but `/healthz` needs exactly one non-empty `X-Approver-Email`.
  Both the phone page and admin console refuse repeated or comma-joined values.
- Only GET, HEAD and POST. Every POST needs `Origin:` equal to `AAC_BROKER_ORIGIN`
  exactly and `Sec-Fetch-Site: same-origin`, and a CSRF token issued with the page,
  bound to the request, fingerprint or PSK name it acts on and to the approver's
  email, and spent on first use. At most 2000 tokens are held; past that the
  oldest go first, a waiting request's tokens last, so a flood of page loads
  can't break a pending tap.
- Every response has `Content-Security-Policy` (with `frame-ancestors 'none'`, no
  scripts except the hash-pinned helper on passkey forms), `X-Frame-Options: DENY`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin` (not `no-referrer`, which makes browsers send `Origin: null` on the page's own POSTs).
