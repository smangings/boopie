# Automate the approval and admin pages

[Handbook](README.md) · [SDK reference](reference/sdk.md) · [SDK tests](reference/building.md#test-the-page-clients)

These clients are for **trusted operator scripts**, not requesters. They
call the HTTPS pages through the login gate, not the agent proxy, relay or
local operator socket. Anyone holding a gate credential may be able to
approve requests or mint sessions. Never give one to an agent.

Both packages are private in this checkout and use the official Smithy
runtimes. Use the files from the same revision as the server. Don't install an
unverified package with the same name from a registry. Use the page adapters,
not the generated REST JSON clients directly.

| Page | Python module | TypeScript import | Operations |
| --- | --- | --- | --- |
| Broker | `boopie_client.approval` | `boopie-client/approval` | `ApprovalServiceClient`: health, index, item request and decision, revoke window, manage deny-list. [Approval model](../model/approval.smithy) |
| Console | `boopie_client.console` | `boopie-client/console` | `ConsoleServiceClient`: health, overview, sessions, token page, grants, services, expiry, approvals, windows, OAuth, Activity, machines, connect decisions, secret changes and emergency pause. [Console model](../model/console.smithy) |

There is one method per modeled operation. Broker secret-grant pages (`/g/`)
and passkey enrollment aren't in the generated SDK. Use the protected page
for those and for votes requiring [passkey verification](reference/passkeys.md).
A form helper does not perform WebAuthn.

- `get_activity(outcome='blocked')` / `getActivity({outcome: 'blocked'})`
  returns [filtered HTML](operations.md#review-activity), not a global event
  feed. The gate identity determines visible vaults.
- Use the [machine and connect pages](console.md#obtain-a-session-over-https)
  for human review. A machine creation response contains the one-time key.
  `decide_connection` / `decideConnection` is for the gated decision, not
  starting or redeeming a session. Confirm the code independently first.
- `set_kill_switch` / `setKillSwitch` accepts the overview form for **pause
  only**, with its current revision. A machine resume is not a system resume.
  [Restoring releases](operations.md#pause-and-recover) requires the operator socket.

## Read a page

Use your gate's supported authentication. The examples assume a trusted
launcher provides `GATE_AUTHORIZATION` containing the complete HTTP
Authorization value, **not** a Boopie session. Don't type it into shell
history. An interactive-only gate may not support this flow. Change the
endpoint to the appropriate HTTPS origin. Only print success, not page data.

**Python 3.12+**: install [clients/python](../clients/python) into an isolated
virtual environment so the Smithy runtime packages are available.

```python
import os
from boopie_client.approval import ApprovalServiceClient

client = ApprovalServiceClient(
    'https://approvals.example.com',
    headers=lambda: {'Authorization': os.environ['GATE_AUTHORIZATION']},
)
page = client.get_index()
print('Broker index received')
```

**Node 22.18+**: from [clients/typescript](../clients/typescript) run
`npm ci --ignore-scripts` then `npm run build` with the locked dependencies
available. Run this as an ES module in that package, or use the built package
as a local dependency.

```ts
import { ConsoleServiceClient } from 'boopie-client/console';

const authorization = process.env.GATE_AUTHORIZATION;
if (!authorization) throw new Error('Gate credential missing');
const client = new ConsoleServiceClient({
  endpoint: 'https://console.example.com',
  headers: { authorization },
});
const page = await client.getOverview();
console.log('Console overview received');
```

A successful GET tests transport. Confirm the expected page or form before
acting; a login screen could also be HTML. Both clients connect directly by
default, ignoring environment proxy settings. Use only a trusted `agent`
(TypeScript) or non-redirecting `opener` (Python) to customize transport.

## Change state safely

1. Read the matching page as the intended approver. Inspect the operation
   and ID independently. Never auto-approve based on notification text.
2. Extract hidden fields with `form_fields(page.body, action)` in Python or
   `formFields(page.body, action)` in TypeScript, imported from the package
   root. Use `forms` or a third match argument to distinguish repeated forms.
   Merge the chosen inputs, using lists for repeated fields like `service`.
   For `/sessions`, the first form is manual. To select a [session template](console.md#session-templates),
   match its hidden `template` field, for example
   `form_fields(page.body, "/sessions", {"template": "agents/item-review"})`.
   Submit **only** the returned fields, without manual inputs. Verify the
   displayed scope first; a template name alone doesn't guarantee access limits.
3. Submit that form **once** with the modeled method. The client supplies
   `Origin` and `Sec-Fetch-Site`; origin defaults to the endpoint origin.
   For example, to deny a known test item request with the Python client:

   ```python
   from boopie_client import form_fields
   request_id = '<test-request-id>'
   detail = client.get_request(id=request_id)
   fields = form_fields(detail.body, f'/r/{request_id}/deny')
   client.deny_request(id=request_id, form=fields)
   ```

4. Verify the resulting state and audit identity before another attempt.
   In [two-person mode](approvals.md#who-can-vote) a successful response
   may mean just the first vote. Never automate both voters.
   Redirects aren't followed. Expected 303 responses return a validated
   same-service route in `location`; use the corresponding GET method.
   Fetch fresh CSRF fields for every POST. If a test created access, end
   the session or [revoke the grant or window](approvals.md#stop-standing-access).

`ServiceError` covers modeled errors and unexpected responses, including
login redirects and 401. Check endpoint, gate login, ID, origin and CSRF.
`TransportError` reports a category and code. Check TLS, DNS, timeout
(default 30 seconds) and response size (default 1 MiB). Don't log payload
contents, hidden fields, locations or untrusted `server_message()` /
`serverMessage()` text. Revoke the gate credential when retiring automation.
