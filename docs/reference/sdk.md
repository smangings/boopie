# Client SDKs

[Handbook](../README.md) · [Reference](README.md) · [Use the SDKs](../clients.md)

`clients/typescript/` (package `boopie-client`) and `clients/python/` (package
`boopie-client`, module `boopie_client`) are clients for the two pages: the
phone page (`ApprovalService`) and the admin page (`ConsoleService`). Both use
the official Smithy clients and runtimes. Use Node 22.18+ (CI uses Node 24)
and Python 3.12+. Neither package is published; both are marked private.

Use the page adapters below, not the underlying generated clients directly.
The raw clients expect REST JSON, not a login gate, and their default transports,
model printing and debug logs do not provide the protections described here.

They are for operator scripts: create or end an agent session, move its end
time, grant a service, approve or deny a request. They talk to the pages the
way a browser does, through your login gate. Whoever holds the gate credential
you give a client can approve requests, so keep it away from agents: an agent
that can approve its own requests defeats the approval.

| Service | TypeScript | Python |
|---|---|---|
| Phone page | `boopie-client/approval`: `ApprovalServiceClient` | `boopie_client.approval`: `ApprovalServiceClient` |
| Admin page | `boopie-client/console`: `ConsoleServiceClient` | `boopie_client.console`: `ConsoleServiceClient` |
| Shared | `boopie-client`: `formFields`, `forms`, `Payload`, `ServiceError`, `TransportError` | `boopie_client`: `form_fields`, `forms`, `Payload`, `ServiceError`, `TransportError` |

## Submit a form

First [set up the local package and gate authentication](../clients.md#read-a-page).
Only use an isolated test deployment, a dummy item and a test service. Verify
the gate and form independently before submitting. **Never auto-approve from
a push link.** These are separate examples; creating a session grants access.

```ts
import { ConsoleServiceClient } from "boopie-client/console";
import { formFields } from "boopie-client";

const authorization = process.env.GATE_AUTHORIZATION;
if (!authorization) throw new Error("Gate credential missing");
const admin = new ConsoleServiceClient({
  endpoint: "https://console.example.com",
  headers: { authorization },
});
const page = await admin.newSession();
const { location } = await admin.createSession({
  form: { ...formFields(page.body, "/sessions"), label: "trial", hours: "1", service: ["demo/echo"] },
});
```

```python
import os
from boopie_client import form_fields
from boopie_client.approval import ApprovalServiceClient

page = ApprovalServiceClient(
    "https://approvals.example.com",
    headers=lambda: {"Authorization": os.environ["GATE_AUTHORIZATION"]},
)
request_id = input("Independently verified test request ID: ")
request = page.get_request(id=request_id)
if input("Approve this verified dummy request once? Type yes: ") != "yes":
    raise SystemExit("No decision sent")
page.approve_request(
    id=request_id,
    form={**form_fields(request.body, f"/r/{request_id}/approve"), "mode": "once"},
)
```

Check the test session on the console and **end it**, or verify the single
item decision and release in the broker audit log. If the network fails,
check the resulting state before submitting anything again. Revoke temporary
gate credentials and remove the test pairing after the exercise.

## How a call works

- `endpoint` is the page as the login gate serves it. A path prefix is kept. A
  user name or password in the URL is refused; put the gate's credential in
  `headers`, a map or a function called before each request.
- Every POST sends `Origin` and `Sec-Fetch-Site: same-origin`, which the gate in
  `src/gate.rs` requires. `Origin` is the endpoint's origin unless you set
  `origin`; it must equal `AAC_BROKER_ORIGIN` or `BOOPIE_ORIGIN` exactly.
- Each form needs the single-use `csrf` field from the page that showed it.
  `formFields(page, action[, match])` / `form_fields(page, action, match)`
  return the hidden fields of the first form posting to `action` whose hidden
  fields include `match`; merge your own fields over them. Fetch the page again
  for the next post. A repeated field, such as `service`, takes a list.
- Both clients connect directly by default, ignoring `HTTP_PROXY`, `HTTPS_PROXY`,
  `ALL_PROXY` and their lowercase forms, even with `NODE_USE_ENV_PROXY=1`.
  To use a proxy or custom TLS settings, pass a trusted `agent` for the endpoint
  protocol (TypeScript) or a trusted `opener` that never follows redirects
  (Python). Use HTTPS to protect the gate credential in transit.
- Each operation makes one attempt. Redirects are never followed. An operation
  modeled to return `303` accepts a single root-relative `location` only
  if it matches a GET page (status `200`) of the same service,
  optionally under the endpoint's path prefix. For example, `/sessions/abc/token`
  is valid for the admin page. Absolute URLs, `//`, dot segments, escapes,
  queries, fragments and missing or duplicate locations raise `ServiceError`.
  A login gate must use a distinct sign-in route, not a modeled page.
- Other unexpected statuses raise a modeled error (`NotFound`, `Forbidden`,
  `BadRequest`, `InternalError`) or a plain `ServiceError` for an unmodeled
  status such as a gate's `401`.
- `TransportError` reports a fixed category and `code`, never the underlying
  exception: timeout (`ETIMEDOUT`), cancellation (`ABORT_ERR`, TypeScript),
  connection refused/reset (`ECONNREFUSED`/`ECONNRESET`), host not found
  (`ENOTFOUND`), TLS verification failure (`TLS_ERROR`), malformed reply
  (`INVALID_RESPONSE`), oversized body (`RESPONSE_TOO_LARGE`) or other failure
  (`REQUEST_FAILED`). Defaults are 30 seconds (`timeoutMs` in TypeScript,
  `timeout` in seconds per socket operation in Python) and 1 MiB
  (`maxResponseBytes` / `max_response_bytes`).

## What stays out of output

- Clients print their endpoint, not their headers. Errors don't print request
  headers or bodies, abort reasons or raw transport errors.
- A `Payload` prints only its size and a known media type without parameters.
  Only `text()` or `bytes()` return the content. Don't log the token page's
  contents, a machine creation page, a secret-change form, or the hidden form
  fields. Response headers such as `location` are
  accessible by name but omitted from Python `repr` and non-enumerable in
  TypeScript (including JSON and object spread).
- A `ServiceError` prints the operation, error name or `unexpected redirect`,
  and HTTP status. `serverMessage()` / `server_message()` explicitly return
  up to 200 characters of **untrusted** response text. It may echo credentials
  or form fields; don't log it.
