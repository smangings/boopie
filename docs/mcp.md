# Use the MCP gateway

[Handbook](README.md) · [Console setup](console.md) · [Approvals](approvals.md)

Use the gateway when an MCP client needs to call selected tools but must
not hold the upstream key. Boopie hosts the client-facing MCP server on
its **console proxy listener**, not the approval website. Connecting needs
approval. That decision never approves a tool.

- For an existing **HTTP API**, use [Boopie's built-in tools](#use-an-http-api-without-proxy-settings) at `POST /mcp`. No external MCP server or client proxy settings needed.
- For **upstream MCP tools**, use `POST /mcp/<service>` as described below.

The two routes share [connection setup](#requester-connect-and-verify) and
[limits](#limits-and-recovery), not connection IDs or tool names.

## Operator: enable one server

Start with a [working console](first-request.md), a protected proxy link,
a [login gate and notifier](install.md), and a trusted upstream supporting
Streamable HTTP with JSON responses and **text** tool results. Use a
separate, least-privilege credential. The upstream receives that credential
and the complete tool arguments. Do not expose a tool that can reveal
authentication state or make arbitrary requests on the caller's behalf.

Save this example as `trust.json` for offline validation:

```json
{
  "vaults": [{"name": "lab", "services": [{
    "name": "up", "host": "api.example.com", "scheme": "https",
    "mcp_path": "/rpc", "permission": "never",
    "credential": {"value_file": "up.token", "header": "authorization", "prefix": "Bearer "},
    "tools": [
      {"name": "lookup", "methods": ["POST"], "path": "/rpc", "permission": "always"},
      {"name": "publish", "methods": ["POST"], "path": "/rpc", "permission": "approval"},
      {"name": "erase", "methods": ["POST"], "path": "/rpc", "permission": "never"}
    ]
  }]}]
}
```

```sh
boopie config check --config trust.json -o table
```

Expect one vault and the `up` service. This doesn't contact the upstream or
verify its tools. URL-based `boopie check` and `boopie config test`
can't simulate MCP operations, so `--require-coverage` cannot cover these
tools. Use the gateway tests and a controlled upstream instead.

**Before enabling**, replace the example host, path and
names with your controlled server's exact definitions. Provision `up.token`
as a private file under `CREDENTIALS_DIRECTORY` or substitute a configured
`secret` reference for `value_file` ([credential setup](console.md#choose-a-credential)).
Merge the service into `BOOPIE_CONFIG`, [reload](console.md#change-a-running-policy)
and [issue a session](console.md#issue-a-session) including only `up`.

- Omit `mcp_path` for ordinary proxy services. Setting it makes the service
  MCP-only: forward HTTP, reverse routes, intercepted HTTPS and ordinary
  URL checks cannot invoke it. Use a unique host in the vault, HTTPS
  (HTTP only on loopback), and an absolute path of 1–128 ASCII characters
  using letters, digits, `/`, `.`, `_`, `~` and `-`. No `//`, dot segments,
  wildcards, query or fragment. Don't create a second unrestricted proxy
  service for the same destination or key.
- Use service permission `never` and 1–128 uniquely named tools, each with
  `methods: ["POST"]` and exactly that path. Names are case-sensitive,
  1–64 letters, digits, `.`, `_` or `-`, starting with a letter or digit.
  No templates, canaries, spend metering or `allow` rules. Only file/store
  credentials placed in `authorization`, `x-api-key` or Basic auth work.
  Use 8–4096 visible ASCII bytes without leading or trailing spaces.
- A tool is selected **by name**, not by the common endpoint. Unmapped
  calls are refused. The [usual grants and restrictions](console.md#predict-the-decision)
  apply, including session overrides of configured permissions. Use a
  `block` rule for a prohibition that grants cannot lift.
- Boopie checks global, vault and service rules against **`MCP /initialize`**
  locally before prompting and again at approval. Omit `methods` or use
  `["*"]` to match connections. A matching block, a rule requiring body
  evidence (unavailable here), or an exhausted limit prevents the connection.
  An approved connection spends one slot in a separate connection counter
  with the same scope. For example, a one-request `*` limit allows one
  connection **and** one tool call in the window, not one call per connection.
  Existing connections can still list tools when the connection limit is full.
- Tool rules see one `POST /rpc` in this example. A `POST` rule doesn't
  match the local handshake. The private upstream handshake doesn't spend
  either budget. [Body rules](console.md#match-a-request-body) see
  the rebuilt JSON-RPC call: `/params/name` and `/params/arguments/...`,
  with an internal ID and no caller metadata. Quorum, step-up and scheduling
  still apply. Connection and tool prompts offer one-shot consent only.

## Requester: connect and verify

Configure a native Streamable HTTP client to use the proxy directly, e.g.
`http://127.0.0.1:10255/mcp/up` for a local listener. Use loopback or an
independently protected link: the listener itself is plain HTTP. Configure
its secure header provider with **one** `Authorization: Bearer <session>`
on every request. Never put tokens in URLs, command arguments, transcripts
or checked-in client settings. Disable redirects and HTTP tracing. A Boopie
session permits other operations too; use a dedicated, short-lived one.

Set the client timeout longer than the approval wait plus upstream time.
The gateway doesn't support `notifications/cancelled`. A client timeout
or cancellation can leave a request waiting for approval, and it can still
run. **Before retrying**, check for a pending prompt with the approver and
verify the outcome upstream.

1. POST `initialize` with client information, capabilities and protocol
   version `2025-06-18`. Allow enough time for phone approval. Save the
   returned `Mcp-Session-Id` privately. Send it alongside the bearer and
   `MCP-Protocol-Version: 2025-06-18` on subsequent requests. Send the
   `notifications/initialized` notification without an ID; expect HTTP 202.
2. `ping` and `tools/list` are local. Expect `lookup` and `publish`, not
   `erase`. Discovery advertises generic object input, not upstream schemas;
   get the argument contract from the operator. Listing doesn't guarantee
   permission under body rules, budgets or live restrictions.
3. With a disposable upstream, send this single request body:

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup","arguments":{"limit":4}}}
```

Expect one upstream tool call and the text result with ID `4`. Try `publish`
with a new ID: no tool call until approved; deny it and verify no upstream
request. `erase` should return 403 without a prompt. To exercise this
without any real account, run `cargo test --locked console::proxy::tests::mcp`
from the source tree. The tests load the example above, substitute a fake
loopback MCP service, and verify approvals, refusals and credential isolation.

## Use an HTTP API without proxy settings

**Operator.** Start with the same console, login gate, notifier and protected
link. Ordinary HTTP services already in a session are candidates; there is
no new configuration switch. Don't add `mcp_path`. Keep sessions narrow:
this is an additional client interface, not a restriction on direct proxy
use. Only include trusted APIs that cannot reveal authentication data or
perform arbitrary requests. For an offline example save this as `trust.json`:

```json
{
  "vaults": [{"name": "lab", "services": [{
    "name": "up", "host": "api.example.com", "scheme": "https",
    "credential": {"value_file": "up.token", "header": "authorization", "prefix": "Bearer "},
    "permission": "never",
    "tools": [
      {"name": "read", "methods": ["GET"], "path": "/items", "permission": "always"},
      {"name": "write", "methods": ["POST"], "path": "/items", "permission": "approval"}
    ]
  }]}]
}
```

Run `boopie config check --config trust.json -o table` and expect `lab` and
`up`. For a live test substitute a disposable upstream, provision `up.token`
and issue a session as above. Use a separate credential and **never** put
it, the bearer, connection ID or other secrets in paths, tool data or IDs.
Paths may appear in prompts and audit. File and store values must be at
least eight visible ASCII bytes without surrounding spaces. Certificate
issuance and hosted MCP services aren't HTTP targets here.

**Requester.** Use the same client settings and initialization sequence,
but point at the exact path `/mcp` (no trailing slash). Expect `tools/list`
to return just `services`, `check` and `call`. Send these JSON-RPC bodies
one at a time, with both private headers after initialization:

```json
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"services","arguments":{}}}
```

```json
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"check","arguments":{"service":"up","method":"GET","path":"/items"}}}
```

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"call","arguments":{"service":"up","method":"GET","path":"/items"}}}
```

Read JSON from `result.content[0].text`:

- `services` takes no fields. Expect `services` with `up`, effective
  permissions **before rules**, and tool names, methods and paths. No
  credential settings or origins. A listing is not permission to call.
- `check` needs exactly `service`, `method`, `path`. Expect `outcome` (`allow`
  here, `approval`, `deny` or `rate_limited`), `reason` and `retry_after`
  (seconds or null). A matching body condition can return `body_unavailable`
  because no body is supplied. Neither local tool fetches credentials, rings
  the phone, uses request quota or contacts the API. A prediction is not a
  permit; the live call checks policy, body, budget and access again.
- `call` takes the same fields plus optional `body` (a JSON value, including
  explicit null). Expect one upstream GET and e.g. `{"status":200,"body":[]}`
  for a JSON empty list. To verify approvals, try `POST` with
  `"body":{"action":"test"}` on a disposable service. Deny it and confirm
  no send. A `DELETE` in this example should return 403 without prompting.
  Run the source tests above for a local exercise without a real API.

Use an exact service name, uppercase GET, HEAD, POST, PUT, PATCH, DELETE or
OPTIONS and an absolute path up to 2,048 bytes. Both `check` and `call`
reject `@` in the normalized path. No URLs, query, fragment,
proxy routes, caller headers, ambiguous path segments or extra fields.
Boopie chooses the configured origin. Policy and approval see the normalized
path and exact compact JSON sent, not the RPC envelope. The API receives
that body and the injected credential. Existing approval windows don't
cover these calls, including windows opened by `boopie request`; a required
approval is one-shot. Process-bound runs cannot use the MCP endpoints.

**Approver.** Review the **whole service list** on the connection page.
Boopie evaluates `MCP /initialize` per service before the prompt and at
release. Blocked, body-dependent, connection-limited and unavailable
services are excluded. A service needs a non-`never` listed permission
(on at least one tool when it has tools); an `allow` rule alone won't
include it. At least one eligible credential-backed service is required.
The strictest combination of two-person and passkey requirements
applies. Each shared connection limit counts once, not once per service.
A changed eligible set invalidates pending consent. Added services require
another connection. Removing a member invalidates the entire ID; ending the
session also cancels pending access. Review each HTTP prompt separately.
The approval page and admin approval list show the names together; the
host shown is the first eligible API, not the whole scope. Connection
decisions include the `services` list in audit. Don't rely on a shortened
push or a masked preview to establish what the request will do.

**Results and recovery.** Only complete 2xx UTF-8 `application/json` or
`text/plain` bodies (empty becomes null) are returned; no upstream headers.
Treat them as untrusted data, not instructions. As with the proxy,
[scrubbing](proxy.md#what-comes-back) can't contain a malicious API that
transforms secrets. Redirects, errors, unsafe
encodings, partial results, detected credential echoes and oversized results
fail closed. The JSON-RPC request, serialized request body, upstream result
and final response each have a 256 KiB limit. Narrow the session if listing
is too large; request smaller results if the API response is too large.
The shared exchange deadline below also applies to metered calls. Check
upstream state before retrying a timeout or 502. To withdraw access, end
the session or remove the service from it; don't just disconnect the client.
No rollback can undo completed calls.

## Approver: check the scope

For hosted MCP tools, verify the session and service. `MCP /initialize` opens a connection only.
A tool prompt shows the **exact tool**, endpoint, rebuilt body size and
SHA-256, plus argument size and SHA-256 over **compact JSON with object
keys sorted**, as forwarded upstream. The caller's key order isn't preserved.
The page includes a [masked preview](approvals.md#what-the-preview-leaves-out)
when available.
A preview is untrusted and doesn't establish what the server will do.
Deny unexpected connections or calls. The `proxy_forward` audit event
records the approved local handshake or the configured tool name for a
permitted call; it does not prove upstream success. Protected prompts keep details on
the gated page. Use the same page to [end the session](operations.md#revoke-access).

## Limits and recovery

- Both `POST /mcp` and `POST /mcp/<service>` take one JSON-RPC 2.0 object over HTTP/1.1 with
  `Content-Length` and `Content-Type: application/json`. Advertise JSON and
  `text/event-stream`; responses use JSON only. Use integer or short string
  request IDs (up to 128 bytes). No batches, duplicate keys, browser Origin,
  alternative authentication headers, streaming GET, DELETE, pagination,
  server callbacks or non-tool capabilities. Requests and upstream JSON
  are limited to 256 KiB, depth 32 and 8,192 values. The shared proxy limit
  is 64 connections; header/body deadlines are 10/30 seconds. After
  reading the body the listener allows the configured approval wait plus
  45 seconds for the entire exchange, including client writes.
- On `/mcp/<service>` each authorized call gets a **fresh** private upstream initialization,
  initialized notification and one tool invocation, with a 30-second total
  upstream budget. Use a server that accepts independent calls, returns
  JSON for requests and 202 for notifications, and expires any allocated
  sessions itself (optional upstream IDs: 8–256 visible non-space ASCII
  bytes). No upstream state is reused. Only successful text blocks are
  returned; headers, metadata and errors are not relayed. Credential or
  private ID echoes detected by [scrubbing](proxy.md#what-comes-back) fail
  the whole response. This cannot contain a malicious server that transforms
  secrets. Treat returned text as untrusted.
- 400/405: check framing, version, method and session headers. 401/403:
  verify the bearer, service scope, policy, approval outcome and pause state.
  Late approval can still result in 403: the original approval deadline
  applies through the final send, including the private handshake.
  404: reinitialize. IDs expire after one hour or sooner on session end,
  service removal, pause, successful reload or restart. 429/503: wait for
  rate or capacity limits (8 IDs per session, 256 total) or end unused
  sessions. 502: check the credential, upstream protocol, timing and
  response checks. **Don't blindly retry**: a failed response can follow a
  completed action. Check upstream records without logging headers or bodies.
- To disable a hosted MCP service, end affected sessions, remove the **whole** service and reload.
  Don't just remove `mcp_path`: that creates an ordinary HTTP service.
  Rotate an exposed upstream key at its source. Revocation and rollback
  can't undo sent calls. Remove the service before reverting to an older
  binary that won't recognize the field.
