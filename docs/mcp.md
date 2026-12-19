# Host a tool server behind the MCP gateway

[Handbook](README.md) · [Console setup](console.md) · [Approvals](approvals.md)

Use the gateway when an MCP client needs to call selected tools but must
not hold the upstream key. Boopie hosts the client-facing MCP server on
its **console proxy listener**, not the approval website. Connecting needs
approval. That decision never approves a tool.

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

## Approver: check the scope

Verify the session and service. `MCP /initialize` opens a connection only.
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

- `POST /mcp/<service>` takes one JSON-RPC 2.0 object over HTTP/1.1 with
  `Content-Length` and `Content-Type: application/json`. Advertise JSON and
  `text/event-stream`; responses use JSON only. Use integer or short string
  request IDs (up to 128 bytes). No batches, duplicate keys, browser Origin,
  alternative authentication headers, streaming GET, DELETE, pagination,
  server callbacks or non-tool capabilities. Requests and upstream JSON
  are limited to 256 KiB, depth 32 and 8,192 values. The shared proxy limit
  is 64 connections; header/body deadlines are 10/30 seconds. After
  reading the body the listener allows the configured approval wait plus
  45 seconds for the entire exchange, including client writes.
- Each authorized call gets a **fresh** private upstream initialization,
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
- To disable, end affected sessions, remove the **whole** service and reload.
  Don't just remove `mcp_path`: that creates an ordinary HTTP service.
  Rotate an exposed upstream key at its source. Revocation and rollback
  can't undo sent calls. Remove the service before reverting to an older
  binary that won't recognize the field.
