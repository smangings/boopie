# Trust model

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

`BOOPIE_CONFIG` is the path to a JSON file. There is no built-in path.
`examples/trust.json` is a complete example with a fake host. `boopie config
check` checks a trust file without starting boopie, and `boopie config test`
runs calls through its policy (see [Policy tests](tests.md)).

A vault is a box of services. A service is one host, a scheme (`http` or
`https`), one credential (or a canary), and a permission. A service can
take its host, scheme, credential placement, and tools from a built-in
template (see [Service templates](templates.md)). An optional `scrub_patterns` (default
`true`) says whether well-known token formats are replaced in the service's
responses (see [Response scrubbing](scrubbing.md)). Tools narrow
that by method and a path glob (`*` matches across slashes). If a service has
tools and none match, the configured permission is never, unless an allow
rule matches. A whole-service grant cannot open an unmatched path, even
with **Approve once**. A grant of `approval` still requires approval for
an unmatched path that an allow rule opens.

Rules apply to forward-proxy calls, reverse-proxy calls (`/r/`), and the
policy preview in `boopie check`. They do **not** govern secret releases
through `boopie run --secret` or `boopie secret read`. Identity grants
control those releases.

Rules can be written in three places. Each `rules` list can have at most
256 entries; a longer list stops startup. Each takes the same rule fields:
`name`, `methods` (omitted or `["*"]` for any), `path`, `action`, and, for a
rate limit, `max_requests` and `window_secs`. Optional `json_equals` and
`graphql_operation` conditions narrow a rule to matching request bodies.

| Where | The rule covers |
|---|---|
| `rules` at the top of the file | Every service in every vault |
| `rules` on a vault | Every service in that vault |
| `rules` on a service | That service |

`action` is `block`, `approval`, `rate_limit`, or `allow`. Only a service's
rules may use `allow`. A global or vault `allow` stops startup, so a rule
above a service can only make a call stricter. A name is used once among the
rules in one place. The same name in another place is a different rule, with
its own counter. Keep names non-sensitive: any agent a rule covers can
see its name in `check` or a refusal message (403 or 429).

Paths are case-sensitive. For example, `/admin/*` misses `/admin` and
`/Admin/users`. To block the whole lowercase subtree, use separate rules
for `/admin` and `/admin/*`, or use `/admin*` if blocking `/administrator`
is also intended. A `GET` rule does not cover `HEAD`. List both methods
explicitly or omit `methods` to cover every method.

```json
{
  "rules": [
    {"name": "deletes-need-approval", "methods": ["DELETE"], "path": "*", "action": "approval"}
  ],
  "vaults": [
    {
      "name": "agents",
      "rules": [
        {"name": "calls-per-hour", "path": "*", "action": "rate_limit", "max_requests": 1000, "window_secs": 3600}
      ],
      "services": []
    }
  ]
}
```

**Body conditions.** For example, with permission `approval` and no grants
or tools, these service rules let the specified create action through without
asking and block removal. The GraphQL rule still asks about a named
operation with a public flag even if a grant later changes to `always`:

```json
[
  {"name":"create", "methods":["POST"], "path":"/rpc", "action":"allow",
   "json_equals":{"pointer":"/action", "value":"issues.create"}},
  {"name":"no-removal", "methods":["POST"], "path":"/rpc", "action":"block",
   "json_equals":{"pointer":"/action", "value":"repo.delete"}},
  {"name":"review", "methods":["POST"], "path":"/graphql", "action":"approval",
   "graphql_operation":"CreateIssue",
   "json_equals":{"pointer":"/variables/public", "value":true}}
]
```

Method, normalized path and all supplied conditions must match. A non-match
leaves other rules and permissions in force: an `allow` condition alone is
**not** a restriction on an `always` grant. Only use these checks with an
upstream that interprets the fields the same way. Keep predicate values
non-sensitive; callers can observe the result of the comparison.

- `json_equals` uses a nonempty JSON Pointer starting with `/` (up to 256
  bytes and 32 segments; `~0` means `~`, `~1` means `/`, arrays start at 0).
  Compare a string of 1–1024 bytes, a boolean or an integer from −(2⁵³−1)
  to 2⁵³−1 exactly, without case folding or coercion. A missing field,
  different type, null, fraction or unsafe integer cannot satisfy `allow` and
  denies the request for a block, approval or rate rule. A different value of
  the same supported type is a non-match.
- `graphql_operation` compares a case-sensitive GraphQL name (1–128 ASCII
  letters, digits or underscores, not starting with a digit). Send a JSON
  object with `query` containing one named operation and optional fragments.
  Optional `operationName` must agree; `variables` may be an object or null.
  No other fields, batches, persisted requests or URL query strings. The
  document limit is 32 KiB, 4096 parser tokens and recursion limit 32.
  **The caller chooses the name.** A destructive mutation can be renamed.
  This checks syntax and the operation name, not the selected fields,
  schema or effects. Enforce those permissions upstream.

When any body rule covers the method and path, both proxy routes require
one `Content-Type: application/json` (optionally `charset=utf-8`) and no
`Content-Encoding` except a single `identity`. `Content-Transfer-Encoding`
is not accepted. The UTF-8 JSON limit is
256 KiB, 32 levels below the root and 8192 values including containers.
Duplicate keys include names differing only in ASCII case, at any depth.
Malformed, missing, duplicate-key, ambiguous or unsupported input denies
before approval, charging or credential lookup, even with a broader allow
or open window. `boopie check` has no request body and reports `deny` with
`body_unavailable` in this case. Calls without a candidate body rule keep
the normal proxy limits and need not be JSON.

The proxy forwards the original bytes. Inspection adds no body contents to
logs, prompts or history. Rechecks use only the answers for the original
rules; after a reload a new or changed body condition without an answer
fails closed. Retry the request against the new policy.

A call is checked in this order. The first step that decides wins:

1. The session is open, the vault has the host, and the session lists the service.
   A canary service always denies here.
2. Unavailable required body evidence or a block rule denies. A grant cannot override it.
3. A session grant of never denies.
4. A matching rate limit that is already spent denies, before anyone is asked.
   A window is 60, 3600, or 86400 seconds.
5. A `step_up` service holds every otherwise permitted call for passkey
   verification. A `two_person` service needs two approvals. These requirements
   combine. A session grant of approval also holds the request.
6. An approval rule holds it, even when a grant says always.
7. A matching service `allow` rule overrides the configured service or tool
   permission, **including `never`**. It cannot override a `never` grant or any
   earlier denial. Use a `block` rule for an unconditional prohibition.
8. Otherwise the effective permission decides: never denies, approval holds,
   always forwards.

Steps 2, 4, and 6 check the global rules first, then the vault's, then the
service's, and name the first rule that matches. A message names a global
rule as `global rule NAME` and a vault rule as `vault rule NAME`, for example
`blocked by global rule no-exports` or `rate limit reached for vault rule
calls-per-hour (1000 per hour)`. A service rule keeps its bare name.

A forwarded call counts against every rate limit that matches it, in every
place. Each rate rule has one counter, shared by every session it covers. A
global rule's counter spans every vault, so one vault can spend the entire
budget. Use a rule on each vault for separate budgets.

**Upgrade note:** Same-named rate rules on different services in one vault
used to share a counter. They now count separately, which can increase the
combined number of calls allowed. To preserve a shared cap, move the rule
to the vault and check that it should cover all services there.

The admin page lists the global rules, and each vault's rules above its
services.
