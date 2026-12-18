# Service credentials and placement

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

A service's `credential` says where the value comes from and where it goes on
the upstream request. Set exactly one source:

| Field | Source |
|---|---|
| `value_file` | A file in `CREDENTIALS_DIRECTORY`, read again on each request |
| `secret` | A secret name in the default [secret-store reader](readers.md#choosing-secret-store-readers), fetched again on each request |
| `oauth` | The name of an app in `oauth_apps`. An access token minted from the refresh token boopie holds (see [OAuth apps](oauth.md)) |
| `mint` | A scoped credential issued for one authorized request. The issuer fixes its placement; omit all placement fields (see [Per-request issuers](mint.md)) |

For the first three sources, `placement` says where the value goes. It defaults to `header`, so a trust
file written before placements existed still loads. For `oauth`, only
`header` and `basic` are allowed. Redirects, pagination links and error
bodies often repeat request URLs, which could expose a token placed in the
query or path. OAuth also refuses proxy-controlled headers such as `host`
and `x-forwarded-host` that can end up in a redirect URL. These checks
apply after service templates are expanded.

| `placement` | Fields | The upstream request gets |
|---|---|---|
| `header` | `header` (lowercase name), optional `prefix` (at most 64 visible ASCII characters) | `header: prefix + value`. A client copy of that header is dropped |
| `query` | `param` (1-64 of `A-Z a-z 0-9 - . _ ~`) | `param=value` at the end of the query, percent-encoded. Every client copy of `param` is dropped, even one with a percent-encoded name |
| `path_template` | `template`, for example `/bot{value}` | The template, with the percent-encoded value in place of `{value}`, before the request path. `GET /getMe` goes upstream as `GET /bot<value>/getMe` |
| `basic` | `user` (at most 64 visible ASCII characters, no `:`) | `Authorization: Basic` of `user:value`. A client `Authorization` header is dropped |

Choose one object for `credential`:

```json
{"placement": "query", "param": "api_key", "secret": "EXAMPLE_SEARCH_KEY"}
```

```json
{"placement": "path_template", "template": "/bot{value}", "secret": "EXAMPLE_BOT_TOKEN"}
```

```json
{"placement": "basic", "user": "reports", "value_file": "example-reports.password"}
```

A field for another placement (a `prefix` on `basic`, say) stops startup, as
does a missing one. A `template` starts with `/`, holds `{value}` once, uses
only `A-Z a-z 0-9 / - . _ ~` around it, does not end with `/`, and has no
`//`, `.` or `..` segment. A value placed in a URL keeps `A-Z a-z 0-9 - . _ ~ :` and
percent-encodes every other byte, so it cannot add a path segment or a query
parameter. A value that would still make a `.` or `..` segment is not sent.

Tools and rules match the client's normalized path, not the templated one.
The approval page and push use that path and the client's query, with any
client copy of the credential parameter already dropped. The push and audit
log redact opaque values as described under [Proxy](proxy.md). The template and the
injected value are added only to the upstream request.

A value from the secret store is held to the credential file rules: one
trailing newline is dropped, and the rest must be 1 to 4096 bytes of visible
ASCII. It is fetched after the policy says to send the request (and after an
approval, when one is needed), used for that one request, and not cached.
Nothing is fetched at startup, so a secret that is missing from the store
shows up on its first request: the proxy answers 502 `credential unavailable`,
makes no upstream call, and writes a `credential_unavailable` audit line that
names the session, the service, and the source, not the value.
