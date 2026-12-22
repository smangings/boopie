# Response scrubbing

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

A service can echo its credential back: a debug route that returns the
request headers, a redirect whose `Location` keeps the query, an error page
that quotes the URL. Before the agent gets a service's response, on the
proxy or the reverse route, the proxy replaces each of these with
`[redacted]`, in the body and in every forwarded header value, whatever the
status:

- **The injected value.** Always on, for every placement. The proxy looks for
  the value without regard to ASCII case, including a form with spaces
  written as `+`, and in the original bytes as UTF-16LE or UTF-16BE. It
  also looks for the value anywhere in standard or URL-safe base64, at
  any byte alignment. To hide partial bits at the edges it removes the
  match, up to four adjacent base64 characters on each side, and up to
  two trailing `=` padding characters.
  A value shorter than 8 bytes is not looked for on its own, because a match
  that short would rewrite ordinary text. For `basic`, the base64 of
  `user:value` is still checked.
- **Well-known token formats.** On unless the service sets
  `"scrub_patterns": false`. These are credentials whatever service they came
  from: a PEM private key block (to its `END` line, or to the end of the text
  when there is none), a JSON Web Token, and tokens with a fixed prefix. That
  is GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab
  (`glpat-` and the other `gl…-` kinds), Slack (`xox…-`, `xapp-`), `sk-` API
  keys, Stripe secret and restricted keys, Google API keys (`AIza`), npm
  (`npm_`), and PyPI (`pypi-AgE`). Turn this off for a service whose job is
  to hand out tokens like these. This switch only applies to bodies and
  header values. Header names are always checked so they cannot put a
  recognized token into the audit log.

The proxy checks the original bytes and up to three layers of decoded
text. Each layer decodes percent escapes (either hex case), ASCII JSON
escapes, `\xHH` and `\u{…}` (one to six hex digits). It also decodes HTML
numeric references in decimal or hex with or without `;`, and HTML names
for printable ASCII text (including `&lowbar;`, `&period;` and `&fjlig;`).
The legacy names `amp`, `lt`, `gt`, `quot` and their uppercase equivalents
also work without `;`. Escapes can be partial or mixed. A match replaces
its original byte range, leaving unrelated escapes alone. Token formats and
base64 are case-sensitive except in header names, which HTTP can lowercase.

Overlapping matches become one replacement. A header whose **name** matches
is dropped, not renamed. The response gets an `X-Boopie-Redacted` header
with the number of replacements plus these drops. An upstream's copy
of that header is dropped, so a response without it was not changed. When the
body changed, an upstream `Content-Digest`, `Repr-Digest`, `Digest` or
`Content-MD5` is dropped too, because it no longer matches. Each scrubbed
response writes a `response_scrubbed` audit line with the session, service,
method, host, client path, status, a count per kind (`value` or the format's
name, for example `github_token`), and three header fields:

- `headers`: changed values are identified by name only for `location`,
  `content-location`, `link`, `refresh` and `www-authenticate`.
- `other_headers`: number of other fields whose values changed.
- `dropped_headers`: number of fields dropped for matching names.

The audit line never copies an arbitrary upstream header name or value.

The proxy asks for `Accept-Encoding: identity`. A nonempty body with a
`Content-Encoding` other than `identity`, or a `Transfer-Encoding` other
than `identity` or `chunked`, cannot be checked. The agent gets a 502
`upstream_error`. The `response_refused` audit line records session, service,
method, host, client path, upstream status and `reason: content_encoding`.
Empty encoded bodies (including `HEAD` responses) pass through with headers checked.

The proxy drops `Range` and `If-Range`. It refuses upstream 206 responses and
any response with `Content-Range` or a `multipart/byteranges` content type,
even with an empty body (502, `reason: partial_content`). A partial response
could split a credential across several calls.

The proxy checks at most four views of the buffered body, each at most
1 MiB. It runs a fixed set of searches per view, maps match boundaries back
by binary search over escape offsets, then merges matches using a mark per
original byte. At most eight responses are scanned concurrently, off the
async request workers. Each in-flight request still holds its buffered
response (up to 1 MiB) while waiting for a scan slot. Slots are acquired
after the body is read so slow upstreams do not tie them up.

This catches an echo. It does not catch a value the upstream changes in some
other way: hashed, split, reversed, returned in pieces (a `Range` request,
say), or inside content that is itself compressed or encrypted, such as an
archive. More than three layers of escapes, base64 of an already escaped
value, and arbitrary transformations are outside this check.
