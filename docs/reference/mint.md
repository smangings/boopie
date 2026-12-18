# Per-request issuers

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

Set `credential` to `{"mint": {...}}` on an HTTPS service. In the examples
below each object is the **whole credential**. The service `host` is the
only target. Use an operator-controlled API, not a public echo or arbitrary
forwarding route. Scope, lifetime and key references come from the trust
file, never the agent. A service template can still supply tools and host;
`mint` replaces its placement. Explicit placement or another source is an
error. `boopie config check` validates the binding without fetching anything.

`key` is exactly one `value_file` (including sealed storage) or `secret`
reference. Keep each bootstrap credential dedicated to its role; never grant
it through `run` or another service. Store values as one line of visible
ASCII, at most 4096 bytes. Files are checked on startup and reload and read
again per call. Store secrets are fetched only after authorization. Changing
the binding invalidates standing permissions as for other credential changes;
a pending approval or in-flight result cannot cross an issuer change.

**App installation** (for example, a GitHub App):

```json
{"mint":{"kind":"installation","key":{"value_file":"app-signing"},"app_id":1,"installation_id":2,"repository_ids":[3],"permissions":{"contents":"read"},"ttl_secs":3600}}
```

Use the API host as the service host. The key is standard base64 of a
PKCS#1 DER RSA private key (2048–4096 bits). Boopie signs a short RS256
assertion locally and posts it to `/app/installations/{installation_id}/access_tokens`
on that origin. Only the resulting bearer token goes on the service call.
Choose 1–20 distinct positive repository IDs and at least one `read` or
`write` permission (`contents`, `issues`, `pull_requests`, `checks`,
`statuses`, `actions`). The reply must report `selected`, the exact set of
repositories, matching permissions except for extra read-only `metadata`, and a
live expiry within an hour (subject to the timestamp check below). GitHub
fixes this lifetime; a shorter configured TTL is rejected, not simulated by
forgetting the token.

**Cloud session** (for example, AWS STS):

```json
{"mint":{"kind":"cloud","key":{"secret":"EXAMPLE_ROLE_KEY"},"issuer":"https://issuer.example.com","region":"example-1","service":"s3","role":"arn:aws:iam::000000000000:role/reader","actions":["s3:GetObject"],"resources":["arn:aws:s3:::example/item"],"ttl_secs":900}}
```

Use a bootstrap `access_key_id:secret_access_key` authorized only to assume
that role. `issuer` is the trusted regional HTTPS origin (no path, trailing
slash, credentials, query or fragment). Boopie signs `AssumeRole` with a
random session name, 900–3600 seconds and an inline allow policy of at most
2048 bytes. Use explicit actions and resource ARNs in the `aws` partition
with the same service prefix as the SigV4 signing name. No wildcards.
The issuer must enforce that policy; the reply identifies the assumed role
and session, not the effective permissions. Boopie checks both identities
and expiry, then signs the final method, URL, headers and payload with the
temporary keys. It does not send the secret key.

Send **unsigned** requests. Boopie replaces client `Authorization`. It returns
400 `bad_request` before key fetch or STS for `Date`, signing query parameters
(including escaped names), and every `X-Amz-*` header except `X-Amz-Target`.
This excludes copy, ACL, encryption and metadata headers, presigned URLs,
streaming signatures and clients that cannot disable their own signing.

**Provider clocks.** Only app installation and STS replies allow up to five
seconds of clock skew above the requested lifetime. An expiry at or before
Boopie's current time is always refused. Boopie never requests extra time:
the local dispatch deadline is the earlier of the reported expiry and the
configured TTL from receipt, with no grace period at dispatch.

**Database lease** (for example, a Vault-compatible dynamic role):

```json
{"mint":{"kind":"database","key":{"secret":"EXAMPLE_LEASE_TOKEN"},"issuer":"https://issuer.example.com","role":"reader","ttl_secs":120}}
```

Configure server-side user expiry and minimal privileges on the role first.
`ttl_secs` (1–3600) is an upper bound, **not** a request to shorten the
issuer's configured duration. No clock tolerance applies to leases. Give the
bootstrap token `read` on `database/creds/{role}` for `GET /v1/database/creds/{role}`
and `update` on `sys/leases/revoke` for best-effort cleanup at the trusted
HTTPS issuer origin. The reply must include a matching lease ID, a positive
duration within the cap,
and a fresh username and password (each 8–4096 non-space visible ASCII
characters, no colon in the username). Boopie uses the pair for Basic auth
to the HTTPS database API, not for raw SQL or a database tunnel. It attempts
`PUT /v1/sys/leases/revoke` after dispatch or a failed final authorization
check, with a two-second timeout. Expiry must work even if cleanup fails.

**SSH user certificate** (a dedicated local Boopie CA): replace the whole
`public_key` field value with the subject's actual `ssh-ed25519` public key
before `config check`. The marker below deliberately isn't a usable key.

```json
{"mint":{"kind":"certificate","key":{"value_file":"ssh-ca"},"public_key":"ssh-ed25519 <base64-public-key>","principals":["reader"],"ttl_secs":300}}
```

Use a distinct Ed25519 CA. Its file holds the base64 body of an unencrypted
OpenSSH private key, without armor or line breaks. `public_key` is a different
Ed25519 public key without a comment. Configure 1–16 explicit principals
using service-name syntax, with validity of 1–3600 seconds. Synchronize the
clocks on Boopie and the SSH servers: validity begins at issuance, without
backdating, and ends at issuance plus the configured TTL. Trust that CA
only where those principals are appropriate. The service host is a routing
name: only `POST /certificate` with no query or body is accepted through
either proxy mode (`POST /r/<service-host>/certificate` on the reverse
route). Apply normal service rules, for example `permission: "approval"`.
No upstream call is made. The response is a public OpenSSH user certificate
with a random serial, no extensions and `Cache-Control: no-store`. The
holder needs the matching subject private key. Ending a session stops new
issuance, **not** use of an already delivered certificate before expiry.

**Limits and failures.** Denials, unanswered prompts and `check` mint
nothing. Concurrent calls issue independently; there is no token cache,
persistence, retry or fallback. All services and issuers share eight slots
per process. If all eight are occupied, even by one slow service, another
issuance immediately returns 503 `busy` (`credential issuers busy`) instead
of queuing. Each issuance has a 10-second deadline and a 128 KiB issuer
response limit. The HTTP client uses neither redirects nor ambient proxies.
Issuance failure returns 502
`credential_unavailable` without sending the service request. Even with
`scrub_patterns: false`, the response scrubber checks the issued components,
Basic encoding and SigV4 signature. Its normal echo limitations still apply.
