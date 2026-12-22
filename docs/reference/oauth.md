# OAuth apps

[Handbook](../README.md) · [Reference](README.md) · [Connect an app](../oauth.md)

Some services take an OAuth access token that lasts an hour or so. For
those, boopie keeps the refresh token itself and mints an access token when
a forward needs one, so no key is copied to the agent or by hand. The
operator brings their own OAuth app: register a client with the provider,
with `<BOOPIE_ORIGIN>/oauth/{name}/callback` as its exact redirect URI
(one per app). List the app under `oauth_apps` in the trust file and supply
`seal_key` in `CREDENTIALS_DIRECTORY` (see [Sealed credential files](sealing.md)).
A service then names the app as its credential source, using `header`
(as below) or `basic` placement:

```json
{
  "oauth_apps": [
    {
      "name": "example-mail",
      "api_hosts": ["mail.example.com"],
      "authorize_url": "https://auth.example.com/oauth2/authorize",
      "token_url": "https://auth.example.com/oauth2/token",
      "client_id": "boopie-example",
      "client_secret": {"secret": "EXAMPLE_MAIL_CLIENT_SECRET"},
      "scopes": ["mail.read", "mail.send"],
      "authorize_params": {"access_type": "offline", "prompt": "consent"}
    }
  ],
  "vaults": [{"name": "agents", "services": [{
    "name": "example-mail", "host": "mail.example.com", "scheme": "https",
    "credential": {"header": "authorization", "prefix": "Bearer ", "oauth": "example-mail"},
    "permission": "approval"
  }]}]
}
```

| Field | |
|---|---|
| `name` | 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. Services name the app by it |
| `api_hosts` | Required list of allowed service hosts, with optional ports, using the same rules as `host`. No wildcards. Choose only APIs you trust not to echo credential headers |
| `authorize_url`, `token_url` | HTTPS, no user, query or fragment. Only `token_url` allows HTTP to loopback |
| `issuer` | Optional HTTPS issuer identifier. When set, the callback must include an exactly matching `iss` (RFC 9207), including any trailing slash |
| `revocation_url` | Optional HTTPS endpoint for revoking refresh tokens (RFC 7009). No user, query or fragment. This endpoint receives the refresh token and the same client authentication as `token_url` |
| `client_id` | 1-256 visible ASCII characters, no spaces |
| `client_secret` | Optional. `{"value_file": "<file>"}` in `CREDENTIALS_DIRECTORY`, or `{"secret": "<name>"}` in the secret store, read again for each token request. Without one, the app is a public client and sends `client_id` in the form body |
| `client_auth` | `basic` (the default): `Authorization: Basic` of the form-encoded id and secret. `post`: both in the form body. Only with a `client_secret` |
| `scopes` | Optional, up to 32, sent space-separated |
| `authorize_params` | Optional, up to 16 extra parameters for the consent link, for example to ask for offline access. boopie sets `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, and `code_challenge_method` itself, so they are refused here |

An OAuth-backed service must use `scheme: "https"`. The only exception
is `http` to loopback (`localhost`, an IPv4 loopback address or `[::1]`,
optionally with a port). Static credentials retain their own rules.

Startup fails for an unknown app, a service host outside its `api_hosts`,
a missing `client_secret` file, or any configured app without `seal_key`,
even a public client. Never put credentials in `authorize_params`: these
parameters go in the browser link.

**Consent.** The admin page's **OAuth apps** lists each app, the redirect
URI to register, the services that use the app, and whether it is
connected. **Connect** makes a consent link that works once, for 10 minutes,
for the approver who pressed it. It carries a random `state` bound to that
approver and app, and a PKCE (`S256`) challenge whose verifier never leaves
boopie. The page links to the provider instead of redirecting, because the
page's `form-action 'self'` would block a redirect to another origin. The
provider sends the browser back to `/oauth/{name}/callback`, behind the
same login gate. Keep callback query strings out of access logs at the gate.
The gate's session must survive a top-level navigation from the provider:
a `SameSite=Lax` cookie or basic auth does. The callback checks the app,
approver and any required issuer before exchanging the code. A provider
that sends no refresh token is refused and nothing is stored.
Some providers issue one only when asked for offline
access, which `authorize_params` is for. **Connect again** replaces the
stored token. If the provider grants additional scopes, the page warns
without displaying the unexpected names. Check the grant at the provider.

**Disconnect** forgets both tokens locally first. If `revocation_url` is
set, boopie also asks the provider to revoke the refresh token. Failure
does not restore the local connection. Verify revocation at the provider,
especially if the endpoint was not set or the request failed.

| Route | |
|---|---|
| `GET /oauth` | The apps, their state, and their forms |
| `POST /oauth/{name}/connect` | `csrf`. A page with the consent link |
| `GET /oauth/{name}/callback` | `state`, `code` or `error`, and `iss` if supported. Success redirects with `303` to `/oauth`. `HEAD` returns 405 without spending the state |
| `POST /oauth/{name}/disconnect` | `csrf`. A `303` to `/oauth` |

**Storage.** The console holds an exclusive lock on `console.lock` in
`STATE_DIRECTORY` for its lifetime. A second console cannot use that state
directory. Do not remove the lock file while the console runs.

`oauth.json` (mode 0600) holds all refresh tokens and connection metadata
in one authenticated ciphertext. HKDF-SHA256 derives a dedicated key from
`seal_key`; ChaCha20-Poly1305 uses a fresh random nonce per write and
authenticates the file name, version and `key_id` (the public key ID).
A damaged file, a wrong key, a symlink or loose permissions stop startup.
Protect backups separately from the key: encryption does not prevent
restoring an older valid file.

A rotated refresh token replaces the stored one. At startup the console
drops grants for removed apps and for any changed `issuer`, `token_url` or
`client_id`. Keep the old key available for this check even if you remove
all apps. The last disconnect removes the file. Before replacing `seal_key`,
disconnect the apps, then reconnect with the new key in place.

If saving a rotated refresh token fails, the console keeps using the new
token in memory and marks the app **not saved**. It sends one high-priority
push per affected app, then retries the local write during housekeeping
and on each OAuth access, including cache hits. Allowed requests continue.
Fix storage before restarting: the old token on disk may no longer work.
A successful write saves all pending rotations and clears their warnings.

**Access tokens.** The access token returned at consent is kept in memory
only. Subsequent tokens are minted on demand, after the policy (and any
approval) allows a forward. Each is used until a minute before expiry (or
until half its lifetime, when that is sooner); the next forward refreshes it
first. A token whose lifetime the provider does not give is kept 5 minutes,
and none is kept longer than 24 hours. Forwards for one app wait for a
single refresh rather than each starting one. The token endpoint has 15
seconds to answer, and at most 64 KiB of its answer is read. The token type
must be `bearer`, or absent, and the token 1 to 8192 visible ASCII
characters with no spaces. After a restart the refresh token is still there,
and the first forward mints a new access token.

Without a token the proxy answers 502 `credential_unavailable` and sends
nothing upstream, as for any other credential:

- The app is not connected.
- The token endpoint did not answer, or failed. boopie keeps the refresh
  token and waits 10 seconds before it asks again.
- The provider refused the refresh token (`invalid_grant`). boopie drops it,
  the OAuth apps page says so, and a high-priority push links to that page.
  Connect again.

An upstream 401 evicts only the access token used for that call. boopie
returns the 401 without replaying the request. The next allowed call
refreshes. A late 401 cannot evict a newer token.

**Notifications.** With a notifier configured, connecting, disconnecting
and dropping a grant at startup send a high-priority push naming the app
and approver. Startup drops name the original approver.

**Audit.** Every use of a refresh token is audited: the code exchange that
issues one, and each refresh. No token, code, verifier, or client secret is
written to the audit log, a push, a page, or an error.

| Event | When | Fields |
|---|---|---|
| `oauth_consent_start` | An approver made a consent link | `app`, `by` |
| `oauth_connect` | The provider sent the approver back | `app`, `by`, `outcome` (`connected`, `refused`, or `failed`), then `scope` (known names only), `extra_scopes`, `iss_sha256` (fingerprint of the supplied issuer, even if not pinned), and `replaced` when connected, or `error` |
| `oauth_refresh` | A refresh was attempted | `app`, `session` (ID only), `outcome` (`ok`, `refused`, or `failed`), then `rotated`, `expires_in`, `extra_scopes` (null if no scope returned), and `saved` when ok, or `error` |
| `oauth_save` | A rotated token could not be saved, or the warning cleared | `app`, `outcome` (`unsaved`, `saved`, or `removed`); only on a state change |
| `oauth_disconnect` | A stored token was dropped | `app`, `by` (empty when boopie dropped it), `reason`, `had_token` |
| `oauth_revoke` | A remote revocation was attempted | `app`, `by`, `outcome` (`ok` or `failed`) |

`error` is a recognized OAuth error code (`invalid_grant`,
`access_denied`, and so on), `unknown` for any other provider text,
or one of boopie's own: `no_answer`, `server_error`, `refused`, `not_json`,
`too_large`, `no_access_token`, `bad_token`, `not_bearer`, `no_code`,
`no_refresh_token`, `no_client_secret`, `issuer_mismatch`, `client_secret_unavailable`, or
`cannot_save`.
