# Connect an OAuth API

[Handbook](README.md) · [Service credentials](console.md#choose-a-credential)

This optional console feature authorizes **outbound API calls**. It isn't
[OIDC login](self-hosting.md#oidc-forward-auth) for the approval page. Every
session allowed to use a service backed by the app can act under the connected
grant. Use a dedicated app, narrow scopes and exact trusted API hosts.

## Register and connect

1. Register an authorization-code client with a provider supporting PKCE
   S256 and refresh tokens. Register the exact redirect URI, for example
   `https://console.example.com/oauth/example-mail/callback`. This is
   `BOOPIE_ORIGIN` plus `/oauth/{name}/callback`. Keep the callback behind
   the same gate; allow the login to survive a top-level return (e.g.
   `SameSite=Lax`). Suppress query logging at the gate.
2. Install a private [seal_key](operations.md#seal-credentials) in
   `CREDENTIALS_DIRECTORY`, even for a public client. Include `oauth_apps`
   in `BOOPIE_CONFIG` and reference the app from a service. This minimal
   example assumes a **public client** and a provider that issues refresh
   tokens for the requested scope. Replace the placeholders for your provider.

```json
{
  "oauth_apps": [{
    "name": "example-mail", "api_hosts": ["mail.example.com"],
    "authorize_url": "https://auth.example.com/authorize",
    "token_url": "https://auth.example.com/token",
    "client_id": "example-client", "scopes": ["mail.read"]
  }],
  "vaults": [{"name": "agents", "services": [{
    "name": "mail", "host": "mail.example.com", "scheme": "https",
    "credential": {"oauth": "example-mail", "header": "authorization", "prefix": "Bearer "},
    "permission": "approval",
    "tools": [{"name": "read", "methods": ["GET"], "path": "/messages", "permission": "approval"}]
  }]}]
}
```

3. For a confidential client add `"client_secret": {"value_file": "mail.client"}`
   or a `secret` reference as in [the complete example](../examples/trust.json).
   Client authentication defaults to `basic`; `client_auth: "post"` sends
   credentials in the form. Omit both fields for public clients. Use HTTPS
   endpoints without user info, query or fragment. Only the token endpoint
   and service allow HTTP on loopback. Use `header` or `basic`, never query,
   path or a proxy-controlled header. List exact `api_hosts`, including
   nonstandard ports, not wildcards.
4. If supported set `issuer` to require an exact `iss` on return, and
   `revocation_url` for remote revocation. That endpoint receives the refresh
   token and client authentication. Use `authorize_params` for provider-specific
   offline access or consent prompts, **never secrets**. See [field limits and
   reserved parameters](../README.md#oauth-apps).
5. Run `boopie config check` with `BOOPIE_CONFIG` set. Start or restart the
   console for the **first** app: the encrypted store is initialized at
   startup. With that store already active, [reload](console.md#change-a-running-policy)
   subsequent changes unless mounts or store settings changed. Open **OAuth apps**
   (`/oauth`), compare the redirect URI and service list, choose **Connect**,
   then follow the consent link yourself. The one-use state is bound to this
   app and approver for ten minutes. Return as the same user.
6. Verify connected status, the scopes granted at the provider and a harmless
   approved call. Check `oauth_connect` in audit. If warned about extra
   scopes, check the provider grant before continuing. A missing refresh
   token, expired link or issuer mismatch requires correcting setup and
   starting a new consent, not replaying the callback.

## Troubleshoot renewal

`oauth.json` in private console state holds encrypted refresh tokens. Access
tokens live in memory only. An authorized call refreshes as needed, up to
one minute early or half the lifetime for short-lived tokens. Missing lifetime
defaults to five minutes; maximum one day. Concurrent calls share a refresh.

| Symptom | Action |
| --- | --- |
| Upstream 401 | Boopie evicts that access token without replaying the call. Check scopes and whether the operation took effect before making another request. |
| 502 `credential_unavailable` | Check connection and `oauth_refresh` outcome. Token endpoint failures can pause attempts for 10 s; responses are limited to 15 s and 64 KiB. `invalid_grant` drops the grant. Check the provider and connect again. |
| **Not saved** after rotation | Fix disk space and permissions **before restart**. The new refresh token is in memory and persistence is retried. Wait for the warning to clear and a successful `oauth_save`. The old disk token may be invalid. |
| Startup refuses `oauth.json` | Check ownership, mode `0600`, file integrity and the matching key ID. Don't discard this file as a cache. Follow [key recovery](operations.md#seal-credentials). |

## Disconnect or change an app

**Disconnect** forgets local tokens first. With a revocation endpoint the
console also attempts remote refresh-token revocation. Check `oauth_revoke`
and verify directly at the provider even if the local disconnect succeeded.
Revoke old grants there when replacing consent with **Connect again**.

An [emergency pause](operations.md#pause-and-recover) clears cached access
tokens and pending consents, **not** stored connections. New consent and
forwarding stay blocked. Disconnect still works while paused; a failed
provider revocation doesn't restore the local grant. Verify remote revocation
before resuming if the connection might be compromised.

Disconnect **before** removing an app or rotating the unseal key. Removal or
a change to issuer, token URL or client ID drops the binding at startup or
reload; pending exchanges can't restore the old connection after reload.
Other edits need not invalidate a grant. Recheck host and scope changes and
re-consent deliberately. Remove dependent service references as part of the
same config edit, test and reload. To restore access, reconnect with reviewed
settings. A state export doesn't contain OAuth connections.
