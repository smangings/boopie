# Identity files and grants

[Handbook](../README.md) · [Reference](README.md) · [Use the broker](../broker.md)

## `BOOPIE_IDENTITIES_FILE`

JSON, version 1. Each identity has a `name`, a `credential_hash` (SHA-256 of
the 64-character pairing secret, lowercase hex), and `grants`. A grant names
a secret and a permission: `always`, `approval`, or `never`. An omitted
permission is `approval`. For `run`, `always` is standing access: anyone
who holds that identity credential can take the named secret from any
machine, with no phone prompt unless `two_person` or `step_up` applies.
The file stores hashes and grants only. A field carrying the pairing
secret is rejected. For a decoy grant that always denies and alerts, see
[Canary grants and services](detection.md#canary-grants-and-services).

To require **two different people** for selected secrets, add a top-level
`"two_person": ["DEPLOY_KEY"]` beside `version` and `identities`. Use unique,
case-sensitive secret names that appear in at least one grant. The default is
an empty list. Restart the broker after editing the file. This applies across
all identities, including `always` grants, renamed variables and bundles:
one protected member requires two approvals for the whole request. `never`
and missing grants still deny. `boopie secrets` lists protected access as
`approval`. The broker uses the login gate's audience, not console vaults.
Protect console services separately if they use the same credential.

To require a [passkey](passkeys.md) instead of relying on login alone,
add `"step_up": ["DEPLOY_KEY"]` at the same level. The same name, bundle and
restart rules apply, including to `secret read`. The lists are independent:
if one member requires two people and another requires a passkey, **both**
voters must verify.

Only a grant with `"readable": true` lets the identity request that value
on stdout with `boopie secret read NAME`. The default is `false`. Both
`always` and `approval` require fresh approval for each read; `never` still
denies it. This flag does not change `run`, bundles or the permissions
shown by `boopie secrets`. **Before downgrading**, remove `readable` from
all grants, even where it is `false`. Older brokers reject the field and
will not start.

An identity may also have `bundles`: named sets of its granted secrets that
`boopie run --bundle NAME` asks for under one approval. A member is a secret
name, set as a variable of the same name, or `{"env": "VAR", "secret":
"NAME"}` to set it as `VAR`.

```json
{"version": 1, "identities": [{
  "name": "ci",
  "credential_hash": "<sha-256 of the pairing secret>",
  "grants": [
    {"secret": "NPM_TOKEN", "permission": "always"},
    {"secret": "DEPLOY_KEY", "permission": "approval", "readable": true}
  ],
  "bundles": [
    {"name": "deploy", "secrets": [{"env": "NPM_CONFIG_TOKEN", "secret": "NPM_TOKEN"}, "DEPLOY_KEY"]}
  ]
}]}
```

- A bundle's permission is the strictest of its members' grants: one
  `approval` member makes it `approval`, and one `never` member makes it
  `never`. An optional `permission` on the bundle can make it stricter still,
  never looser. `deploy` above needs approval.
- Every member must be a secret the identity has a grant for. A bundle names
  each variable once, and has 1 to 16 members. An identity has at most 16
  bundles. Bundle names are 1-64 of `A-Z a-z 0-9 . _ -` and start with a
  letter or digit.

The directory that holds this file does not have to be mode 0700. The file
itself must be a regular file, owned by the broker, with no group or other
permission.

## `identity_psks.json`

In `CREDENTIALS_DIRECTORY`. A JSON object of identity name to the 64-character
pairing secret. The Noise handshake needs that secret on both sides, the same
way `psks.json` does, so a hash alone cannot complete it. Names must match
`BOOPIE_IDENTITIES_FILE`. A name that is already in `psks.json` is refused at
startup. The client token is the usual `<64 hex>_<broker fingerprint>` (129
characters), mode 0600, in `BOOPIE_IDENTITY_FILE`.
