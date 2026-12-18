# Secret-store readers and scopes

[Handbook](../README.md) · [Reference](README.md) · [Use the broker](../broker.md)

## `bws_token`

In `CREDENTIALS_DIRECTORY`, one line. With the default settings, a broker with
identities needs this Bitwarden Secrets Manager access token. The broker
puts it in the environment of a
`bws` child and nowhere else: not in a grant file,
a push, a page, or the value returned to the client. `BWS_SERVER_URL` (`http`
or `https`, no user info, no trailing slash) selects the server. Use HTTPS:
plain HTTP exposes credentials and values.
`BOOPIE_BWS_BIN` overrides the `bws` binary.

## Secret-store scopes

Existing grants need no change: `BOOPIE_BWS_PROJECT` is the default project
UUID for grants without a `scope`. To add projects, set `BOOPIE_BWS_PROJECTS`
on the broker to a comma-separated list of `alias=UUID` pairs without spaces:

```sh
export BOOPIE_BWS_PROJECTS=build=11111111-1111-4111-8111-111111111111,publish=22222222-2222-4222-8222-222222222222
```

Use the aliases in `BOOPIE_IDENTITIES_FILE`. For example, replace the two
[`grants` entries](identities.md#boopie_identities_file) with:

```json
[
  {"secret": "NPM_TOKEN", "scope": "build", "permission": "always"},
  {"secret": "DEPLOY_KEY", "scope": "publish", "permission": "approval"}
]
```

- The broker accepts up to 64 distinct, case-sensitive aliases (1–32 of
  `A-Z a-z 0-9 . _ -`, starting with a letter or digit). Invalid UUIDs,
  duplicate aliases, unknown scopes and unscoped grants without a default
  stop startup. Restart the broker after changes. If every grant names a
  scope, the broker needs no default. Console services still use only
  `BOOPIE_BWS_PROJECT` when configured with a `secret`.
- Each identity can grant a secret name only once. Different identities can
  bind that name to different scopes. Clients still request names, not scopes;
  the broker uses the authenticated identity's grant, including for bundles.
  The [example `deploy` bundle](identities.md) still requires one approval for both members.
- Give `bws_token` read access only to the required projects. After authorization,
  each fetch lists just its selected project. There is no fallback to another
  project and no cache across requests. A missing or ambiguous key or a store
  error fails the whole release.

## Choosing secret-store readers

Leave `BOOPIE_SECRET_STORES_FILE` unset to keep the Bitwarden setup above.
To use different readers, set it to the absolute path of a private JSON file
(up to 1 MiB) on the broker or console. Unset `BOOPIE_BWS_PROJECT`,
`BOOPIE_BWS_PROJECTS` and `BWS_SERVER_URL` first; the two configurations
cannot be combined. No `bws_token` is needed in file mode.

Keep only the readers you use. The optional `default` serves unscoped grants
and console services; `named` maps up to 64 aliases to readers. The broker
loads all configured readers when identities are enabled. The console loads
only `default`, and only when its trust config uses a `secret`. Missing scopes,
a missing required default, duplicate keys and unknown fields stop startup.
The client cannot select a reader or path. An authorized bundle can span
readers; one failed lookup refuses the entire release, without fallback.

```json
{
  "default": {
    "type": "bws", "project": "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37",
    "token_file": "store-token-default"
  },
  "named": {
    "build": {
      "type": "kv_v2", "origin": "https://example.com",
      "token_file": "store-token-build", "mount": "kv", "path": "apps/build"
    },
    "publish": {
      "type": "connect", "origin": "https://example.com",
      "token_file": "store-token-publish", "vault": "VAULT_ID",
      "fields": {"DEPLOY_KEY": {"item": "ITEM_ID", "field": "FIELD_ID"}}
    },
    "shared": {
      "type": "infisical", "origin": "https://example.com",
      "token_file": "store-token-shared", "project": "PROJECT_ID",
      "environment": "dev", "folder": "/apps"
    },
    "encrypted": {
      "type": "sops", "file": "/etc/boopie/secrets.enc.json",
      "age_key_file": "store-age-reader"
    },
    "local": {
      "type": "systemd", "credentials": {"API_KEY": "store-value-api"}
    }
  }
}
```

Use separate read-only credentials. This configuration cannot share a console
with the optional [secret writer](writer.md), which requires project variables.

`token_file`, `age_key_file` and mapped credential names are **file names in `CREDENTIALS_DIRECTORY`**, never inline
values or paths. Use the prefixes `store-token-`, `store-age-` and
`store-value-` respectively, followed by a name (64 characters total at most).
The first two prefixes are reserved, not console `value_file` sources in file
mode. These files may be [sealed](sealing.md). Keep all files,
including the reader config and encrypted JSON, regular, single-link, owned by
the service user and mode 0600 or 0400. No symlinks, including in parent paths.
With the broker image's private tmpfs and a reader file configured, the
root entrypoint copies these three credential prefixes (including sealed
forms) from the read-only credentials mount. Mount the JSON config and
any encrypted data separately at their configured paths, readable by the
broker user. Recreate the container after changing the source credentials.

- `bws`: install `bws` (or set `BOOPIE_BWS_BIN`); allow only the specified
  project UUID. Optional `server_url` is an HTTPS origin in file mode.
- `kv_v2`: for OpenBao or Vault, allow read on just
  `<mount>/data/<path>`. Boopie sends `X-Vault-Token` to
  `GET /v1/<mount>/data/<path>` and looks up the exact key in `data.data`.
- `connect`: give a 1Password Connect bearer token access to the target vault.
  Map each name to IDs, not titles or labels. Boopie reads
  `GET /v1/vaults/<vault>/items/<item>` and checks the item, vault and unique field ID.
- `infisical`: use a machine identity access token restricted to the project,
  environment and folder. `GET /api/v4/secrets/<name>` requests a shared
  secret with imports and reference expansion disabled. The v4 response must
  confirm the scope, name and visible value. Use `/` for the root folder.
- `sops`: install SOPS with stdin decryption support (tested with 3.13.3) at
  `/usr/bin/sops`. Encrypt a flat JSON object of environment names to strings
  with native age recipients and default metadata. Give this reader only the
  corresponding age identity file. Boopie runs `sops decrypt --input-type json
  --output-type json` with the encrypted file on stdin, `SOPS_AGE_KEY` in the
  isolated child environment and no plaintext temporary file. Input and output
  are each limited to 1 MiB. Other key services and plugins are not supported.
- `systemd`: use `systemd-creds` to encrypt a value under its dedicated name,
  then `LoadCredentialEncrypted=store-value-api:/path/to/encrypted-credential`
  in the service unit. systemd decrypts at startup; Boopie reads the mapped
  file, not an arbitrary credential chosen by the client. A trailing newline
  is part of the value for `boopie run`.

For the three HTTP readers use `https://` origins with a trusted certificate,
optional port and no path, user info, query or fragment. No redirects or
ambient proxies. Use 1–64 letters, digits, dots, underscores or hyphens per
ID or path segment, starting with a letter or digit. Tokens are one line of
visible ASCII. Requests and SOPS have a 20-second deadline; HTTP bodies are
limited to 1 MiB. Failures never forward provider diagnostics.

Values are fetched after authorization, not cached across requests. Use
1–4096 bytes of UTF-8 without NUL; console injection additionally requires
visible ASCII after removing one final line ending. Rotate values at the
source (replace local files atomically). Restart after changing the config,
reader tokens or age keys, and after rotating any systemd-loaded credential.
Boopie does not renew provider tokens.

## Test a reader without a remote store

On an isolated [test broker](../broker.md#grant-named-secrets), replace the
example registry with this `default` to exercise the file reader. Set
`BOOPIE_SECRET_STORES_FILE` to its private absolute path, not a credential
filename. Use only a disposable identity with the `DEMO_VALUE` grant.

```json
{"default":{"type":"systemd","credentials":{"DEMO_VALUE":"store-value-demo"}}}
```

As the service user in a fresh test credentials directory, create the mapped
regular file before starting the broker. This simulates the file supplied by
systemd; don't edit a live systemd credentials mount.

```sh
(umask 077; set -C; printf %s demo-only > store-value-demo)
```

[Run the dummy test](../broker.md#run-with-secrets). Confirm a denied request
never starts the child and an approved one exits zero. If listing works but
release fails, check the alias, exact name, file owner and mode. Stop the test
broker, retire its pairing and remove the test files. Restore the previous
environment and registry together before restarting.
