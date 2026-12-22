# Pair requesters and release secrets

[Handbook](README.md) · [Deploy the broker](install.md#run-the-services) · [Approver guide](approvals.md)

The broker supports two different requests over the same relay. Set up the
single-item broker first. Named secret release is optional and needs a
separate identity key per requester. Neither route uses console sessions,
service policies or OAuth. Use the [proxy](proxy.md) instead if the caller
mustn't hold a value.

## Pair a requester

1. Prepare the [gate and notifier](install.md#protect-the-pages). For a new
   Compose installation use [init-secrets and file setup](self-hosting.md#secrets).
   The helper creates an identity, fingerprint, first requester key and token,
   and a database password. Supply the item and notifier credential yourself.
   Don't rerun initialization over a sealed-only directory.
2. For a manual install, generate the broker key **once** in an empty private
   directory as the service user. Don't allocate a terminal for stdout or
   let container logs capture it.

   ```sh
   (
     set -C
     umask 077
     aac-broker init-identity > identity 2> fingerprint
   )
   ```

   Keep `identity` private. On success `fingerprint` holds 64 lowercase hex
   characters. Replacing `identity` changes every pairing token. For each
   requester generate an independent 32-byte random pre-shared key (PSK).
   Add its 64 lowercase hex characters under a unique name in `psks.json`.
   Send **only that requester's** `<psk-hex>_<broker-fingerprint>` token
   through a protected channel. Never pass a key on the command line.
3. Put `identity`, `psks.json`, `items.json` and the selected notifier files
   in `CREDENTIALS_DIRECTORY`. The [credential reference](reference/broker.md#credential-files)
   lists exact shapes. At least one requester and **exactly one** copied item
   are required. Allowed fields are `username`, `password`, `totp`, `uri` and
   `notes`. Include only what the requester may receive. For a harmless test:

   ```json
   {"5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37":{"label":"demo item","fields":{"password":"demo-only"}}}
   ```

4. Set `AAC_BROKER_RELAY_URL` to a `wss://` relay or leave it unset for
   the public Agent Access relay. Supply that same URL explicitly to the
   requester. A [self-hosted relay](self-hosting.md#relay) needs a TLS front
   end, resource limits and restricted network access; it isn't a login gate.
   Restart `aac-broker`. Look for `relay connected: yes` **and**
   `audit writable: yes` on `/healthz`.

## Request an item

On the requester install `aac` and the [shell wrapper](../scripts/aac-broker-run).
Save the token as `~/.aac-broker/pair-token` (directory `0700`, file `0600`).
From the checkout, substitute your relay URL and configured item ID:

```sh
AAC_BROKER_PROXY_URL=wss://relay.example.com \
  ./scripts/aac-broker-run --id '5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37::check demo access' \
  --env DEMO_VALUE=password -- /bin/sh -c 'test -n "$DEMO_VALUE" && echo received'
```

Approve once on the [phone page](approvals.md#items-and-secret-grants).
Expect `received` without printing the value, a pairing on the page and a
`release` in audit. Repeat and deny: the command must not start. Plain
`aac run` still uses its own listener; the wrapper isolates `aac`'s home,
restores the caller's home for the child and removes `AAC_TOKEN`.

If denied immediately, check the exact ID, nonblank reason after `::`,
deny-list and queue (16 waiting). Search, replayed request IDs within 24 h
and a fingerprint switching PSK names are refused. A handshake alone
doesn't pair: the broker must decrypt a request. A first requester pairing
triggers a push; an already configured secret identity doesn't get a pairing
push. Check the [wrapper options](commands.md#item-wrapper) if no request arrives.

## Connect a secret store

Only needed for named releases or a console credential that references a
`secret` (including an OAuth client secret). Configure each process that
needs the store independently. For other providers, see [reader configuration](reference/readers.md#choosing-secret-store-readers). The default adapter uses Bitwarden Secrets
Manager through `bws`; the stock container doesn't include it. Use a trusted
native executable or an image that adds it.

- Put a narrow read token in private `bws_token` in the process's credential
  directory. Set `BOOPIE_BWS_PROJECT` to its default project UUID (optional
  for a fully scoped broker, below) and optionally
  `BOOPIE_BWS_BIN` to an absolute path (default `bws` on `PATH`). To override
  the server set `BWS_SERVER_URL`, no user info or trailing slash. Use HTTPS;
  accepted plain HTTP would expose traffic.
- Restart. The adapter passes `BWS_ACCESS_TOKEN` to its child, lists **one
  project** per fetch, selects a unique key and doesn't cache the value.
  Keep that project small and dedicated. A missing/duplicate key, inaccessible
  CLI, listing over 1 MiB, 20-second timeout, empty value, NUL or value over
  4096 bytes can break a fetch. Proxy credentials have stricter text rules.
- Test an allowed request with a non-sensitive fixture. Neither a successful
  startup nor a grants listing proves a value exists. To retire the adapter,
  remove store references or disable identities, restart, then revoke its
  token and remove its file after checking other consumers.

## Bind grants to projects

To separate same-named values for different identities, set the broker's
`BOOPIE_BWS_PROJECTS` to comma-separated `alias=UUID` pairs without spaces,
for example `build=5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37` (replace the
placeholder). Add `"scope": "build"` to the corresponding **grant** below.
Use up to 64 distinct case-sensitive aliases, 1–32 letters, digits, `.`,
`_` or `-`, starting with a letter or digit. Limit the store token to those
projects actually needed.

- Each identity grants a name once. The **authenticated grant** selects
  the project even for mappings, bundles and reads; clients can't select it.
  Missing or ambiguous keys fail the whole release without fallback. Omitted
  scopes still use `BOOPIE_BWS_PROJECT`, as do console store references.
- Restart after changes. An unknown alias, invalid UUID or unscoped grant
  without a default prevents startup. Test with distinct synthetic values
  and a trusted child that checks the expected value without printing it.
  To retire a project, remove its grants and dependent bundles before dropping
  the alias and token access. Simply removing `scope` can expose a different value.

## Grant named secrets

This is **off** until `BOOPIE_IDENTITIES_FILE` points to a private, broker-owned
version 1 JSON file. Unlike `BOOPIE_IDENTITY_FILE` on the requester, this
file contains only hashes and policy. The broker also needs the store above
and `identity_psks.json` in its credentials directory. Use names and random
PSKs distinct from item requesters. A stolen token works on another machine.

For one new test identity, run this in a **new empty private directory** on
a trusted host with the broker's public `fingerprint` file. It writes new
files only, never prints the key and hashes the ASCII hex text without a
newline. Don't overwrite existing identities; merge matching entries privately.

```sh
python3 - <<'PY'
import hashlib, json, os, pathlib, re, secrets
os.umask(0o077)
fp = pathlib.Path('fingerprint').read_text().strip()
if not re.fullmatch('[0-9a-f]{64}', fp):
    raise SystemExit('check broker fingerprint')
key = secrets.token_hex(32)
identity = {
    'name': 'demo', 'credential_hash': hashlib.sha256(key.encode('ascii')).hexdigest(),
    'grants': [{'secret': 'DEMO_VALUE', 'permission': 'approval'}],
    'bundles': [{'name': 'trial', 'secrets': [{'env': 'DEMO_INPUT', 'secret': 'DEMO_VALUE'}]}]
}
with open('identities.json', 'x') as f:
    json.dump({'version': 1, 'identities': [identity]}, f)
with open('identity_psks.json', 'x') as f:
    json.dump({'demo': key}, f)
with open('requester.token', 'x') as f:
    print(key + '_' + fp, file=f)
PY
```

Install `identities.json` at `BOOPIE_IDENTITIES_FILE` and the matching
`identity_psks.json` as above, mode `0600`, owned by the broker. Transfer
only `requester.token` to this requester. Protect or remove staging copies.
Restart. If startup fails, check that **both** files list precisely the same
identities and that every hash matches. See [identity file shapes](reference/identities.md#boopie_identities_file).

- Up to 200 identities, 64 grants and 16 bundles per identity. Files are
  limited to 64 KiB each. Use unique grant names and distinct variable targets matching
  `[A-Za-z_][A-Za-z0-9_]{0,63}`. Identity and bundle names can also contain
  dots and hyphens and must start with a letter or digit.
- A missing grant or `never` denies the whole request. An omitted grant
  **permission** means `approval`; `always` normally gives standing access
  for `run`. The strictest permission wins for multiple names.
- Each bundle lists 1–16 granted names or `{ "env": "VAR", "secret": "NAME" }`
  mappings. An optional bundle `permission` can tighten, not loosen, its
  members. A bundle does **not** prevent requesting members individually.
- For [two-person approval](approvals.md#who-can-vote), add top-level
  `"two_person": ["DEMO_VALUE"]` beside `version` (default empty). Use unique,
  case-sensitive names present in grants. One protected name requires two
  voters for the **entire** request, across identities and scopes, even via
  an alias, bundle or `always`. It doesn't override a denial. Restart, then
  verify `boopie secrets` advertises `approval` and one vote isn't enough.
  Review any `always` grants before removing this requirement.
- To require a [passkey](reference/passkeys.md), enroll and verify trusted keys,
  add top-level `"step_up": ["DEMO_VALUE"]` and restart. In combination with
  `two_person`, **both** voters must verify, even when different members of
  the same bundle trigger the two requirements.
- `readable` and [canary](operations.md#set-a-canary) are per grant, off
  by default. A decoy never releases a value.

## Run with secrets

On the requester, use a private reader-owned token file (`0600`). For a
secret-only call start without console session or proxy variables or a
[profile](proxy.md#select-a-client-profile) that supplies them. Substitute
the actual relay and token path. Use a harmless nonempty `DEMO_VALUE` in the
configured store for this test.

```sh
export BOOPIE_RELAY_URL=wss://relay.example.com
export BOOPIE_IDENTITY_FILE="$HOME/.boopie/requester.token"
boopie secrets -o table
boopie run --no-inherit-env --secret DEMO_VALUE --shell /bin/sh -- 'test -n "$DEMO_VALUE"'
boopie run --no-inherit-env --secret DEMO_INPUT=DEMO_VALUE --shell /bin/sh -- 'test -n "$DEMO_INPUT"'
boopie run --no-inherit-env --bundle trial --shell /bin/sh -- 'test -n "$DEMO_INPUT"'
```

Independently verify these scripts: [masked commands](approvals.md#what-the-preview-leaves-out)
can look identical. `secrets` lists names, permissions and bundle mappings only:
no `never`, fetch, push or value. Expect one [grant decision](approvals.md#items-and-secret-grants)
per test command above, then exit 0 with no output. Exit 5 before launch
means refusal; check the pairing, grants, deny-list and expiry. Limit pending
approvals to four per identity. Aliases and bundles require the newer v2
request format; upgrade the broker first.

Repeat `--secret` up to 16 times, or use one `--bundle`, not both. Assign each
variable once. `PATH`, proxy, CA bundle, session and client configuration
variables are [reserved targets](reference/run.md#exit-codes-and-secret-requests); use another
name. Without `--shell`, arguments run directly. With it, give
one string for `SH -c`; never interpolate untrusted input. Use absolute
program paths. `--no-inherit-env` retains `PATH` and what Boopie sets, not a
sandbox. A configured session also reaches the child. Even without this flag
some sensitive parent variables are [removed](reference/run.md#exit-codes-and-secret-requests),
but the process can still read files accessible to its user. Never trace,
dump the environment or pass values in arguments.

## Read one value

Prefer the proxy or a scoped child environment. Only enable direct stdout if
the requester and output path are trusted. Upgrade the broker first. Add
`"readable": true` to the chosen identity's grant and restart. This doesn't
change `run`, bundle behavior or the listing. **Every read** still needs a
fresh decision within 100 seconds, including `always`; paired votes still
apply. Missing, non-readable and `never` grants refuse without fetching.
There is no fallback to `run`.

With the same relay and identity settings, test using **dummy data only**:

```sh
boopie secret read DEMO_VALUE > /dev/null
```

Use one name, no mapping, bundle or output option. Check the stdout warning
on `/g/{id}` and verify exit 5 for denial, 0 after approval. Success writes
only the exact value, **no newline**. `secret_read_release_authorized` doesn't
prove receipt. Keep stdout out of terminals, traces, logs and untrusted pipes.
To disable, remove `readable`, restart and verify refusal. This doesn't stop
a child or custom client printing values it already gets through `run`.

## Suspend or revoke a pairing

Review [device history and pairing limits](reference/requests.md#how-pairings-are-tracked) first.

Use **Revoke** on the broker's pairing row for an immediate stop by
fingerprint and proved name. Check that windows are closed and a retry is
refused. The list survives restart. **Allow again** unblocks the fingerprint
and the currently displayed name for all devices sharing it. A former name
stays blocked. A name can also be unblocked separately. The page retains only 256 recent
pairings, not the complete set of valid keys.

To revoke, remove or replace the **old key** in `psks.json` for an item, or
update both identity files together for a secret identity. Keep at least one
item PSK or stop the broker. To disable all named releases unset
`BOOPIE_IDENTITIES_FILE`. Restart, verify old access fails and deliver any
new tokens privately. Rotate any exposed upstream values too. See [incident
response](operations.md#revoke-access).
