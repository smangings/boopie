# Run a command

[Handbook](../README.md) · [Reference](README.md) · [Commands](../commands.md)

`boopie run` can open a session just for one command, reuse a session, or
fetch secrets without a proxy. Proxy requests still go through the console's
normal service, tool and approval checks. A proxy call does not give the
command the upstream credential. `--secret` and `--bundle` are separate:
they explicitly put approved values in the command's environment.

## A session for one command

Set up a [machine key and HTTPS issuer](sessions.md).
Unset `BOOPIE_SESSION_FILE` and `BOOPIE_SESSION` and use no profile session.
Set the trusted console proxy explicitly: an environment machine key cannot
borrow a profile's proxy destination.

```sh
BOOPIE_ISSUER_URL=https://example.com:8443 \
BOOPIE_MACHINE_KEY_FILE=/run/boopie/machine \
BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
  boopie run --services example-api --no-inherit-env -- curl -q -fsS http://api.example.com/v1/items
```

Use a harmless endpoint and check the expected response, [Activity](../operations.md#review-activity)
and session end in the console. If the end warning appears, inspect and end
any remaining session manually. The client [retries cleanup](sessions.md#issuer-api),
not creation. Revoke test machine keys and delete test files after use.

Give `--services` once, as comma-separated service names without spaces.
To allow omission, set `"run_services": ["example-api"]` alongside `services`
in the machine's vault in the trust JSON. Missing or empty defaults grant
nothing. Names in the default must be distinct services in that vault. The
console refuses the whole request if any selected service is outside the
machine's scope or a [metered service](spend.md) lacks a shared cap.
No standing grants are created; `approval` still prompts.

When combined with `--secret` or `--bundle`, boopie checks local machine key,
issuer and CA settings and explicit targets before requesting secrets. Bundle
targets are checked when resolved. To avoid holding a session while waiting
for approval, issuance follows secret release. The issuer can still refuse
the session, for example if the machine lacks a requested service.

The parent holds the token in memory, not in a session file. It sets
`HTTP_PROXY` and `http_proxy` to a local proxy, **not** `BOOPIE_SESSION` or
`BOOPIE_PROXY_URL`. It removes inherited `NO_PROXY`, `ALL_PROXY` and
`HTTPS_PROXY` (including lowercase forms). For HTTPS, [opt in to interception](https.md)
to set the HTTPS proxy and CA variables. HTTP clients must support proxy
Basic auth and absolute `http://` URLs. The adapter accepts one request per
connection, with a `Content-Length` for a body (up to 1 MiB). It rejects
chunking, `Authorization`, `X-Boopie-Session`, proxy control routes and reverse
routes. It only connects to the fixed console.

Before launch, INT, QUIT, TERM or HUP cancels the run. Once the command
starts, the terminal sends INT (Ctrl-C) and QUIT directly to the foreground
process group. Boopie does not repeat them. If the command handles an
interrupt and continues, its proxy and session stay available. Boopie
forwards TERM or HUP once and keeps serving for up to two seconds. It
returns the command's exit status if it exits during that time; otherwise
it kills the command and returns 128 plus the original signal number.

On exit or failed launch, boopie closes the listener and relays and asks
the issuer to end the session. It waits up to five seconds for confirmation
and warns on failure. A lost reply, network outage or uncatchable kill can leave
a session open. The console enforces **one hour or machine key expiry,
whichever comes first**, even if the command is still running. No renewal.
Ending cannot undo a call already authorized for forwarding.

**Trust boundary.** Generic `HTTP_PROXY` clients have no portable Unix socket
setting. The adapter listens on an ephemeral IPv4 loopback port and requires
a fresh random 256-bit password in the proxy URL. Anyone who can read that
URL can use the run's permissions while it listens. Keep it out of logs and
process listings. The child can share it; same-user processes may also read
files, environment or memory, including the parent's machine key. Use OS
isolation for untrusted code. This is not egress enforcement: clients can
ignore proxy settings. **Protect the console hop** with trusted local
transport or a secure tunnel; it carries the Bearer in cleartext even for
CONNECT. Issuer TLS does not protect that hop.

## Reuse a session

With a session file or inherited token, the command receives `BOOPIE_SESSION`
and `HTTP_PROXY` / `http_proxy` pointed at the console. The session is not ended
on exit. `--services` is refused in this mode, and an invalid session source
never triggers automatic issuance.

```sh
BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
BOOPIE_SESSION_FILE=/run/boopie/session \
  boopie run --no-inherit-env --shell /bin/sh -- '
    printf "Proxy-Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
      curl -q -fsS --proxy "$http_proxy" --proxy-header @- http://api.example.com/v1/items
  '
```

`BOOPIE_PROXY_URL` is `http://host:port` with no user, path, or query.
`BOOPIE_SESSION_FILE` is 64 lowercase hex characters, mode 0600, owned by the
reader. The session is placed in `BOOPIE_SESSION`. Proxy environment
variables alone do not authenticate a call; the example passes the header
on stdin. For HTTPS tools, see
[Opt-in HTTPS interception](https.md). For Git SSH remotes
and `gh`, see [Git and gh through the proxy](git.md).

Instead of `BOOPIE_SESSION_FILE`, the token may be in `BOOPIE_SESSION`, the
variable `boopie run` sets on its command, so a nested `boopie run` or
`boopie exec` works. The file wins when both are set.

`boopie exec -- <command>` always requires an existing session and refuses
`--services`, `--secret` and `--bundle`. An agent limited to `exec` can use
the proxy and session token but cannot request secret values through it.

## Exit codes and secret requests

Once the command starts, `run` and `exec` exit with its code. A command
killed by a signal exits 128 plus the signal number. A command that does
not exist exits 127, and one that cannot be run exits 126. Before the command
starts, `boopie` exits 2 for a usage error or missing configuration, 5 when the console or
broker refuses the session or secret request (no grant, `never`, a deny-listed identity,
or an approver who denies it or does not answer), and 1 for other errors.

```sh
BOOPIE_RELAY_URL=wss://relay.example.com/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --no-inherit-env --secret API_TOKEN --shell /bin/sh -- 'test -n "$API_TOKEN"'
```

`--secret NAME` asks the broker for that value, set as variable `NAME` on
the command. `--secret VAR=NAME` sets secret `NAME` as variable `VAR`
instead, for a tool that expects another name, such as
`--secret GH_TOKEN=GITHUB_TOKEN`. Each variable is set once; one secret may be
set as two variables. Give up to 16 `--secret` options. The client's only
credential is the identity pairing token. The client key is derived from that token, so each
run of the same credential presents the same fingerprint. It sends that, the
names, and a SHA-256 of the
command line (arguments joined by NUL) over the same relay as `aac run`.
Plain names use version 1 of the release request. A different variable name
or a bundle requires version 2, so an older broker refuses the request before
fetching anything. Upgrade the broker first.

The broker compares the credential hash, applies the grants, and only
then fetches those names from the secret store. Several names are one
request: the strictest of their permissions decides it, so one `approval`
name puts the whole request behind approval. `always` normally releases;
[paired votes and passkeys](identities.md) still require fresh approval, and
a decoy never releases.
`approval` sends a push linking to `/g/{id}` and waits. `never`, or a name
with no grant, refuses the whole request and fetches nothing. The approval
page shows each variable and the secret it holds. The approval is bound to
that identity, those exact secrets and the variables they are set as, and
that command digest. It expires after at most 100 seconds and is single use. The
client writes the values only into the command's environment.

The grant page shows a **client-reported**, masked command, not a verified
command. Ordinary pushes can include the summary; paired and passkey-protected
prompts leave the details on the page. For both `--secret` and `--bundle`, the client sends only
a summary alongside the digest. The broker masks it again before saving
the grant, including for older clients. Recognized programs, subcommands and
switches can appear, for example `cargo publish --dry-run`. Unknown programs
and the first ambiguous argument and everything after it are hidden. Shell
scripts appear as, for example, `sh -c [redacted]`. The preview is capped at
200 characters and marks truncation. Known absolute executable paths stay
distinct from bare names. Raw arguments may contain credentials, so even the
gated page does not receive them. Verify the expected command independently;
if the summary is insufficient, deny the request. The digest binds the
reported request but does not prove what the client will execute.

A pending grant needs its original, in-memory requester. When the secret
service starts, it removes old grant entries (`secret-grants/<id>.json`)
and interrupted writes (`secret-grants/.<id>.json.tmp`), including any
pre-upgrade command previews. If it cannot list or remove these files, it
refuses to start. Restarting does not reset replay protection.

A changed pending grant is discarded and its requester denied, even if the
edited command would look identical after masking. If cleanup fails while
running, the broker logs a rate-limited warning without file or request
details and retries on the next expiry sweep. Denied grants stay unusable
even while their files await removal.

The digest alone binds the full argument list. Anyone who can read the identity
credential can write a different client, report a misleading command and use
the returned values elsewhere. Keep the credential out of untrusted hands.

A value given with `--secret` can be leaked by the command: it is in that
process's environment. Prefer a short-lived, narrow secret. Prefer the proxy
path when the command should not hold the secret at all.

A stolen identity credential works from another machine, and only within
that identity's grants. `approval` still needs a phone approval.
`always` alone does not. Apply paired or passkey approval to sensitive names.

`HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`,
`no_proxy`, `BOOPIE_PROXY_CA_FILE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE`, `BOOPIE_SESSION`, `BOOPIE_PROXY_URL`,
`BOOPIE_SESSION_FILE`, `BOOPIE_PROFILE`, `BOOPIE_RELAY_URL`,
`BOOPIE_IDENTITY_FILE` and `PATH` are reserved. The client refuses to set
these through `--secret` or a bundle. If a secret has one of these names,
map it to a different variable. Command-scoped sessions also reserve proxy
variables in any case (including `ALL_PROXY`), `BOOPIE_MACHINE_KEY_FILE`,
`BOOPIE_ISSUER_URL`, `BOOPIE_ISSUER_CA_FILE` and `BOOPIE_ISSUER_KEY_FILE`.

The command does not inherit `BWS_ACCESS_TOKEN`, `BOOPIE_BWS_TOKEN_FILE`,
`BOOPIE_IDENTITY_FILE`, `BOOPIE_IDENTITIES_FILE`, `BOOPIE_MACHINE_KEY_FILE`,
`BOOPIE_SECRET_STORES_FILE`, `SOPS_AGE_KEY`, `BOOPIE_SESSION_FILE` or
`AAC_TOKEN` from the parent. Explicit grants can still deliver secrets as
`BWS_ACCESS_TOKEN` or `AAC_TOKEN`.

There is no Postgres secret store. A released secret is fetched from the
secret store for that one request. See [Choosing secret-store readers](readers.md#choosing-secret-store-readers).

## Bundles

```sh
BOOPIE_RELAY_URL=wss://relay.example.com/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie run --bundle deploy --no-inherit-env --shell /bin/sh -- 'test -n "$DEPLOY_KEY"'
```

`--bundle NAME` asks for a bundle from the identity's grants (see
[`BOOPIE_IDENTITIES_FILE`](identities.md)). The broker looks up its members, so the client
names only the bundle. The bundle's permission is the strictest of its
members' and its own, and one approval covers the whole set. The approval
page shows the bundle name and each variable with the secret it holds. The
approval is bound to the bundle, its members, and the command digest, as
for `--secret`. Give one `--bundle`, and not with `--secret`. An `always`
bundle gives the credential holder standing access to every member unless
[additional safeguards](identities.md) apply.

## A clean environment, and a shell

- `--no-inherit-env` starts the command with only `PATH` and the variables
  boopie sets: `HTTP_PROXY` and `http_proxy` when proxied, `BOOPIE_PROXY_URL`
  and `BOOPIE_SESSION` only when reusing a session, the HTTPS proxy and
  bundle variables when enabled, Git and `gh` settings with `--git-host`, and the released secrets. Nothing else in
  boopie's environment reaches the command.
- `--shell SH` runs the one string after `--` as `SH -c STRING`, for pipes and
  redirections: `boopie run --shell /bin/sh --secret API_TOKEN --
  'test -n "$API_TOKEN" && printf "present\n"'`. Without it, boopie runs the command's arguments
  directly, with no shell. The command digest is taken over what runs (`SH`,
  `-c`, and the string), so an approval for a shell command does not cover the
  same words run without that shell or through another one.
- Both work with `exec` too. Bare program and shell names are looked up on
  `PATH`, even with `--no-inherit-env`. Use absolute paths if that matters.

## Read one secret on stdout

```sh
# Test a readable dummy value without displaying or saving it.
boopie secret read DEPLOY_KEY > /dev/null
```

Set `BOOPIE_RELAY_URL` and `BOOPIE_IDENTITY_FILE` as for `run --secret`.
Use one secret name, not a mapping or bundle. Upgrade the broker first:
this is a separate relay request, with no fallback to a command release.
Without a readable grant, the broker refuses without a prompt or fetch.
Otherwise the push and the gated `/g/{id}` page warn that the value goes
to stdout. The page names the identity and secret. Approval is single use,
expires after at most 100 seconds and cannot open an approval window.

On success (exit 0), stdout contains only the exact value, with no added
newline or formatting. Exit 2 means bad usage or missing configuration,
5 a broker refusal (including denial or expiry), and 1 another error
(pairing, relay, reply or output). Errors go to stderr.

**Protect stdout.** Terminals, pipelines and job logs can capture the value.
`readable` gates this command, not what an authorized child can print or
what a custom client can do with a `run` release. Use the proxy instead
when the requester must not hold the secret.

## List what you may ask for

```text
BOOPIE_RELAY_URL=wss://relay.example.com/ \
BOOPIE_IDENTITY_FILE=/run/user/token \
  boopie secrets [-o FORMAT]
```

`boopie secrets` asks the broker, over the relay, which secrets and
bundles this identity has grants for, with each one's permission (`always`
or `approval`). It never shows a value: the broker answers from the
grants alone, fetches nothing from the secret store, and sends no push.
`never` grants, and bundles that are `never`, are left out because they
cannot be requested. The audit log records it as `secret_list`.

`-o` / `--output` is `json`, `table`, `tsv`, or `none`, as for the agent
commands: a table at a terminal, JSON when piped.

- JSON is an object: `secrets`, an array of `name` and `permission`; and
  `bundles`, an array of `name`, `permission`, and `secrets` (each `env` and
  `secret`).
- The table lists secrets, then bundles with one row per variable.
- TSV has the header `kind name permission variable secret`. A secret's line
  has `kind` `secret` and `-` in the last two columns. Each bundle variable
  has its own line, with `kind` `bundle`.

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | An error: the relay, the pairing, or a reply that cannot be read |
| 2 | A usage error, or `BOOPIE_RELAY_URL` or `BOOPIE_IDENTITY_FILE` is not set |
| 5 | The broker refused: an unknown or deny-listed identity |
