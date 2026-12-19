# Command reference

[Handbook](README.md) · [Service environment](install.md#run-the-services)

These are usage patterns, not literal shell commands. Brackets mark options;
uppercase words are arguments. For local usage run `boopie --help` (`-h` or
`help`) and `boopie admin --help`. `aac-broker --help` prints usage on
stderr and exits **2**; `--version` works on both. No arguments starts the
respective service, not help.

## Requester and policy commands

```text
boopie sessions create --service NAME [--service NAME ...] [--hours N]
boopie connect
boopie status [-o FORMAT]
boopie services [NAME] [-o FORMAT]
boopie check METHOD URL [-o FORMAT]
boopie request --service NAME [--tool NAME] --for 30m --reason TEXT [-o FORMAT]
boopie attach <claude|codex|generic> [--dry-run]
boopie exec [--attached TARGET] [--git-host HOST] [--no-inherit-env] [--shell SH] -- COMMAND [ARGS...]
boopie secrets [-o FORMAT]
boopie secret read NAME
boopie run [--enforce] [--secret [VAR=]NAME]... [--bundle NAME] [--services NAME[,NAME...]] [--git-host HOST] [--no-inherit-env] [--shell SH] -- COMMAND [ARGS...]
boopie run --bind-process [--services NAME[,NAME...]] [--no-inherit-env] -- COMMAND [ARGS...]
boopie config check [--config PATH] [-o FORMAT]
boopie config test [--config PATH] [--require-coverage] [-o FORMAT] CASES
```

- [Get a session](console.md#obtain-a-session-over-https): use `sessions create`
  with `BOOPIE_MACHINE_KEY_FILE` (default one hour) or `connect` with a
  human comparing the code on stderr. Both need `BOOPIE_ISSUER_URL` and
  write `BOOPIE_SESSION_FILE`, **not** stdout. Don't use an old file on failure.
- **Client options** for `status`, `services`, `check`, `request`, `exec`, `secrets`,
  `secret read` and `run`: put `--profile NAME` or `--identity-file PATH`
  before or after the command name, before `--`. See [profile precedence
  and proxy binding](proxy.md#select-a-client-profile). Not for issuance or admin.
- [Session commands](proxy.md): `status` checks connectivity and expiry,
  `services` lists accessible targets and `check` predicts a call. `exec`
  starts a session-only child. Set `BOOPIE_PROXY_URL` and `BOOPIE_SESSION_FILE`
  (fallback `BOOPIE_SESSION`) or select a profile. `BOOPIE_PROXY_CA_FILE`
  opts a proxied child into [HTTPS interception](proxy.md#use-an-https-client).
- [Bind a fresh session to one process](process-runs.md): Linux only. Use
  `BOOPIE_MACHINE_KEY_FILE` and `BOOPIE_RUN_SOCKET`; set `BOOPIE_RUN_UID`
  for a separate console user. The direct child uses `BOOPIE_PROXY_SOCKET`,
  not HTTP proxy variables. No secret release or existing session.
  `--bind-process` and `--enforce` are mutually exclusive.
- [Request an approval window](proxy.md#request-an-approval-window) before a call:
  `request` waits for a decision on the same session. Choose 1–120 whole
  minutes (`1m` to `120m`), one tool if the service has tools, and a short
  non-secret reason. Success prints the expiry (`until_unix` in JSON).
- [Identity commands](broker.md#run-with-secrets): `secrets` lists names and
  permissions; `run` can additionally release up to 16 mappings **or** one
  bundle, never both. [Secret read](broker.md#read-one-value) takes one name,
  requires fresh approval and writes sensitive bytes without a newline or
  format option. Supply `BOOPIE_RELAY_URL` and `BOOPIE_IDENTITY_FILE` or equivalents.
  With an existing session, plain `run` is like `exec`. Without one, see
  [command-scoped sessions](../README.md#a-session-for-one-command).
  `run --enforce` [restricts network access to the proxy](proxy.md#restrict-a-command-to-the-proxy)
  on supported Linux systems. Give it once, with a new proxy session only.
  Setup failure exits 2 before approval or issuance, with no fallback.
  Both `exec` and `run` require `--`; `--shell` takes a shell and
  makes the command one string. `--no-inherit-env` keeps PATH and injected
  variables only.
- [Attach a coding agent](../README.md#attach-a-coding-agent) installs settings, not a token.
  Use [Git and gh](../README.md#git-and-gh-through-the-proxy) with an exact host and trusted proxy CA.
- [Offline validation](console.md#test-before-deploying): `config check`
  validates the trust model; `config test` compares synthetic calls to
  expectations. `--config` overrides `BOOPIE_CONFIG`; coverage is optional.

## Item wrapper

```text
scripts/aac-broker-run [--proxy-url URL] [--timeout SECONDS] --id 'ITEM::REASON' --env VAR=FIELD -- COMMAND [ARGS...]
```

The [wrapper](broker.md#request-an-item) delegates to `aac run` (`AAC_BIN`
overrides `aac`). Use `AAC_BROKER_PROXY_URL` or `--proxy-url` (`wss://`).
Home defaults to `~/.aac-broker` (`AAC_BROKER_HOME`); token defaults to
`pair-token` there (`AAC_BROKER_TOKEN_FILE`). It rejects `--session`,
`--token` and timeouts under 100 seconds. Other `aac` options belong to the
installed requester CLI; use the exact item ID, not a search.

## Console operator

Prefix each line with `boopie admin [--socket PATH] [-o FORMAT]`.
`--socket` overrides `BOOPIE_ADMIN_SOCKET`. Requires the [operator socket](console.md#operator-socket).

```text
sessions list
sessions get ID
sessions create [--hours N] LABEL VAULT SERVICE...
sessions extend ID HOURS
sessions end ID
services add ID SERVICE...
services remove ID SERVICE...
grants list ID
grants set ID SERVICE[/TOOL] always|approval|never
grants revoke ID SERVICE[/TOOL]
approvals list
approvals approve ID [--minutes N | --remember]
approvals break-glass ID
approvals deny ID
secret set|rotate|delete NAME [--scope ALIAS]
windows list
windows revoke SESSION SERVICE[/TOOL]
kill-switch on|off|status
reload
```

[Secret writes](../README.md#write-only-secret-changes) require separate operator
permissions. Pipe set and rotate values on stdin, never as arguments. Confirmed
changes also update [secret ages and reminders](console.md#track-secret-rotation)
on the admin page; the CLI still returns status only. When
[break-glass](../README.md#terminal-break-glass-approval) is enabled, only
one-time socket approvals with a terminal code are available.

Use **session IDs** for sessions, services, grants and windows. Creation
prints the token once; never log stdout. Hours default to 24 on creation;
`extend` sets 1–2160 hours from now. See [session lifecycle](console.md#issue-a-session).
Use the **approval ID** from `approvals list` for a waiting call. Use JSON
to inspect query, body digest and offered modes before deciding; the table
is a summary. Default once; `--minutes` (1–120) creates a window and
`--remember` writes a grant. [Closing one doesn't revoke the other](approvals.md#stop-standing-access).
Use the gate for [protected approvals and restricted vault edits](approvals.md#who-can-vote);
a socket UID is not a voter there. Machine sessions can't gain services or time.
`reload` applies [trust changes](console.md#change-a-running-policy) only.
`kill-switch status` checks scope and revision; **`on` ends all sessions**.
Only the operator socket can resume (`off`); [recover first](operations.md#pause-and-recover).

## Services and maintenance

Replace `BIN` with `boopie` or `aac-broker`. Use the correct process's
credentials, state and user; the files are not interchangeable.

```text
BIN
BIN --version
BIN healthcheck
BIN audit-verify [DIR|-]
BIN state export [--to FILE]
BIN state import FILE [--dry-run] [--sha256 HEX]
BIN seal-key
BIN seal-pub
BIN seal --to PUBLIC NAME
BIN reseal --to PUBLIC NAME
aac-broker init-identity
boopie update [--check] [--version VERSION] [--key FILE] [--from URL]
```

- [Probe the page socket](operations.md#check-health), [verify retained logs](operations.md#verify-and-ship-audit-logs)
  (`-` for raw stdin), or [transfer private state](operations.md#back-up-and-restore)
  (export to a new file or redirected stdout; import with service stopped).
- [Sealing](operations.md#seal-credentials): `seal-key` writes **private**
  stdout and public stderr. `seal-pub` derives the public key from stdin.
  `seal` and `reseal` read stdin and write ciphertext; `NAME` excludes
  `.sealed`. [init-identity](broker.md#pair-a-requester) writes a **different**
  private key to stdout and broker fingerprint to stderr.
- [Signed update](install.md#upgrade-or-roll-back): `--check` verifies the
  release manifest without replacement. `--version` pins, including downgrade;
  `--key` sets the trusted public key, `--from` the release base (HTTPS, or
  HTTP loopback only). No key means no update.

## Output and exit status

Where shown, `-o` / `--output` selects `table` (terminal default), `json`
(piped default), `tsv` or `none` (silent stdout; rejected by `sessions
create`). Errors go to stderr. Don't merge stderr into parsed output.

| Code | Meaning before any child starts |
| --- | --- |
| 0 | Success; `check` includes calls that still need approval. |
| 1 | Operational or input error, including invalid config, failed probe, issuer rate limit or broken audit chain. |
| 2 | Usage, missing required session/settings or invalid admin request. `audit-verify` also uses 2 for I/O errors. |
| 3 | Named service or admin object not found. |
| 4 | Policy expectation failed or required coverage missing. |
| 5 | Refused, cancelled or timed-out window request, denied or rate-limited preview, refused secret request, refused/expired issuance or unauthorized operator. |

After launch, `run` and `exec` return the child's code (128 plus signal if
killed). A missing executable gives 127; permission denied gives 126.
