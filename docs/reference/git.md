# Git and gh through the proxy

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

Add `--git-host HOST` to `run` or `exec` to use Git SSH remotes over HTTPS
and run `gh` without giving it an API token. First set up [HTTPS interception](https.md),
including the proxy URL, session and public `BOOPIE_PROXY_CA_FILE`.
Before requesting secrets, boopie checks the proxy and session settings,
public CA bundle, inherited Git settings and local Git helper installation.
The console checks the session and service grant on each connection.

Grant the session the HTTPS services it needs. For Git, use the repository
host and the credential placement its smart HTTP endpoint expects, for
example `{"placement":"basic","user":"git","secret":"EXAMPLE_GIT_TOKEN"}`.
For `gh`, configure the API host separately, for example with the `github`
service template. Use an `Authorization` credential so the proxy drops the
client's placeholder and sends the real credential only after policy permits
the request. `HOST` selects the rewrite, **not** the API endpoint. It does
not grant either service. Use narrow credentials and rules: even a fetch
can POST to `git-upload-pack`, and a push uses `git-receive-pack`.

Use a disposable read-only repository and substitute its exact host. For
`gh`, confirm the intended API destination independently before running it.
Check for the expected refs or test identity and a corresponding [Activity
entry](../operations.md#review-activity). A success alone doesn't prove routing.

```sh
boopie exec --git-host example.com -- git ls-remote git@example.com:org/repo.git
boopie run --git-host example.com --no-inherit-env -- gh api user
```

**`gh` API calls and Git operations differ.** Commands such as `gh api user`
use the API directly. Commands such as `gh repo clone` or `gh pr checkout`
that supply Git with their own credential helpers are unsupported. Boopie
refuses extra helpers before Git connects, even if `gh` supplied them. Use
Git directly instead, for example:

```sh
boopie exec --git-host example.com -- git clone git@example.com:org/repo.git
```

- Give one lowercase DNS name, without a scheme, port or wildcard. Git 2.31+
  reads `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`.
  Two `url.https://HOST/.insteadOf` entries rewrite `git@HOST:` and
  `ssh://git@HOST/` only. No config file or saved remote is edited. Other
  SSH forms (including explicit ports) and other hosts are **not** rewritten.
  `GIT_ALLOW_PROTOCOL=https` blocks Git transports other than HTTPS in this
  mode, including SSH and local file transfers.
- The child skips system and global Git config (`GIT_CONFIG_NOSYSTEM=1`,
  `GIT_CONFIG_GLOBAL=/dev/null`), resets credential helpers and extra HTTP
  headers, disables prompting (`GIT_TERMINAL_PROMPT=0`, empty `GIT_ASKPASS`)
  and verifies TLS with `GIT_SSL_CAINFO` set to the public bundle. Inherited
  `GIT_CONFIG` or `GIT_CONFIG_*` settings cause an error; unset them or use
  `--no-inherit-env`. `GIT_SSL_NO_VERIFY`, `GIT_TRACE*`, `GIT_CURL_VERBOSE`
  and `GH_DEBUG` are removed. Don't enable tracing or print the proxy URL.
  **Nested runs:** use `--no-inherit-env` on the inner `--git-host` command;
  boopie won't trust even an outer run's Git config. The inner client still
  needs `BOOPIE_PROXY_CA_FILE`; supply it again if the outer run was clean.
- Skipping global Git config also skips commit identity and `safe.directory`
  exceptions. Use a correctly owned checkout, not disabled ownership checks.
  For commits, configure repository-local identity or provide `GIT_AUTHOR_NAME`,
  `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME` and `GIT_COMMITTER_EMAIL` in an
  inherited environment.
- `GH_TOKEN=boopie-placeholder` is fixed public text, not a credential.
  `GH_PROMPT_DISABLED=1` disables prompts. `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`
  and `GITHUB_ENTERPRISE_TOKEN` are removed. Use `gh` endpoints that honor
  `GH_TOKEN`, not logins that require an enterprise token. In this mode only,
  `--secret` and bundles cannot target `GIT_*`, `GH_*` or those alternate
  token variables. Without the flag, ordinary grants are unchanged.

**Git transport checks.** Use a trusted Git installation on `PATH` (absolute
entries only) with `git` and `git-remote-https` in its `git --exec-path`.
Boopie ignores inherited `GIT_EXEC_PATH` and points it at a private, per-run
`/tmp/boopie-git-*` directory containing only symlinks to boopie and the Git
installation. Standard commands such as `git submodule` and `git mergetool`
can still find their support files there. Only boopie provides the HTTPS
remote helper in that directory. It verifies helper dispatch before launch
and removes the links and directory on normal exit. No credentials are
written there.

At transport time the helper checks Git's actual configuration, including
`git -C`, worktrees, includes and `-c` options. It refuses extra `http.*`,
`url.*`, `credential.*`, `core.askPass` and named-remote proxy or transport
overrides, even for unrelated URLs. Unreadable configuration or a key listing
over 1 MiB also stops the request. Remove conflicting settings or use a
clean checkout. `--no-inherit-env` does **not** skip repository checks.

This is **not network isolation**. It covers normal Git HTTPS transport, not
arbitrary programs, changes to the helper environment or concurrent edits to
configuration. Use a clean account without saved credentials. The proxy
accepts one HTTP/1.1 request per TLS connection, at most 1 MiB in each
direction for bodies, and no chunked uploads. Large packs, partial
downloads and additional hosts can fail. After the trial, end the test session,
remove its private file and any disposable checkout, and withdraw test CA trust.
