# Client profiles

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

`status`, `services`, `check`, `secrets`, `secret read`, `run` and `exec` can read
`$HOME/.config/boopie/config.toml`. This optional file is separate from the
console's trust config (`BOOPIE_CONFIG`). Boopie never searches the working
folder. Boopie resolves symlinks in `HOME` but refuses links below it in the
config path. An unset, relative or inaccessible `HOME` means no config file.
With no profile selected, boopie uses the environment alone. An explicitly
selected profile must exist, even if the environment provides every setting.

```toml
default_profile = "local"

[profiles.local]
proxy_url = "http://127.0.0.1:10255"
session_file = "/run/boopie/local.session"

[profiles.tools]
proxy_url = "http://127.0.0.1:10256"
session_file = "/run/boopie/tools.session"
relay_url = "wss://example.com/"
identity_file = "/run/boopie/tools.identity"
```

```sh
boopie status
boopie --profile tools services
BOOPIE_PROFILE=tools boopie secrets --identity-file /run/boopie/alternate.identity
boopie run --profile tools -- my-tool --once
```

Keep **only URLs and file paths** in each profile, never a token. Use
`http://host:port` for the proxy and `wss://host[:port]` for the relay
(optional trailing slash). No user information, path, query or fragment.
Use absolute file paths without `..` or symlinks; `~` and variables are not
expanded in TOML. The config (at most 64 KiB), session and identity files
must be ordinary files owned by the reader, mode 0600 or 0400, with no other
links. When `config.toml` is present, its `boopie` directory must also be
owned by the reader and private (`chmod 700 ~/.config/boopie`). Malformed or
unsafe config, unknown keys and unknown selected profiles are errors.

- Put client options before or after the command name, before `--`.
  `--profile NAME` overrides `BOOPIE_PROFILE`, then `default_profile`.
  There is no implicit first profile. Names are 1–64 ASCII letters, digits,
  `.`, `_` or `-`, starting with a letter or digit.
- `BOOPIE_PROXY_URL` overrides `proxy_url`. The session comes from
  `BOOPIE_SESSION_FILE`, then `BOOPIE_SESSION`, then `session_file`. Changing
  the proxy URL requires an explicit session source in the environment:
  boopie won't forward the profile's token to another proxy. Conversely,
  if you set `BOOPIE_SESSION_FILE` or `BOOPIE_SESSION`, set `BOOPIE_PROXY_URL`
  too. Neither source can borrow a proxy URL from a profile. To switch to a
  profile's session, unset all three proxy and session variables first.
- `BOOPIE_RELAY_URL` overrides `relay_url`. `--identity-file PATH` overrides
  `BOOPIE_IDENTITY_FILE`, then `identity_file`. Only `secrets`, `secret read` and
  `run --secret` or `--bundle` open the identity file. These can use a
  relay-only profile without a proxy or session. For a relay mounted at a
  subpath, use `BOOPIE_RELAY_URL` rather than putting a path in the config.
- When reusing a session, `run` and `exec` pass the effective `BOOPIE_PROXY_URL`
  with the session and, unless `--no-inherit-env` is given, the selected `BOOPIE_PROFILE`.
  They don't pass credential file paths. This is not a sandbox: a command
  running as you can still open files you can read.
