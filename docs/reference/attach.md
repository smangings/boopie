# Attach a coding agent

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

`boopie attach <claude|codex|generic> [--dry-run]` installs a short Boopie
skill and proxy settings for **individual tool calls**. It does not change
agent-wide settings, route model traffic, or install a system trust root.
Run it as the user who runs the agent. No profile, session or running
console is needed for installation.

```sh
export BOOPIE_PROXY_URL=http://127.0.0.1:10255
BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem boopie attach codex --dry-run
BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem boopie attach codex
```

| Target | Directory under `$HOME` |
|---|---|
| `claude` (Claude Code) | `.claude/skills/boopie/` |
| `codex` (Codex) | `.agents/skills/boopie/` |
| `generic` (manual use) | `.config/boopie/attach/` |

Each directory gets `SKILL.md` and `proxy.json` (mode 0600). The JSON pins
only `BOOPIE_PROXY_URL` (`http://host:port`, no credentials or path) and,
if supplied, the absolute path `BOOPIE_PROXY_CA_FILE` to the **public** PEM
bundle. Follow [Opt-in HTTPS interception](https.md) to
obtain and protect that file. Without it, use only HTTP tools that know how
to authenticate to Boopie. Never copy a session or a live `HTTPS_PROXY`
URL into the settings. `attach` does not read either one.

Reload the agent's skills and ask it to use `boopie`. For `generic`, give
the agent the instructions in `SKILL.md` or follow them yourself. For
example, after installing `codex` above and obtaining a matching session:

```sh
export BOOPIE_SESSION_FILE=/run/boopie/session
boopie services
boopie check GET http://api.example.com/v1/items
# Only if permitted:
boopie exec --attached codex -- curl -q --http1.1 -fsS https://api.example.com/v1/items
```

Expect the permitted response and a corresponding proxy audit event; an
HTTP success alone doesn't prove the tool went through the proxy. End the
test session and remove its file when done.

Use `--attached generic` or `--attached claude` for those targets.
`exec --attached TARGET` requires the normal [client proxy and session
pair](profiles.md), from the environment or a profile. The proxy must
match exactly: the attachment cannot redirect a session. A conflicting CA
path or HTTP proxy, or a nonempty `HTTPS_PROXY` or `ALL_PROXY` (including
lowercase forms), stops the command. Run it outside other proxy wrappers.
It removes `NO_PROXY` and `no_proxy` for the tool. With a saved CA, `exec`
rechecks the bundle and creates a fresh authenticated HTTPS adapter for
that command. A skill is guidance, not network isolation.

`--dry-run` checks inputs and destinations without creating anything and
reports only the target and action. Repeat installs leave identical files
alone and refuse conflicts. Use an absolute `HOME` without symlinks; the
path from there must be yours and not writable by others. New directories
are mode 0700; the destination directory must be private. To detach or
change settings, remove only the two installed files for that target,
then reinstall if desired. This does not end a session.
