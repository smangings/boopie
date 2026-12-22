# First request: approve a local API call

[Handbook](README.md) · [Deploy for other users](install.md)

Try the console without a relay, login provider, notifier, secret store or
real API key. A tiny test server answers only if the proxy attached a dummy
header. You'll see how a policy preview differs from an actual approval.

Use a disposable, single-user Linux environment, three clean Bash terminals
as the same unprivileged user, Python 3, curl (7.55+), jq and `boopie` on
`PATH` in each terminal. [Build from source](install.md#install-the-binaries)
if needed. In each terminal start a fresh `bash --noprofile --norc` for this
exercise. This keeps the working directory, shell options, `umask` and any
`exit` on setup failure local to that shell. Start with no inherited Boopie
or socket activation settings and no `~/.config/boopie/config.toml` in this
disposable account. Turn off
shell tracing and session recording. Stop on errors, particularly
if either loopback port is already taken. Never use production credentials
here: one user plays both roles and no web page is published.

## 1. Start the test API

Terminal A, leave running. This serves no files and prints no headers.

```sh
python3 - <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class Demo(BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path == '/ping' and self.headers.get('X-Demo') == 'demo-only'
        self.send_response(200 if ok else 403)
        self.end_headers()
        self.wfile.write(b'pong\n' if ok else b'refused\n')

HTTPServer(('127.0.0.1', 18080), Demo).serve_forever()
PY
```

## 2. Start the console

Terminal B. Save the directory path printed by `pwd` for terminal C. Only
`GET /ping` matches a tool. HTTP upstream is for this loopback fixture only.

```sh
umask 077
cd "$(mktemp -d /tmp/boopie.XXXXXXXX)" || exit 1
pwd -P
mkdir state credentials operator
printf '%s\n' demo-only > credentials/demo.token
cat > trust.json <<'JSON'
{
  "vaults": [{"name": "demo", "services": [{
    "name": "echo", "host": "127.0.0.1:18080", "scheme": "http",
    "credential": {"value_file": "demo.token", "header": "x-demo"},
    "permission": "approval",
    "tools": [{"name": "ping", "methods": ["GET"], "path": "/ping", "permission": "approval"}]
  }]}]
}
JSON
export BOOPIE_CONFIG="$PWD/trust.json" BOOPIE_ORIGIN=https://console.example.com
export STATE_DIRECTORY="$PWD/state" CREDENTIALS_DIRECTORY="$PWD/credentials"
export BOOPIE_SOCKET="$PWD/web.sock" BOOPIE_ADMIN_SOCKET="$PWD/operator/admin.sock"
export BOOPIE_PROXY_BIND=127.0.0.1:10255
boopie config check && boopie
```

Expect one vault and one service. Leave the console running. The origin is a
required setting, not a URL to visit in this exercise. The page socket stays
private; the operator uses a **different** socket. Keep the test vault
unrestricted: [protected approvals](approvals.md#who-can-vote) require a real
gate identity, not a local operator UID.

## 3. Issue a token and preview the call

Terminal C. Substitute the path from terminal B. The create reply contains a
one-time token, so pipe it straight to a new private file. Keep the session
ID (not the token) for cleanup.

```sh
cd /tmp/boopie.REPLACE_ME || exit 1
umask 077
set -o pipefail
export BOOPIE_SOCKET="$PWD/web.sock" BOOPIE_ADMIN_SOCKET="$PWD/operator/admin.sock"
export BOOPIE_PROXY_URL=http://127.0.0.1:10255 BOOPIE_SESSION_FILE="$PWD/session"
boopie healthcheck
boopie admin kill-switch status
boopie admin -o json sessions create --hours 1 trial demo echo |
  jq -er '.token' > session
boopie status -o table
boopie services echo
boopie check GET http://127.0.0.1:18080/ping
boopie admin approvals list
```

Expect an unpaused, non-shared switch, `open`, the `ping` tool and `approval`.
There should be no waiting approval yet. Try `boopie check POST http://127.0.0.1:18080/ping` as a
negative control: expect `deny` and exit 5. Neither check calls the API.

## 4. Send and approve

Still in C, send a real request using the [reverse route](proxy.md#send-a-call).
It waits in the background so you can approve in the same terminal. The
shell sends the session header to curl on stdin, not on the command line.

```sh
boopie exec --no-inherit-env --shell /bin/sh -- '
  printf "Authorization: Bearer %s\n" "$BOOPIE_SESSION" |
    curl -q -fsS --noproxy "*" --header @- http://127.0.0.1:10255/r/127.0.0.1:18080/ping
' &
request=$!
```

Run `boopie admin approvals list -o json` after the call starts. Find the
**waiting** `GET /ping` for `trial` on `127.0.0.1:18080`. Check the target
and empty body. Within three minutes, substitute that approval ID below
(not the session ID):

```sh
boopie admin approvals approve '<approval-id>'
wait "$request"
```

Expect `pong`, exit 0, and one GET in terminal A. With `approvals deny`
instead, curl fails and A sees nothing. If the request timed out, start a
fresh one; approving an old ID won't work. If the upstream returns 403,
check the dummy file and header. For other errors see [diagnostics](proxy.md#diagnose-a-failure).

## 5. End access

```sh
boopie admin sessions list -o table
boopie admin sessions end '<session-id>'
boopie status -o table
boopie audit-verify "$PWD/state"
```

The session should be `ended` (`status` exits 2); verification should report
a chain head. Stop B and A with Ctrl-C, remove only the temporary directory
you created (including `session`) and close the shells. In a deployment,
never give a requester access to the operator socket, credentials or state.
