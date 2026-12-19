# Bind a session to one process

[Handbook](README.md) · [Command reference](commands.md) · [Proxy policy](console.md#predict-the-decision)

Use `boopie run --bind-process` when a **single local program** should be
able to open proxy connections, but a second process that copies its
environment shouldn't. It's off by default. The console keeps the session
credential; the command gets a Unix socket path, not a bearer or proxy
password. This requires Linux with `SO_PEERPIDFD` (6.5 or later), a shared
host and visible process IDs, and a client that can speak HTTP over a Unix
stream socket. Ordinary runs and existing sessions don't gain this protection.

**Not a sandbox.** Boopie checks the connecting process, not the executable
or each writer. A cooperating command can relay requests, pass a connected
file descriptor or replace itself with `exec`. The command can still use
the network and read files its user can access. Run only trusted code:
same-user processes may be able to read the machine key, tamper with a
socket or control the supervisor. Protect the key separately; anyone who
obtains it can issue **new** sessions within its scope, including ordinary
sessions if the HTTPS issuer is enabled. Don't run jobs as the console user
on a shared system.

## Operator setup

1. Upgrade the console and CLI together. Keep the normal [console settings](install.md#run-the-services),
   including `BOOPIE_PROXY_BIND`. This mode doesn't use the TCP proxy or
   need the HTTPS issuer. Create a **separate**, short runtime directory,
   e.g. `/run/boopie-run`, owned by the console user. Keep its ancestors
   root- or console-owned, without symlinks or writable shared components.
   The socket path must be absolute, without `..`, at most 107 bytes; keep
   the directory path within 74 bytes to fit per-run names.
2. Use mode `0700` for a private test. For a separate requester account,
   assign a dedicated group containing only trusted requesters and use
   `2710` on the directory (setgid so the sockets inherit that group).
   Don't give this group access to the page socket, operator socket,
   credentials or console state. Make sure both accounts see the same path.
3. Set `BOOPIE_RUN_SOCKET=/run/boopie-run/control` on the console and restart.
   The console creates that control socket and, during each run, a socket
   with a random 32-hex-character name beside it, both mode `0660`. Check
   owner, group and mode with `stat`. Never expose them through a gateway.
4. In **Machines**, [authorize a narrow machine key](console.md#obtain-a-session-over-https)
   for one vault. Deliver it privately in a requester-owned `0600` file,
   not a link. Use a separate private key directory; the requester needs
   read and search access to each directory in the key path. Choose a
   harmless test service and operation. The usual
   scope, [approval](approvals.md#proxy-calls), revocation and budget rules
   apply. A run lasts at most one hour or until the key expires, whichever
   comes first. Set the vault's `run_services` for a default subset or have
   the requester specify `--services`.

## Try a read

Substitute the paths and the operator-confirmed service name, host and
read-only path. If the console runs as a different user, first export
`BOOPIE_RUN_UID` with its **independently verified numeric UID** (default:
the requester's effective UID). Don't use a profile with a session file.
This example requires Python 3 and prints only the HTTP status.

```sh
(
  unset BOOPIE_SESSION BOOPIE_SESSION_FILE BOOPIE_PROFILE
  export BOOPIE_RUN_SOCKET=/run/boopie-run/control
  export BOOPIE_MACHINE_KEY_FILE=/run/boopie-issuer/job.key
  boopie run --bind-process --no-inherit-env --services example-api -- python3 - <<'PY'
import http.client, os, socket
host = 'api.example.com'
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(180)
    s.connect(os.environ['BOOPIE_PROXY_SOCKET'])
    s.sendall(f'GET http://{host}/v1/items HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())
    response = http.client.HTTPResponse(s)
    response.begin()
    print(response.status)
    raise SystemExit(0 if 200 <= response.status < 300 else 1)
PY
)
```

Expect the service's 2xx status after any required approval. Check the
console for a session started by `process:` followed by the machine ID,
a matching Activity entry and an ended session after exit. The child gets
`BOOPIE_PROXY_SOCKET` pointing to `proxy` inside a new private `0700`
`/tmp/boopie-…` directory. Don't save the path. The parent removes it on
normal shutdown. Another process, including a forked helper with the same
UID, gets no response. Don't use `--shell`, `--git-host`, `--secret`,
`--bundle`, `exec`, or an existing session with this mode. The three new
socket and UID variables are reserved secret mapping targets.

## Connection and failure limits

- Use one [absolute-form service request](proxy.md#send-a-call) per connection,
  **without** authorization headers. No reverse, discovery or check routes.
  Optional [HTTPS interception](proxy.md#use-an-https-client) needs the
  console setting and `BOOPIE_PROXY_CA_FILE`; send `CONNECT host:443` on
  the Unix socket, then TLS with matching SNI. Standard HTTP proxy environment
  variables aren't set. `BOOPIE_PROXY_URL` and `BOOPIE_ISSUER_URL` don't
  select a destination here. No TCP or unbound fallback.
- The supervisor checks the live direct child's PID and UID before reading.
  The console authenticates the supervisor with the machine key on the
  control socket and checks its kernel credentials and process lifetime on
  each data connection. A copied path, PID header or session bearer won't
  authorize another process. `SO_PEERCRED`, peer pidfds and `waitid` must
  be available. Check kernel and service restrictions on a closed connection;
  don't disable security controls or broaden socket permissions to retry.
- Allow 10 seconds for setup (8 KiB issuance request), up to 64 concurrent
  control connections, 30 issuance attempts per UID and 60 total per minute
  (valid and invalid keys counted separately). Each run allows 32 concurrent
  connections for up to five minutes each, subject to shared proxy limits.
  Check machine scope, capacity and key expiry on exit 5 before launch.
- If a Unix listener can't accept a connection, Boopie logs the listener
  role and error kind and retries after 50 ms. It keeps the session and
  child running unless the normal shutdown conditions apply. If errors
  persist, check file descriptor limits and resource pressure. Don't
  remove live sockets. Boopie doesn't replay requests or authentication.
- Stop the session in the console to cut access; revoke the machine if the key
  may be compromised. A lost control connection, expiry or revocation stops
  the adapter and can terminate the child. Already sent calls can't be undone.
  On normal exit or launch failure the supervisor waits up to five seconds
  for confirmation. If unconfirmed, check the console and end any live row.
- After a crash, verify the owning processes have stopped before removing
  stale sockets from the dedicated directory or a leftover private child
  directory. Boopie won't replace an existing control socket. Restart ends
  orphaned bound sessions, never restores PIDs. To disable, unset
  `BOOPIE_RUN_SOCKET` on the console and restart. Bound rows in `sessions.json`
  carry `process_bound: true`; older binaries reject this field even on
  closed rows. Keep a compatible version until those rows are retired;
  don't edit the file, strip the marker or roll back revocations.
