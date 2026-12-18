# Admin CLI

[Handbook](../README.md) · [Reference](README.md) · [Commands](../commands.md)

`boopie admin` runs the operator's console commands from a terminal on the
console's host. It talks to the console over a second unix socket, the
operator socket, which the console opens only when `BOOPIE_ADMIN_SOCKET` is
set.

How the CLI proves it is an operator: the console reads each connection's
peer from the kernel (`SO_PEERCRED`) and serves only root and the user the
console runs as. A rejected peer gets `refused` (exit 5), and an `admin_refused`
line is audited (at most one a minute per user). Filesystem permissions can
prevent connection entirely (exit 1). Both allowed users can already read
`STATE_DIRECTORY` and credential files. Run the gate under a different UID,
with access only to the page socket. Never proxy the operator socket.

A socket UID is not a login-gate identity. `boopie admin approvals` omits
and cannot decide approvals with a vault list, passkey or two-person requirement.
Use the gated console for those decisions and for changing grants or the
service list or expiry on sessions in vaults with an approver list.

Machine sessions can only lose services or time. A socket UID does not
satisfy the independent [writer scope and name lists](writer.md) or a
required gate review. With [terminal codes](emergency.md), the socket
can't grant `always`, create approval windows or remember a decision.

On top of the peer check, the socket is mode 0600, in a directory that must
belong to the console's user and be mode 0700, or the console does not start.
With systemd, `RuntimeDirectory=boopie-admin` and `RuntimeDirectoryMode=0700`
give it that directory.

```sh
sudo boopie admin --socket /run/boopie-admin/admin.sock sessions list
sudo -u boopie BOOPIE_ADMIN_SOCKET=/run/boopie-admin/admin.sock boopie admin reload
```

| Command | |
|---|---|
| `sessions list` | Every stored session, open and closed |
| `sessions get ID` | One session, with its services and grants |
| `sessions create [--hours N] LABEL VAULT SERVICE...` | A new session (`--hours` defaults to 24). Prints the token once; it is not stored, and is not printed again |
| `sessions extend ID HOURS` | Set the end time HOURS (1 to 2160) from now. Can reopen an expired interactive session, not an ended or machine session |
| `sessions end ID` | End the session. Final |
| `services add ID SERVICE...`, `services remove ID SERVICE...` | Change the session's services. Removing one drops its grants and windows |
| `grants list ID` | The session's grants, including stale restrictions that apply to the whole service |
| `grants set ID SERVICE[/TOOL] always\|approval\|never` | Set a grant. Socket `always` grants are refused when break-glass is enabled |
| `grants revoke ID SERVICE[/TOOL]` | Remove a grant |
| `approvals list` | Waiting approvals and the last 64 decided, with what each offers (`once`, `window`, `remember`, or `break-glass` when enabled) |
| `approvals approve ID [--minutes N \| --remember]` | Approve once, for N minutes, or with a remembered grant. Refused when break-glass is enabled |
| `approvals break-glass ID` | Approve once using a TOTP code at the terminal, if enabled |
| `approvals deny ID` | Deny |
| `windows list`, `windows revoke SESSION SERVICE[/TOOL]` | Open approval windows, and closing one |
| `secret set NAME [--scope ALIAS]`, `secret rotate NAME [--scope ALIAS]`, `secret delete NAME [--scope ALIAS]` | [Write-only secret changes](writer.md). Set creates, rotate replaces, delete removes. Disabled by default. |
| `kill-switch on`, `kill-switch off`, `kill-switch status` | End all sessions and pause releases, resume, or check the scope and revision |
| `reload` | [Read the trust config again](reload.md) |

Every change is made by the same console code as the admin page, with the
same checks and audit lines. `by` in those lines is `uid:<n>`, the peer's
user. `-o` / `--output` is `json`, `table`, `tsv`, or `none`, with the same
default as the agent commands. `sessions create` rejects `-o none` before
connecting (exit 2) so the one-time token cannot be discarded by the CLI.
The wire format is one JSON line each way;
see `src/admin_api.rs`.

| Exit code | Meaning |
|---|---|
| 0 | OK |
| 1 | An error: the socket cannot be reached, or a change could not be saved |
| 2 | A usage error, or a request the console refused (a bad hours value, say) |
| 3 | Not found: no session, approval, or window has that id |
| 5 | The socket refused this user |
