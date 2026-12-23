# SSH keys, the SSH agent, and git signing

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

A vault can hold SSH keys. The console signs SSH logins and git commits with
them. The private key stays with the console: the requester gets a signature,
never the key. A session lists the keys it may use, as it lists services.
The same three permissions decide each signature. Only `ssh-ed25519` keys
are supported, for both the key and the hosts.

Machine sessions and process-bound sessions cannot list or use SSH keys.

## Trust file

```json
{
  "ssh_keys": [
    {
      "name": "deploy",
      "value_file": "deploy.key",
      "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGc4WybAY1b/ahRVyquK0yhk98MR3GF3v2qMzaWzHfrK",
      "hosts": [
        {"name": "build", "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKTjGxSufsWmNg1kvJVk0iIorbiQKube3DEZ5Mk6xEFp", "users": ["deploy"], "permission": "approval"}
      ],
      "repos": [
        {"repo": "git.example.com/team/release", "permission": "never"},
        {"repo": "git.example.com/team/*", "permission": "approval"}
      ]
    }
  ]
}
```

| Field | |
| --- | --- |
| `name` | 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. Unique in the vault |
| `value_file` or `secret` | Exactly one. The private key, as an unencrypted OpenSSH key file (`ssh-keygen -t ed25519 -N ''`), in a credential file or the secret store. A file can be sealed as `<name>.sealed`. At most 4096 bytes |
| `public_key` | The key's public line, `ssh-ed25519 <base64> [comment]`. Unique in the vault |
| `hosts` | Where the key signs in. Each entry has a `name` (a label for the approval page, unique for the key), the host's own `host_key`, optional `users` (1-64 of `A-Z a-z 0-9 . _ - @`; missing or empty means any user), a `permission`, and optional `step_up` or `two_person` |
| `repos` | What the key signs git commits and tags for. Each entry has a `repo` pattern, a `permission`, and optional `step_up` or `two_person`. The first entry that matches decides, so put narrow entries first |

A key lists at least one host or repo, and at most 64 of each. A `repo`
pattern is `*` or `host/path`, where `*` stands for any run of characters,
across slashes too (`git.example.com/team/*`). The host is lower case.

`step_up` requires a passkey, the same meaning as a service. `two_person`
requires two different vault approvers and is off by default. If any service
in the vault already requires two people, SSH in that vault also requires
two people. Either setting needs at least two vault approvers.

Prefer `approval` in examples and new entries. A configured `always` can be
revoked on the console **Always** page. After a revoke, the next signature
asks again. The revoke survives a restart and a reload, and the audit log
records who did it.

Every `value_file` key is read at startup, and the console does not start if
one is missing, encrypted, not ed25519, or not the key `public_key` names.
A key from the secret store is checked the same way on each signature, and a
mismatch is a `credential_unavailable` refusal. Like a credential, the key is
read for one signature, then dropped, and not cached.

## What a login must satisfy

A login is signed only when all of these hold, in this order:

1. The session is open, lists the key, and is not a machine or process-bound
   session.
2. The data is an SSH public-key login for that key. Other data, such as a
   git signature sent through the agent, is refused (`use_git_sign`).
3. The SSH client sent `session-bind@openssh.com` (OpenSSH 8.9 or later).
   The chain has at most 16 distinct session IDs. Only the last binding is
   a login; ending on a forwarding hop is refused (`forwarding_hop`).
4. Each host's signature over its session ID verifies. The login matches
   the last session ID and, for a hostbound login, its host key too.
5. Every forwarding host key is in the signing key's `hosts` with a
   permission other than `never`. Otherwise the console refuses with
   `hop_not_allowed`. A hop names no user and does not prompt separately.
6. The final host key is listed and allows the login user. Its permission
   decides: `always` signs, `approval` asks, `never` refuses.

The same approval routes and rules as a proxied service call apply. The
approval page takes identity from the login gate, checks vault approvers,
and records them in the audit log. The operator socket and terminal
emergency codes work for SSH exactly where they work for services, and are
refused where they are refused for services.

The kill switch signs nothing while releases are paused, including `always`
entries and requests approved just before the pause. A live reload rechecks
policy after approval and again immediately before signing. Removing a key,
host, or repo, or tightening it, cancels waiting requests. Quiet hours,
queue limits, deadlines and digests go through the same scheduler. Break-glass
mode treats standing `always` as approval for signing.

Session grants do not apply to SSH keys. Session templates list services
only. Changing a session's services leaves its SSH keys; changing SSH keys
is a separate edit.

## Git signatures

A git signature is signed when the session lists the key, the namespace is
`git`, and the first matching `repos` entry allows it. The console builds
the SSH signature over the commit or tag itself, so the approval page shows
what is signed: the object (commit, tag, or push certificate), its first
line, and its author. The repository name is the requester's claim, because
a commit does not say which repository it is for. A `repos` entry limits
what an honest agent signs. It cannot stop an agent that lies about the
repository.

## Approval windows

**Approve for N minutes** (1–120) is offered for SSH, as for services.
A window covers one session, one key and one target: the host key and login
user, or the repository. Windows are listed and revocable on the console,
end at a restart, and never bypass the kill switch, a policy change, a
passkey or two-person approval. Each signature is audited.

**Approve and remember** is not offered for SSH, because it would save an
`always` grant.

Pushes hide key, host and commit details for a protected vault. The gated
approval page still shows them. A vault is protected when it requires two
people, a passkey, or a restricted approver list.

## Agent routes

Two routes sign with the session's SSH keys. `boopie ssh-agent` and
`boopie -Y sign` call them. Byte fields are standard base64. Both need the
session token in the same header as a call through the proxy.

| Route | Body | Answer |
| --- | --- | --- |
| `POST /.boopie/v1/ssh/sign` | `public_key` (the key blob), `data` (what the SSH client asked the agent to sign), and `binds`: an ordered array of up to 16 bindings, each with `host_key`, `session_id`, `signature`, and `forwarding` (true for hops, false for the final login). At most 64 KiB | `{"signature": ...}`, the SSH signature blob |
| `POST /.boopie/v1/git/sign` | `public_key`, `namespace` (`git`), `repo` (`host/path`), and `payload`, the commit or tag (at most 256 KiB before encoding) | `{"signature": ...}`, the armored `SSH SIGNATURE` that git stores |

`GET /.boopie/v1/session` includes `ssh_keys` when the session has any.
Each key has `name`, `public_key`, `fingerprint` (`SHA256:...`), `hosts`
(`name`, `host_key_fingerprint`, `users`, `permission`), and `repos`
(`repo`, `permission`). A session that is not open, a machine session, or a
process-bound session lists no keys.

`boopie ssh-keys` lists the session's SSH keys with their fingerprints.

## SSH agent and git signing

```sh
boopie ssh-agent -- ssh deploy@build.example.com
boopie ssh-agent --socket /run/user/1000/boopie-agent.sock
boopie -Y sign -n git -f deploy.pub COMMIT_EDITMSG
```

`boopie ssh-agent` is an SSH agent whose keys stay with the console. It
reads the session as the agent commands do. `ssh-add -L` lists the session's
keys, and a sign request goes to the console, which applies the checks
above. Adding, removing, and locking keys are refused, as there are no
keys in the agent.

- `boopie ssh-agent -- <command>` runs the command with `SSH_AUTH_SOCK` set
  to a new socket in a private directory (mode 0700, under `XDG_RUNTIME_DIR`
  when it is set), and removes it when the command ends. The command's exit
  code is boopie's. As with `boopie exec`, the command gets the token as
  `BOOPIE_SESSION` instead of the session file, so a `git commit -S` inside
  it signs too. `HTTP_PROXY` is not set.
- `boopie ssh-agent --socket PATH` serves on `PATH` (mode 0600) until it is
  stopped, and says so on stderr. Handing on just the socket keeps the
  session token out of the recipient's environment. Anyone who can open it
  can request SSH logins under the session's policy.

Use OpenSSH 8.9 or later and ed25519 host keys throughout the chain
(`HostKeyAlgorithms ssh-ed25519`). Prefer `ssh -A` to `ssh -R`. With
`ssh -A`, the trusted local SSH client records the first forwarding hop
before handing over each connection. The recipient can request onward
logins, but cannot erase that hop. The approval page, push and audit log
name the recorded hops in order (`via`).

Host signatures cover session IDs, not the forwarding flags or the chain.
A raw socket mount or `ssh -R` does not record a hop. A session token holder
can call `POST /.boopie/v1/ssh/sign` directly and choose which bindings to
supply. The console still checks signatures and the destination, but cannot
know about omitted hops. Only forward to hosts you trust.

The agent serves 32 simultaneous connections and logs a line to stderr when
it drops an extra one. It closes idle connections after 30 seconds. Once a
message starts, the rest must arrive within 10 seconds. These limits do not
cut short an approval wait.

To sign git commits, point git at boopie and give it the public key:

```sh
git config gpg.format ssh
git config gpg.ssh.program boopie
git config user.signingkey "key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGc4WybAY1b/ahRVyquK0yhk98MR3GF3v2qMzaWzHfrK"
git config commit.gpgsign true
```

`user.signingkey` may also be the path of a `.pub` file. boopie refuses a
private key file there. git runs `boopie -Y sign -n git -f <key> <file>`,
and boopie sends the public key, the repository name, and the payload to
the console, then writes the armored signature to `<file>.sig`, mode 0644.
Every other `-Y` operation, such as `verify` for `git log --show-signature`,
runs `ssh-keygen` with the same arguments.

The repository name is `BOOPIE_GIT_REPO` when it is set, otherwise the
`origin` remote turned into `host/path`: `git@git.example.com:team/app.git`
and `https://git.example.com/team/app` are both `git.example.com/team/app`.
A user name, password, or token in the remote URL is dropped before anything
is sent. A local path or `file://` remote has no name, so set
`BOOPIE_GIT_REPO`.

| Variable | |
| --- | --- |
| `BOOPIE_GIT_REPO` | The repository name to sign for, `host/path` |
| `BOOPIE_SSH_KEYGEN` | The `ssh-keygen` that other `-Y` operations run. Default `ssh-keygen` |
| `SSH_AUTH_SOCK` | Set by `boopie ssh-agent -- <command>` for the command |

Both exit 2 without a usable session and 1 when the proxy does not answer.
On a policy refusal, `boopie -Y sign` checks the session again: it exits 2
if the session has expired or ended. It exits 5 for a policy denial in an
open session, a denied approval or an approval timeout. It prints the
console's reason and waits up to 4 minutes for an approval.

## Upgrade and rollback

Older `sessions.json` files load without changes. Once a session lists SSH
keys, even an ended session can have an `ssh_keys` field that prevents an
older console from starting. To roll back, stop the console and restore a
compatible trust file. Remove the `ssh_keys` fields from `sessions.json` or
move the file aside before restarting. Moving it aside ends every session.
