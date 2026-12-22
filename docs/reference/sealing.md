# Sealed credential files

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

Any credential file in `CREDENTIALS_DIRECTORY` can be kept sealed: encrypted
on disk, and opened in memory each time it is read. Put `<name>.sealed` in
place of `<name>`. That covers all broker files, and the console's
`value_file` names, notifier credentials and `bws_token`. Nothing else changes: the
trust file still names `value_file: "example-api.token"`, and the directory
holds `example-api.token.sealed`.

A sealed file is opened with `seal_key`, a private key in the same
directory. Sealing needs only its public key, so it can happen on another
machine, and nothing that seals can read a value back. That key is the one
secret that opens the rest, so keep it encrypted as well: with systemd-creds,
bound to the TPM, as below.

The rules:

- A directory holds `<name>` or `<name>.sealed`, not both. Both is a startup
  error, so a stale plain copy is never used by mistake.
- A sealed file without `seal_key` is an error that names the file.
  [OAuth](oauth.md) also requires this key, even with no sealed credentials.
- A sealed file and `seal_key` must be regular files, not symlinks, with one
  link, owned by the service user, with no group or other access.
  systemd's credential files and the image's tmpfs copies already are.
- A file opens only under the name it was sealed for. A renamed copy, a
  changed byte, or a file sealed for another key does not open, and nothing
  is sent.
- A plain file that holds sealed text is refused, so ciphertext is never
  sent upstream as a credential. `seal_key` cannot be a `value_file`, and a
  `value_file` name cannot end in `.sealed`.
- No sealing command displays plaintext. There is no unseal command.
  This doesn't prevent an authorized [secret release](run.md#read-one-secret-on-stdout). Errors name the file and, for a key mismatch, the two key
  IDs (taken from public keys), never the content.

Both binaries have the same commands. Values come only from stdin, never
from an argument, and a value is not read from a terminal.

| Command | Does |
|---|---|
| `seal-key` | Makes an unseal key. The private key (`boopie-seal-key-v1:…`) goes to stdout, which must not be a terminal. The public key (`boopie-seal-pub-v1:…`) goes to stderr |
| `seal-pub` | Prints the public key of the private key on stdin |
| `seal --to PUBLIC NAME` | Seals the value on stdin (1 byte to 64 KiB) as `NAME`. The sealed file is stdout |
| `reseal --to PUBLIC NAME` | Opens `NAME.sealed` from stdin with `seal_key` in `CREDENTIALS_DIRECTORY` and seals it again for `PUBLIC`, for a key rotation. Stdout is the new sealed file |

Exit codes: 0 ok, 1 error, 2 usage. The value is checked when it is read, by
the rules of the file it replaces: a sealed `ntfy_token` still has to be one
line of visible ASCII.

**Set up, on a systemd host with a TPM.** Make the key and encrypt it in one
pipe, so the private key never reaches a file in the clear. Use a new private
working directory, Bash with tracing off and a private input file. Stop on
failure. Run separately per service; don't share a private key:

```sh
(
  set -eo pipefail
  umask 077
  aac-broker seal-key 2> seal.pub \
    | systemd-creds encrypt --with-key=tpm2 --name=seal_key - /etc/credstore.encrypted/boopie.seal_key
  aac-broker seal --to "$(cat seal.pub)" ntfy_token < ntfy_token > ntfy_token.sealed
)
```

`seal.pub` is not a secret. Keep it with your configuration. Each unit then
loads the key encrypted and the sealed files as plain credentials:

```ini
LoadCredentialEncrypted=seal_key:/etc/credstore.encrypted/boopie.seal_key
LoadCredential=ntfy_token.sealed:/var/lib/aac-broker-secrets/ntfy_token.sealed
```

`--with-key=tpm2` ties the key to this machine's TPM: a copy of the disk or
a backup cannot open it. `host+tpm2` also needs
`/var/lib/systemd/credential.secret`. `host` alone uses that file only, which
sits on the same disk, so it does not protect a full-disk backup. For the
container, see [self-hosting](../self-hosting.md):
`AAC_BROKER_SEAL_KEY_FILE` gives the key its own mount.

On systemd you can also skip sealed files and change each `LoadCredential=`
to `LoadCredentialEncrypted=`. systemd then decrypts every file and boopie
reads the result as plain files. Sealed files add three things: sealing
needs no TPM, root, or private key; one TPM-bound key covers every file; and
the container image can use them.

**What it protects.** A copy of the disk, a backup, or a credentials mount
read on its own holds ciphertext. What it does not: root on the running
host, the memory of the running process, or anyone who can act as the
service user, who can read `seal_key` from the credentials directory. Anyone
with the public key can seal a value, so who may write the directory still
matters, as it does for plain files.

**Rotate a credential.** Seal the new value and replace `<name>.sealed`. The
broker reads its files once at start, so restart it. The console reads
value files on each request, so a replaced file is used on the next request
when it reads that directory directly. A systemd credentials directory is a
copy made when the unit starts, so restart the unit.

**Rotate the unseal key.** If the console uses OAuth, disconnect each app
while the old key is loaded. The last disconnect removes `oauth.json`;
`reseal` cannot migrate this file. Keep the old key until that step is done.
Make a new key, reseal each credential file with the old key loaded, install
the new key and the new files together, then restart and reconnect the apps.
For example, with the old key loaded by systemd for one command:

```sh
(
  set -eo pipefail
  umask 077
  aac-broker seal-key 2> new.pub \
    | systemd-creds encrypt --with-key=tpm2 --name=seal_key - /etc/credstore.encrypted/boopie.seal_key.new
  systemd-run --pipe --quiet -p LoadCredentialEncrypted=seal_key:/etc/credstore.encrypted/boopie.seal_key \
    aac-broker reseal --to "$(cat new.pub)" ntfy_token < ntfy_token.sealed > ntfy_token.sealed.new
)
```

Backups made before the rotation stay sealed to the old key. Destroy the old
encrypted key. If a backup and the old key could both have been copied,
rotate the values themselves too.

**Recovery.** If `seal_key` is lost (the TPM was cleared, the board was
replaced, or the encrypted key is gone), no one can open the sealed files,
including you. There is no escrow and no way around it. Make a new key and
seal each value again from where it comes from: its issuer, the secret
store, or a password manager. Keep those sources; sealed files are not a
backup. If you would rather keep a way back, store a second copy of the
private key offline, for example encrypted with `--with-key=host` on
removable media, and treat that copy as the key itself. A lost public key is
not a problem: `seal-pub` prints it from the private key.

For `oauth.json`, first check the public key ID in the startup error and
load the matching `seal_key` if available. If the key is lost, revoke the
old grants at the providers, stop the console, remove `oauth.json` from
`STATE_DIRECTORY`, then start with the new key and connect each app again.

**Format.** One line, `boopie-sealed-v1:<key id>:<base64>`. The key ID is
the first 8 bytes of the SHA-256 of the public key, in hex. The payload is
an ephemeral X25519 public key and the ciphertext. X25519 with the unseal
key, then HKDF-SHA256, gives a ChaCha20-Poly1305 key and nonce. The version,
key ID, and credential name are authenticated with the ciphertext.
ChaCha20-Poly1305 is the cipher the relay handshake already uses, so this
adds no new crypto library. systemd-creds itself uses AES-256-GCM.
