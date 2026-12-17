# Download a release

[Handbook](../README.md) · [Reference](README.md) · [Installation](../install.md)

First check [release availability and key setup](../install.md#install-the-binaries).
The version numbers here illustrate the layout, not a recommendation.
Each [release](https://github.com/smangings/boopie/releases) carries one
archive per platform. It holds `aac-broker`, `boopie`, `aac-broker-run`,
the README, handbook and license. Each binary is also published on its own, as
`aac-broker-v<version>-<target>` and `boopie-v<version>-<target>`.
`SHA256SUMS` covers every archive and binary, and `SHA256SUMS.sig` is an
Ed25519 signature over `SHA256SUMS` by the release key in
`release/public-key.pem`. The image `ghcr.io/smangings/boopie:<version>`
(amd64 and arm64) holds the same Linux binaries.

| Platform | Archive suffix | Needs |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| Linux arm64 | `aarch64-unknown-linux-gnu` | glibc 2.35 or later, OpenSSL 3 (`libssl3`) |
| macOS Intel | `x86_64-apple-darwin` | Nothing extra |
| macOS Apple silicon | `aarch64-apple-darwin` | Nothing extra |

Debian 12 and Ubuntu 22.04 or later meet the Linux needs.

## With `install.sh`

```sh
# From a trusted, reviewed checkout:
sh ./install.sh
```

`install.sh` needs `awk`, `curl` and OpenSSL 3 (on macOS, Homebrew's `openssl@3`
first on `PATH`; the system `openssl` is LibreSSL). Before it installs anything, the
signature must check out against the key written into the script, each binary
must match its line in `SHA256SUMS`, and each must print its name and the
release version when run with `--version`. The new files are written beside
the old ones and renamed over them, so a running binary is never half
written. It never asks for a password or a token.

Use a trusted script and install directory. By default the installer runs each
existing requested binary with `--version` and an empty environment. It
rejects an unreadable version or a signed release older than **any** of them,
and changes nothing if all are current. Pin `BOOPIE_VERSION` to reinstall or
intentionally downgrade. A fresh install has no local version to compare:
pin a known release if the mirror might serve stale data. Targets must be
regular files, not directories or symlinks. Redirects must use HTTPS, even
from a local HTTP mirror.

| Variable | |
|---|---|
| `BOOPIE_VERSION` | A release such as `0.2.0` (a leading `v` is fine). Default: the latest. The signed file names must be for that version |
| `BOOPIE_INSTALL_DIR` | Default `/usr/local/bin` as root, else `~/.local/bin` |
| `BOOPIE_BINARIES` | `boopie`, `aac-broker`, or both (the default), space separated |
| `BOOPIE_RELEASE_URL` | Default `https://github.com/smangings/boopie/releases`. A mirror with the same layout: `https`, or `http` to a loopback address. The signature is still checked |
| `BOOPIE_RELEASE_KEY_FILE` | A PEM public key to trust instead of the one in the script |
| `BOOPIE_VERIFY_ATTESTATION` | `1` also runs `gh attestation verify` on each binary, which must name this repository and `release.yml` |

## By hand

Use a new empty directory. Set `release_key` to the absolute path of an
independently authenticated `release/public-key.pem`, not a key from the
unverified archive. Set `v` and `target` to a published version and your
platform. Never install an `unreleased` Actions artifact. Run the entire block in Bash, including the parentheses. A failed
check stops the subshell before installation without changing your shell options.

```sh
(
  set -euo pipefail
  v=0.1.0 target=x86_64-unknown-linux-gnu
  archive="boopie-v$v-$target.tar.gz"
  gh release download "v$v" --repo smangings/boopie \
    --pattern "$archive" --pattern SHA256SUMS --pattern SHA256SUMS.sig
  openssl pkeyutl -verify -pubin -inkey "$release_key" -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.sig
  awk -v name="$archive" '$2 == name { print; n++ } END { exit (n != 1) }' SHA256SUMS > archive.sum
  sha256sum --check archive.sum  # macOS: shasum -a 256 -c archive.sum
  for file in SHA256SUMS "$archive"; do
    gh attestation verify "$file" --repo smangings/boopie \
      --signer-workflow smangings/boopie/.github/workflows/release.yml \
      --source-ref "refs/tags/v$v" --deny-self-hosted-runners
  done
  tar -xzf "$archive"
  sudo install -m 0755 "boopie-v$v-$target/aac-broker" "boopie-v$v-$target/boopie" /usr/local/bin/
)
```

`gh attestation verify` checks that the archive was built by this
repository's release workflow from the tagged commit. The same works for
each binary on its own, and for the image (set `v` again in your shell):
`gh attestation verify oci://ghcr.io/smangings/boopie:$v --repo smangings/boopie`.
You can also [verify an installed binary](../releasing.md#verify-a-release)
without running it. Report suspected tampering [privately](../../SECURITY.md).

The macOS binaries are not signed or notarized. A file downloaded with a
browser is quarantined and Gatekeeper refuses it. `gh release download` and
`curl` do not set the quarantine flag. For a browser download, only after
all verification succeeds and your policy permits it, `xattr -d com.apple.quarantine`
removes the flag on each verified binary. Check both installed versions and
delete only the temporary download directory.

## `boopie update`

```text
boopie update [--check] [--version VERSION] [--key FILE] [--from URL]
```

Replaces the running `boopie`, and the `aac-broker` in the same directory when
there is one, with the latest release. A symlink is followed to the file it
points to. Nothing is replaced unless all of this holds:

1. `SHA256SUMS.sig` is a valid signature over `SHA256SUMS` by the release key
   built into this binary (or `--key FILE`). Nothing else is downloaded until
   it is.
2. Every binary `SHA256SUMS` names has the same version. Without `--version`
   that version must be newer than this one; an equal one prints `up to date`
   and an older one changes nothing. With `--version` it must be that
   version, which may be older.
3. Each binary matches its line, is written beside the file it replaces
   (keeping that file's mode), and prints `<name> <version>` when run with
   `--version`.

Then `aac-broker` is renamed into place, then `boopie`. A running service
keeps the old file open; restart it to use the new one. HTTP redirects are
allowed only within the original loopback HTTP origin, never from HTTPS.

Both installation methods make hard-link backups before replacing files and
roll back earlier renames if a later rename fails. If recovery fails, check
the reported backup location before retrying. Renames are atomic per file,
not across a crash. Run only one installer or updater at a time.

| Flag | |
|---|---|
| `--check` | Download and verify `SHA256SUMS` and say whether a newer release exists. Replaces nothing |
| `--version VERSION` | That release rather than the latest |
| `--key FILE` | A PEM public key to trust instead of the one built in. A private key is refused |
| `--from URL` | A release base other than this repository's releases: `<URL>/latest/download/<file>` and `<URL>/download/v<version>/<file>`. `https`, or `http` to a loopback address. No user name, password, or query |

A build with no key in `release/public-key.pem` (any build before a
maintainer runs `scripts/release-keygen`) needs `--key`. Exit codes: 0 done or
up to date, 1 a download, signature, checksum, or file error, 2 a usage error
or no key. Containers update by pulling a new image, and the chart by
`helm upgrade`, not with this command.

Maintainers cut releases as described in [releasing](../releasing.md).
