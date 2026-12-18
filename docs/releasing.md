# Releasing

[Handbook](README.md) · [Documentation and archive checks](maintaining.md#check-behavior)

A release is a `vX.Y.Z` tag on `main`. Pushing the tag runs
`.github/workflows/release.yml`, which publishes a GitHub release with:

- one archive per platform, `boopie-vX.Y.Z-<target>.tar.gz`, holding
  `aac-broker`, `boopie`, `aac-broker-run`, `README.md`, `LICENSE`, the
  handbook and its linked files (examples, models, SDKs, chart, public key,
  contribution rules, wrapper and documentation checker)
- each binary on its own, `aac-broker-vX.Y.Z-<target>` and
  `boopie-vX.Y.Z-<target>`, for `install.sh` and `boopie update`
- `SHA256SUMS` for all of those files
- `SHA256SUMS.sig`, an Ed25519 signature over `SHA256SUMS` by the release key
- a signed build provenance attestation for each archive and binary
- release notes generated from the pull requests merged since the last tag

It then pushes the container image `ghcr.io/<owner>/boopie:X.Y.Z` (and
`latest`, unless it is a pre-release) for amd64 and arm64, built from the
Linux binaries of that release (`BINARIES=prebuilt` in the `Dockerfile`), and
attests it.

| Target | Runner |
|---|---|
| `x86_64-unknown-linux-gnu` | `ubuntu-22.04` |
| `aarch64-unknown-linux-gnu` | `ubuntu-22.04-arm` |
| `x86_64-apple-darwin` | `macos-15-intel` |
| `aarch64-apple-darwin` | `macos-15` |

## Before the first release

Set these once in the repository settings:

- **A tag ruleset for `v*`.** Only maintainers may create these tags; nobody
  may update or delete them. A pushed tag is what publishes a release.
- **Immutable releases.** Assets and the tag of a published release cannot
  then be replaced.
- **The release key.** On a machine you trust, outside the repository:

  ```sh
  scripts/release-keygen ~/boopie-release-key.pem
  ```

  It writes the Ed25519 private key to that file (mode 0600), and the public
  key to `release/public-key.pem` and the `release_key` block of
  `install.sh`. Commit both through a pull request; a test fails when the
  two differ. Every binary built after that trusts this key for
  `boopie update`.
- **The `release` environment.** Create it, limit its deployments to `v*`
  tags, and optionally require a reviewer. Store the private key as its
  secret, then keep an offline copy and delete the file:

  ```sh
  gh secret set RELEASE_SIGNING_KEY --env release < ~/boopie-release-key.pem
  ```

  The key reaches `openssl` on a pipe in the publish job and is never
  written to disk there.
- **Image visibility.** A new registry package may start private. After the
  first image push, link the package to this repository and make it public
  for unauthenticated pulls. Otherwise chart users need `imagePullSecrets`.

## Cut a release

1. Pick the version. Before 1.0, bump the minor version for a breaking change
   and the patch version otherwise.
2. On a branch, set `version` in the root `Cargo.toml` and run `cargo check`.
   That rewrites only the `aac-broker` entry in `Cargo.lock`. Set the same
   version as `appVersion` in `deploy/helm/boopie/Chart.yaml` (a test checks
   it). Commit all three.
3. Open a pull request. Because it changes `Cargo.toml`, the Release workflow
   builds all four platforms on it and publishes nothing. Merge when it and CI
   are green.
4. Tag the merge commit and push the tag:

   ```sh
   git switch main
   git pull --ff-only
   git tag -a v0.2.0 -m "boopie v0.2.0"
   git push origin v0.2.0
   ```

5. Follow the run under **Actions → Release**. When it finishes, the release
   is published. Edit its notes if they need more than the pull request list.

A version with a suffix, such as `0.2.0-rc.1` tagged `v0.2.0-rc.1`, is
published as a pre-release.

## Build without releasing

**Actions → Release → Run workflow** builds every platform from any branch.
The archives are kept as run artifacts for 14 days. Nothing is published.
Run it on `main` before tagging if anything merged after the version bump.

## What the workflow checks

| Check | Fails when |
|---|---|
| Tag and version | The tag is not `v` followed by the `Cargo.toml` version |
| Tag is on `main` | The tagged commit is not reachable from `main` |
| `Cargo.lock` | It is out of date with `Cargo.toml` (`--locked`) |
| Tests | `cargo test --locked --all-targets` fails |
| Binaries run | `aac-broker --version` or `boopie --version` on its own platform does not print the version |
| Release key | A tag build, and `release/public-key.pem` has no key |
| Signature | `RELEASE_SIGNING_KEY` is missing, or its signature does not verify with `release/public-key.pem` (the key the binaries trust) |
| Release assets | `scripts/release-assets dist` finds duplicate, unlisted or missing files, or checksum verification fails |
| Image | A binary in the image does not print the version |

## When a release fails

Check whether the release was published before touching the tag. Publication
precedes the image jobs. Only for an unpublished release, moving the tag
requires a ruleset bypass.

```sh
git push --delete origin v0.2.0
git tag -d v0.2.0
# fix on main, then tag again
```

- **Version or `main` check fails.** Bump the version or tag the right commit.
- **A build fails.** Fix it on `main` and tag the fixed commit.
- **Publishing fails.** The release may be left as a draft. Delete the draft,
  then re-run the failed job.
- **Signing fails.** Set `RELEASE_SIGNING_KEY` in the `release` environment
  to the private key whose public half is in `release/public-key.pem`, then
  re-run the publish job.
- **An image job fails.** The release is already out. Re-run the failed job;
  it pushes the same tags again.

## Rotating the release key

Every installed binary trusts the key it was built with, so a new key means
each install has to run `boopie update --key <new public key>` once, and
`install.sh` users need the new script. `scripts/release-keygen` refuses to
replace a key; remove the key block from `release/public-key.pem` first,
then run it, commit, and replace the environment secret. Rotate only when
the old key is lost or exposed.

Never move a tag once its release is published. Release a new patch version.

## Platform notes

- The Linux binaries link the system OpenSSL 3 and glibc. Building on
  `ubuntu-22.04` keeps the floor at glibc 2.35. When GitHub retires that
  image, build inside a `debian:bookworm` container to keep the same floor,
  and update the [platform table](reference/downloads.md).
- `macos-15-intel` is GitHub's last Intel macOS image. When it is retired,
  build `x86_64-apple-darwin` on `macos-15` (the toolchain step already
  installs the target) and skip the `--version` check for that entry.
- The macOS binaries are not signed or notarized. Signing needs an Apple
  Developer ID and secrets in the repository.

## Not released here

- **The Helm chart.** Install it from a checkout of the tag
  (`deploy/helm/boopie`). Verify the image attestation and pin `image.digest`
  as described in the chart README. Only development installs may opt into a
  mutable tag, which defaults to the chart's `appVersion`.
- **crates.io.** Every crate is `publish = false`.
