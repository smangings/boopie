# Releasing

[Handbook](README.md) · [Documentation and archive checks](maintaining.md#check-behavior)

A release is a `vX.Y.Z` tag on `main`. Pushing the tag runs
`.github/workflows/release.yml`, which publishes a GitHub release with:

- one archive per platform, `boopie-vX.Y.Z-<target>.tar.gz`, holding
  `aac-broker`, `boopie`, `aac-broker-run`, `README.md`, `LICENSE`, the
  handbook and its linked files (examples, models, SDKs, chart, public key,
  contribution and security policies, wrapper and documentation checker)
- each binary on its own, `aac-broker-vX.Y.Z-<target>` and
  `boopie-vX.Y.Z-<target>`, for `install.sh` and `boopie update`
- `SHA256SUMS` for all of those files
- `SHA256SUMS.sig`, an Ed25519 signature over `SHA256SUMS` by the release key
- signed provenance covering every published file: archives, binaries,
  `SHA256SUMS` and its signature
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

## Release security

A compromised binary can read credentials on every host that installs it.
An attacker might change a dependency or workflow, push a tag, substitute
an Actions artifact, or replace a published asset and its checksum. Provenance
identifies the workflow and source ref, not whether the source is trustworthy.
Review and protect both. Never share the maintainer's identity with automation:
one stolen admin token could otherwise bypass review, tag and publish.

**Before the first tag**, a repository admin must configure these settings.
The workflow's `environment: release` alone does **not** require approval:
GitHub can create an unprotected environment automatically.

- [ ] **H1** Give automation a separate GitHub App or machine user with at
  most Write access, not Admin. Retire shared owner credentials.
- [ ] **H1a** After the workflow changes merge, revoke Workflows write on
  the existing automation token. Keep workflow editing maintainer-controlled.
- [ ] **H2** Restrict creation, update and deletion of `v*` tags with a tag
  ruleset. Only Admin may bypass it to create release tags.
- [ ] **H3** Protect the `release` environment with a required human reviewer,
  **Prevent self-review**, and deployments from **tags** matching `v*` only.
  Ensure a reviewer other than the person pushing the tag is available.
- [ ] **H4** Enable immutable releases so published tags and assets cannot change.
- [ ] **H5** Protect `main`: change Admin bypass from Always to Pull requests
  only, require code-owner approval, all CI checks and Release `verify`.
- [ ] **H6** Give Actions read-only defaults, disable PR approvals by Actions,
  allow only GitHub-owned and explicitly selected actions, require full SHA
  pins and require approval for outside contributors' fork runs.
- [ ] **H7** Enable Dependabot security updates, secret scanning with push
  protection and private vulnerability reporting. Check the [reporting
  form](../SECURITY.md#report-a-vulnerability-privately) is available.
- [ ] **H8** Create the release key. On a machine you trust, outside the repository:

  ```sh
  scripts/release-keygen ~/boopie-release-key.pem
  ```

  It writes the Ed25519 private key to that file (mode 0600), and the public
  key to `release/public-key.pem` and the `release_key` block of
  `install.sh`. Commit both through a pull request; a test fails when the
  two differ. Every binary built after that trusts this key for
  `boopie update`.
- [ ] **H9** Store the private key as a secret of the `release` environment,
  then keep an offline copy and delete the file:

  ```sh
  gh secret set RELEASE_SIGNING_KEY --env release < ~/boopie-release-key.pem
  ```

  The key reaches `openssl` on a pipe in the publish job and is never
  written to disk there.
- [ ] **H10** Check image visibility. A new registry package may start private.
  After the first image push, link the package to this repository and make it
  public for unauthenticated pulls. Otherwise chart users need `imagePullSecrets`.

Never put secrets or signing permissions in verification or build jobs. They
execute dependency build scripts. Only `publish` can sign or write releases;
it inspects the archives without running their contents. The later image jobs
can push packages, and `image manifest` signs only the image's provenance.
`RELEASE_SIGNING_KEY` belongs only in the protected `release` environment.
Keep release builds cache-free and actions pinned to GitHub-owned commits.

Run the dependency gate locally with `cargo install --locked cargo-deny@0.22.3`
then `cargo deny --locked --workspace check advisories bans sources`. Each
exception in `deny.toml` needs a reason and follow-up issue. For
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html),
the locked `curve25519-dalek` 4.1.3 requires nightly to use the affected
AVX-512 backend. Build with stable Rust only (CI: 1.100.1), never nightly,
`-C target-cpu=native` or AVX-512 overrides. Revisit this on toolchain or
crate changes and [remove the exception on upgrade](https://github.com/smangings/boopie/issues/28).

## Cut a release

1. Pick the version. Before 1.0, bump the minor version for a breaking change
   and the patch version otherwise.
2. On a branch, set `version` in the root `Cargo.toml` and run `cargo check`.
   That rewrites only the `aac-broker` entry in `Cargo.lock`. Set the same
   version as `appVersion` in `deploy/helm/boopie/Chart.yaml` (a test checks
   it). Commit all three.
3. Open a pull request. Release builds all four platforms on PRs and publishes
   nothing. Merge after review when it and CI are green.
4. Tag the merge commit and push the tag:

   ```sh
   git switch main
   git pull --ff-only
   git tag -a v0.2.0 -m "boopie v0.2.0"
   git push origin v0.2.0
   ```

5. Under **Actions → Release**, have a different maintainer check that the tag
   points to the reviewed merge commit and that verification and all four builds
   passed. Select **Review deployments → release → Approve and deploy** only
   if those checks match. If publishing starts without approval, stop the run
   and check the environment protections.
6. Verify the published downloads on Linux and macOS before announcing them.

A version with a suffix, such as `0.2.0-rc.1` tagged `v0.2.0-rc.1`, is
published as a pre-release. Rehearse with a matching release candidate version
and tag before the first stable release.

## Verify a release

Follow the [download instructions](reference/downloads.md#by-hand) in a
clean directory. With a current authenticated GitHub CLI, verify the downloaded
files and the installed binaries against the expected tag, not just the repo:

```sh
(
  set -eu
  tag=v0.2.0 target=x86_64-unknown-linux-gnu
  for file in "boopie-$tag-$target.tar.gz" SHA256SUMS /usr/local/bin/boopie /usr/local/bin/aac-broker; do
    gh attestation verify "$file" --repo smangings/boopie \
      --signer-workflow smangings/boopie/.github/workflows/release.yml \
      --source-ref "refs/tags/$tag" --deny-self-hosted-runners
  done
)
```

Require success for **every** file. Compare the reported source commit with
`git rev-parse "$tag^{commit}"` from the reviewed checkout. Don't run a
binary that fails verification; [report discrepancies privately](../SECURITY.md).

## Build without releasing

**Actions → Release → Run workflow** builds every platform from any branch.
PR and manual runs keep `boopie-<short-sha>-unreleased-<target>.tar.gz`
as run artifacts for 14 days. Nothing is signed or published.
Run it on `main` before tagging if anything merged after the version bump.

## What the workflow checks

| Check | Fails when |
|---|---|
| Tag and version | The tag is not `v` followed by the `Cargo.toml` version |
| Tag is on `main` | The tagged commit is not reachable from `main` |
| `Cargo.lock` | It is out of date with `Cargo.toml` (`--locked`) |
| Dependencies | `cargo deny` finds a non-crates.io source, banned crate, yanked version or vulnerability without an exception |
| Tests | `cargo test --locked --all-targets` fails |
| Binaries run | `aac-broker --version` or `boopie --version` on its own platform does not print the version |
| Archive contents | An archive or binary is missing, unexpected or duplicated, a binary is empty, a file is a link, a standalone binary differs from the one in its archive, or the archives differ in anything else |
| Release key | A tag build, and `release/public-key.pem` has no key |
| Signature | `RELEASE_SIGNING_KEY` is missing, or its signature does not verify with `release/public-key.pem` (the key the binaries trust) |
| Release assets | `scripts/release-assets dist` finds duplicate, unlisted or missing files, or checksum verification fails |
| Image | A binary in the image does not print the version |

## When a release fails

Publication comes before the image jobs. Retry transient runner failures
on the same commit. If publishing failed,
check for a draft or an already published release before retrying. Delete
only an incomplete draft. For a code, version or tag error, fix it through
review on `main` and use a fresh version and tag. Never move a release tag:
attestations for the original commit may already exist.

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

## Platform notes

- The Linux binaries link the system OpenSSL 3 and glibc. Building on
  `ubuntu-22.04` keeps the floor at glibc 2.35. When GitHub retires that
  image, build inside a `debian:bookworm` container to keep the same floor,
  and update the [platform table](reference/downloads.md).
- `macos-15-intel` is GitHub's last Intel macOS image. When it is retired,
  build `x86_64-apple-darwin` on `macos-15` (the toolchain step already
  installs the target) and skip the `--version` check for that entry.
- The macOS binaries are not signed or notarized. Signing needs an Apple
  Developer ID and a protected signing environment.

## Not released here

- **The Helm chart.** Install it from a checkout of the tag
  (`deploy/helm/boopie`). Verify the image attestation and pin `image.digest`
  as described in the chart README. Only development installs may opt into a
  mutable tag, which defaults to the chart's `appVersion`.
- **crates.io.** Every crate is `publish = false`.
