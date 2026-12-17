# Releasing

A release is a `vX.Y.Z` tag on `main`. Pushing the tag runs
`.github/workflows/release.yml`, which publishes a GitHub release with:

- one archive per platform, `boopie-vX.Y.Z-<target>.tar.gz`, holding
  `aac-broker`, `boopie`, `aac-broker-run`, `README.md`, and `LICENSE`
- `SHA256SUMS` for those archives
- signed provenance covering every archive, `SHA256SUMS`, and the two
  compiled binaries for each target
- release notes generated from the pull requests merged since the last tag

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

Never put secrets or signing permissions in verification or build jobs. They
execute dependency build scripts. Only `publish` can sign or write releases;
it inspects the archives without running their contents. Any future signing
secrets belong only in the protected `release` environment. Keep release
builds cache-free and actions pinned to GitHub-owned commits.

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
   That rewrites only the `aac-broker` entry in `Cargo.lock`. Commit both.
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

Follow the [download instructions](../README.md#download-a-release) in a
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
| Archive contents | A target or file is missing, unexpected, duplicated, empty or a link |

## When a release fails

Retry transient runner failures on the same commit. If publishing failed,
check for a draft or an already published release before retrying. Delete
only an incomplete draft. For a code, version or tag error, fix it through
review on `main` and use a fresh version and tag. Never move a release tag:
attestations for the original commit may already exist.

## Platform notes

- The Linux binaries link the system OpenSSL 3 and glibc. Building on
  `ubuntu-22.04` keeps the floor at glibc 2.35. When GitHub retires that
  image, build inside a `debian:bookworm` container to keep the same floor,
  and update the table in the README.
- `macos-15-intel` is GitHub's last Intel macOS image. When it is retired,
  build `x86_64-apple-darwin` on `macos-15` (the toolchain step already
  installs the target) and skip the `--version` check for that entry.
- The macOS binaries are not signed or notarized. Signing needs an Apple
  Developer ID and a protected signing environment.

## Not released here

- **The container image.** CI builds it on every pull request and pushes it
  nowhere.
- **crates.io.** Every crate is `publish = false`.
