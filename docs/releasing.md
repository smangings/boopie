# Releasing

A release is a `vX.Y.Z` tag on `main`. Pushing the tag runs
`.github/workflows/release.yml`, which publishes a GitHub release with:

- one archive per platform, `boopie-vX.Y.Z-<target>.tar.gz`, holding
  `aac-broker`, `boopie`, `aac-broker-run`, `README.md`, and `LICENSE`
- `SHA256SUMS` for those archives
- a signed build provenance attestation for each archive
- release notes generated from the pull requests merged since the last tag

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

## Cut a release

1. Pick the version. Before 1.0, bump the minor version for a breaking change
   and the patch version otherwise.
2. On a branch, set `version` in the root `Cargo.toml` and run `cargo check`.
   That rewrites only the `aac-broker` entry in `Cargo.lock`. Commit both.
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

## When a release fails

No release exists until the last job, so a failure before it is fixed by
moving the tag. With the tag ruleset in place, this needs a ruleset bypass.

```sh
git push --delete origin v0.2.0
git tag -d v0.2.0
# fix on main, then tag again
```

- **Version or `main` check fails.** Bump the version or tag the right commit.
- **A build fails.** Fix it on `main` and tag the fixed commit.
- **Publishing fails.** The release may be left as a draft. Delete the draft,
  then re-run the failed job.

Never move a tag once its release is published. Release a new patch version.

## Platform notes

- The Linux binaries link the system OpenSSL 3 and glibc. Building on
  `ubuntu-22.04` keeps the floor at glibc 2.35. When GitHub retires that
  image, build inside a `debian:bookworm` container to keep the same floor,
  and update the table in the README.
- `macos-15-intel` is GitHub's last Intel macOS image. When it is retired,
  build `x86_64-apple-darwin` on `macos-15` (the toolchain step already
  installs the target) and skip the `--version` check for that entry.
- The macOS binaries are not signed or notarized. Signing needs an Apple
  Developer ID and secrets in the repository.

## Not released here

- **The container image.** CI builds it on every pull request and pushes it
  nowhere.
- **crates.io.** Every crate is `publish = false`.
