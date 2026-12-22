# Security policy

## Report a vulnerability privately

Use [Report a vulnerability](https://github.com/smangings/boopie/security/advisories/new)
under **Security → Advisories**. If the form is unavailable, ask the
maintainer to enable private reporting in a public issue **without posting
any details**. Wait for a private channel before sharing the report.

Include the affected version or commit, platform, impact and minimal steps to
reproduce with synthetic data. For a suspicious release, include its tag,
filename, SHA-256 digest and the verification error. Never send real tokens,
credential files, pairing data or unredacted logs.

## Verify a release

Install only from [GitHub Releases](https://github.com/smangings/boopie/releases),
not from pull request or manual run artifacts. Follow the [download and
verification instructions](docs/reference/downloads.md#by-hand) before extracting.
A checksum alone doesn't authenticate the download. With a current GitHub
CLI, check an installed binary without executing it (replace the tag):

```sh
gh attestation verify /usr/local/bin/boopie --repo smangings/boopie \
  --signer-workflow smangings/boopie/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0 --deny-self-hosted-runners
```

Repeat for `aac-broker`. If a check fails, don't run the file or give it
credentials. Confirm the tag and filename, then report suspected tampering
privately. If a suspect binary has already run, isolate the host and rotate
exposed credentials from a trusted machine.
