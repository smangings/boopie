# Repository layout and tests

[Handbook](../README.md) · [Reference](README.md) · [Maintain the handbook](../maintaining.md)

This repository holds:

| Path | What |
|---|---|
| `Cargo.toml`, `src/`, `tests/` | `aac-broker`, the listener and its approval page, and `boopie`, the management console and injecting proxy (MIT; Rust `>= 1.94.1`, on `ap-client` 0.11.0 and `smithy-rs`) |
| `model/approval.smithy`, `model/console.smithy`, `smithy-build.json` | Smithy models and codegen config. The console is a second service so it can have its own `/` and `/healthz`. |
| `crates/aac-broker-server/`, `crates/boopie-console-server/` | Committed `smithy-rs` generated server SDK crates (`Apache-2.0`) |
| `scripts/regen-server` | Regenerates both server crates with Smithy CLI 1.74.1, runs `scripts/regen-clients` and refreshes `Cargo.lock` |
| `clients/typescript/`, `clients/python/` | Official Smithy SDKs and page adapters for the phone page and the admin page. See [Client SDKs](sdk.md). |
| `scripts/regen-clients`, `clients/smithy-build.json` | Run the pinned TypeScript and Python generators for both services, independently of server generation. |
| `examples/trust.json` | A documented trust-model example for `boopie`. The host and token name are fake. |
| `src/console/config/templates/` | Built-in service templates for common APIs (see [Service templates](templates.md)). No deployment details. |
| `scripts/aac-broker-run` | A wrapper for requesters: `aac run` against the broker with a pairing token |
| `Dockerfile`, `compose.yaml`, `docker/` | The container image and an example compose file. No lab hostnames. |
| `deploy/helm/boopie/` | A Helm chart for the broker and the console, each behind a login gate. Its own `README.md` lists the values. |
| `scripts/release-assets` | Checks the release directory against the signed checksum list and prints each upload path once. |
| `install.sh`, `release/public-key.pem`, `scripts/release-keygen` | The installer for release binaries, the release public key, and the script that makes that key. See [Download a release](downloads.md) and [releasing](../releasing.md). |
| `docs/self-hosting.md`, `.env.example`, `caddy.env.example`, `deploy/` | How to run that compose file, including the Caddy login gate. |
| `deploy/login-gates/` | Optional [login gates](../self-hosting.md#login-gate): OIDC forward-auth or Tailscale Serve instead of basic auth. |

## Build and test

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked      # target/release/aac-broker and target/release/boopie
```

Packagers: use **stable Rust only**, never nightly, `-C target-cpu=native`
or AVX-512 overrides. See [release security](../releasing.md#release-security).

Install [build dependencies](../install.md#install-the-binaries) first.
With dependencies cached, local tests can use loopback without public services.
Some checks require additional tools. The tests of `install.sh` also need `curl`
and OpenSSL 3, and the tests of the Helm chart need `helm` (`HELM` names
another binary). Each of those tests is skipped, with a note on stderr, when
its tool is missing; CI has all three. After changing the models or the server
config in `smithy-build.json`, regenerate `crates/aac-broker-server/`,
`crates/boopie-console-server/` and the client SDKs. This needs Smithy CLI
1.74.1, `rustfmt` and the client prerequisites under [Client SDKs](sdk.md):

```sh
scripts/regen-server
```

`cargo test` checks the SDK sources and their generation inputs offline. The
client tests are separate; see [Test the page clients](#test-the-page-clients).

## Test the example login gates

Run `tests/login-gates/run` on Linux with Docker Compose, Python 3 and OpenSSL.
Its `config.py` checks the shipped settings and generates a test override
that shortens OIDC expiry to 12 seconds. The test `compose.yaml` and `check.py`
use a disposable project, a local issuer and a recording broker socket. They
simulate Serve at the socket and separately check failed enrollment logs with
networking disabled, a synthetic key and a short `TS_EXTRA_ARGS` timeout.

## Generate the page clients

Run `scripts/regen-clients` for the SDKs alone. It needs Bash, `curl`, `tar`,
`sha256sum`, a JDK (CI uses 21) and Python 3.12+ with `venv` and pip. It uses
`build/client-tools/` for verified downloads, classes and an isolated environment.
`clients/smithy-build.json` runs two official plugins per service against `model/`:

- `typescript-codegen` with the AWS protocol plugin, both **0.56.0**, writes
  the sources and package metadata under `clients/typescript/generated/`.
- `python-client-codegen` from **smithy-python 0.7.0**, pinned to commit
  `78977cb039abb38e051254054e61c8144c69f4b2`, writes `clients/python/boopie_approval/`
  and `clients/python/boopie_console/`. The plugin isn't on Maven Central, so
  the script compiles the upstream core module directly, without patches.

The client CLI and Java dependencies are pinned in `clients/codegen.sha256`
(Smithy 1.75.1, separate from the Rust toolchain). `clients/codegen.txt` pins
Pandoc via `pypandoc-binary` and Ruff for the Python plugin. Don't edit the
outputs. `clients/generated.sha256` covers the models, tooling and generated
files. Rust tests verify it and CI regenerates and checks for a clean diff.

The generated clients handle paths, queries, payloads and response bindings.
The adapters in `clients/typescript/src/` and `clients/python/boopie_client/`
encode forms, apply the gate headers, enforce direct bounded transport and map
HTML errors. They check the actual response before presenting a valid `303` as
a success to the REST JSON decoder. They also hide sensitive output and keep
SDK debug logging off for these calls. When adding a new operation, check its
page semantics and bind its generated command in the TypeScript adapter.

## Test the page clients

```sh
(cd clients/typescript && npm ci --ignore-scripts && npm run check && npm run build && npm test)
python3 -m venv build/client-tests
source build/client-tests/bin/activate
python3 -m pip install ./clients/python
(cd clients/python && python3 -B -m unittest discover -s tests)
cargo test --locked --test clients -- --ignored   # same shell, after building the SDKs
```

The last one serves the real phone page and admin page on loopback behind a
stand-in login gate and runs `clients/typescript/test/e2e.ts` and
`clients/python/tests/e2e.py` against them: create, grant, move and end a
session, read its token page, approve or deny a waiting request, and hit the
modeled errors. A test proxy must receive no connections. The gate captures
traffic in memory so the test can check the exact token, gate credential and
released value against requests, responses, printed output, pushes, both audit
logs and stored sessions. Only the authorization header and the one-time token
page may carry their respective credentials. CI runs all three.
