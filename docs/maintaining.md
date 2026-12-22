# Maintain and check the handbook

[Handbook](README.md) · [Public contribution rules](../AGENTS.md) · [Build and SDK tests](reference/building.md) · [Release procedure](releasing.md)

Update these guides in place for every change. A release note doesn't replace
setup, migration, troubleshooting or rollback instructions.

## Compare the actual revisions

1. Record the last documented commit and candidate commit. Run
   `git diff --name-status "$previous" "$candidate"` and inspect the changes,
   including tests, CLI parsers, models, generated clients, templates, examples,
   packaging and deployment defaults. Map each public change to its role guide
   and [reference](reference/README.md). Preserve package entry points.
2. Update the index, links and affected pages together. Explain prerequisites,
   defaults, who gains access, what crosses each boundary, failure behavior,
   verification, revocation and cleanup. Document version order, new keys,
   restarts, consent and state that can't safely be rolled back. Don't promise
   a published asset just because its source has merged.
3. After merge compare the reviewed commit with the actual merged tree and
   repeat the checks below on that tree. Resolve any new differences before
   publishing. Record both revisions, coverage, results and gaps in the review.

## Check the files

From a trusted checkout, use Python 3.11+ in an isolated environment with
`markdown-it-py` (4.x), `PyYAML` (6.x) and Bash available. For example:

```sh
python3 -m venv .venv-docs
.venv-docs/bin/python -m pip install 'markdown-it-py>=4,<5' 'PyYAML>=6,<7'
.venv-docs/bin/python scripts/check-docs.py
git diff --check
```

[The offline checker](../scripts/check-docs.py) parses Markdown tables,
headings, local links and anchors, checks reachability from the handbook,
and syntax-checks shell, Python, JSON, TOML and YAML samples. It doesn't
execute shell examples, resolve external URLs, emulate every GitHub slug or
check application semantics. Inspect rendered headings, tables, diagrams,
line breaks, inline code and external destinations separately. Remove the
throwaway environment after checking. Keep these checks out of the service
environment.

## Check behavior

Use a disposable account, a clean environment, synthetic data and loopback
fixtures. No real credentials, providers or deployment targets.

```sh
cargo build --locked --bins
export PATH="$PWD/target/debug:$PATH"
boopie --help
boopie admin --help
aac-broker --help || test "$?" = 2
boopie config check --config examples/trust.json -o table
boopie config test --config examples/trust.json --require-coverage examples/policy-tests.json -o table
cargo test --locked --all-targets
```

- Compare [commands](commands.md) with help, wrapper and parser source. Broker
  usage goes to stderr with exit 2. The Rust tests read the actual [reader
  registry](reference/readers.md#choosing-secret-store-readers) and [template
  matrix](reference/templates.md); keep those assertions when moving text.
- For command session or network changes, also run `cargo test --locked
  --test console_socket issuance::enforced_command_session -- --ignored --exact`
  as an unprivileged user on a [namespace-enabled Linux runner](proxy.md#restrict-a-command-to-the-proxy)
  with curl and Python 3. Require a passing test, not a setup refusal. Check
  refusal separately on a restricted runner.
- When `boopie` commands or flags change, update the completion inventory in
  `src/bin/boopie/completions.rs`
  and [shell examples](commands.md#shell-completions). With Bash, Zsh and Fish on
  `PATH`, run `cargo test --locked completions -- --nocapture` and check for skips.
- Run the [small policy and body fixtures](console.md#test-before-deploying)
  and the [unprivileged walkthrough](first-request.md) including POST denial,
  a denied and an approved GET, session end and audit verification. Check
  changed provider behavior with local fakes and run the [SDK tests](reference/building.md#test-the-page-clients)
  for page changes. Never paste a whole reference page into a shell.
- For packaging changes, build a test archive from a clean commit using the
  **Package** step in `.github/workflows/release.yml`. Extract into a fresh
  directory. From the same Python environment run `python path/to/extracted/scripts/check-docs.py`;
  verify the binaries, executable wrapper, license and linked files are present.
  Update the tracked path list there when adding new link targets.
- Review the entire public diff and PR metadata for deployment details, private
  identifiers and example credentials. Have another reviewer check accuracy
  and security, especially permission interactions and recovery, before release.
