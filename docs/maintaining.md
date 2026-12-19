# Keep the handbook current

[Handbook](README.md) · [Public contribution rules](../AGENTS.md)

At each stage merge, update **this** handbook in place. Don't publish a
second snapshot or document an open pull request as available.

- [ ] Record the last documented commit and new merge. Run
  `git diff --name-status "$previous" "$merged"` and inspect the actual
  changes, including tests, both CLI entry points, models, templates,
  examples, clients, packaging and deployment defaults.
- [ ] Update the [index and role paths](README.md), affected guides and any
  conflicting root, hosting, chart or release instructions. Remove obsolete
  flags, examples and promises. Separate merged source from published assets.
- [ ] Explain who gains access, what crosses a trust boundary, prerequisites,
  defaults, how to verify and revoke, failure modes, migration order and what
  rollback **doesn't** restore. Note any new key, restart or consent requirement.
- [ ] From a trusted checkout, build both binaries. Compare [commands](commands.md)
  and examples with `boopie --help`, `boopie admin --help`, `aac-broker --help`
  (usage on stderr, exit 2) and the wrapper/parser source. Run the [policy
  checks](console.md#test-before-deploying) and exercise changed examples with
  disposable fixtures. Use [SDK tests](../README.md#client-sdks) for page changes.
- [ ] For command session or network changes, also run `cargo test --locked
  --test console_socket issuance::enforced_command_session -- --ignored --exact`
  as an unprivileged user on a [namespace-enabled Linux runner](proxy.md#restrict-a-command-to-the-proxy)
  with curl and Python 3. Require a passing test, not a setup refusal. Check
  refusal separately on a restricted runner.
- [ ] When `boopie` commands or flags change, update the [completion inventory](../src/bin/boopie/completions.rs)
  and [shell examples](commands.md#shell-completions). With Bash, Zsh and Fish on
  `PATH`, run `cargo test --locked completions -- --nocapture` and check for skips.
- [ ] Check relative paths and rendered heading anchors, including cross-links
  to existing references. Review the public diff, branch, commit and PR text
  for secrets, deployment details and private identifiers. Report the revision,
  checks run and anything not exercised.
