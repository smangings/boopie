# Policy tests

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

These are for the operator. They check a trust file, and run a file of
calls through the policy, without starting boopie:

```text
boopie config check [--config PATH] [-o FORMAT]
boopie config test [--config PATH] [--require-coverage] [-o FORMAT] CASES
boopie config test --config examples/trust.json examples/policy-tests.json
```

`PATH` is the trust file, and defaults to `BOOPIE_CONFIG`. Both commands
read the trust file; only `test` reads the cases file. They do not read
a credential file, ask the secret store, open a socket, or need
`STATE_DIRECTORY` or `CREDENTIALS_DIRECTORY`, so they run the same on a
laptop and in CI.

- `boopie config check` validates the trust file (up to 256 KiB) with the
  console's parser. It lists each service with
  its host, scheme, permission, number of tools and rules, and where its
  credential comes from: a file, secret or OAuth app name, never a value.
  For a decoy it lists `canary` and its action instead. It ends
  with the credential files startup will read, and the secrets it will need
  the secret store for. A service made from a template is listed as the
  template fills it in.
- `boopie config test CASES` also runs each case in the `CASES` file and
  says whether it got the outcome it expects. The URL is parsed as the proxy
  parses a request line, the outcome comes from the same policy code the
  proxy runs, and each result uses the `POST /.boopie/v1/check` report format.

**A valid trust file does not guarantee startup.** Neither command checks
that each `value_file` exists, has the right permissions, can be unsealed
if sealed, and contains 1–4096 bytes of visible ASCII after trimming a
trailing newline. Neither checks that canaries have a notifier and any
required switch, that the secret store is configured, or that `sessions.json`
is valid. Startup and [reload](reload.md) reconcile removed
services and changed grants.

Use synthetic inputs, never real tokens in URLs or case names. Reports can
include these inputs, hosts, credential file names and secret names. Protect
CI logs like the trust file.

`examples/policy-tests.json` holds cases for `examples/trust.json`. Four of
them:

```json
{
  "session": {"vault": "agents"},
  "cases": [
    {"name": "reads are allowed", "method": "GET",
     "url": "http://api.example.com/v1/items", "expect": "allow"},
    {"name": "admin paths are blocked", "method": "GET",
     "url": "http://api.example.com/admin/users", "expect": "deny", "rule": "no-admin"},
    {"name": "the 31st write in a minute is refused", "method": "POST",
     "url": "http://api.example.com/v1/items", "sent_before": 30,
     "expect": "rate_limited"},
    {"name": "a grant of always cannot open admin paths",
     "session": {"vault": "agents",
                 "grants": [{"service": "example-api", "permission": "always"}]},
     "method": "DELETE", "url": "http://api.example.com/admin/users",
     "expect": "deny", "reason": "block_rule"}
  ]
}
```

| Case field | |
|---|---|
| `name` | Optional. Defaults to `cases[N]`. No Unicode controls, line or paragraph separators, format characters or default-ignorable code points |
| `method` | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, or `OPTIONS`. Uppercase only, as on the proxy request line |
| `url` | `http://<service-host>/<path>`, as an agent sends it to the proxy, so `http://` even for an `https` service. A query is not matched; GraphQL operation checks refuse a nonempty query |
| `expect` | `allow`, `approval`, `deny`, or `rate_limited`, the outcomes of `boopie check` |
| `reason` | Optional. The `reason` that must decide it, from the table under [Agent routes](agent.md). 1–64 lowercase ASCII letters or underscores |
| `rule` | Optional. The rule that must decide it. As in the trust file, use 1–64 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit |
| `body` | Optional string of raw JSON bytes as UTF-8, for example `"{\"action\":\"issues.create\"}"`. Simulates `application/json` without encoding, including for `sent_before`. Omit for the bodyless preview. The report omits this field; use synthetic data only |
| `sent_before` | Optional, 0 to 1000000. How many calls that match the same rate rules were already forwarded in the current window. The default is 0, and no counter is spent |
| `approved` | Optional boolean, default `false`. Set `true` to simulate the proxy's recheck after approval. Block rules, grants of `never` and spent rate limits still apply |
| `session` | Optional. The session to decide the call in. It replaces the file's `session`; the two are not merged |

A `session` has a `vault`, an optional `services` list (by default every
service in the vault), and optional `grants`, each a `service`, an optional
`tool`, and a `permission`. The session must include at least one service.
If you list `services`, list each service only once and include every service
you grant; unlike the admin page, the test does not add it for you. The
session is open and has no token. A case without a `session` uses the one
at the top of the file.
Each case starts from fresh rate counters, so cases do not
depend on their order. Every case is decided at the same moment, the start
of a day, so a `rate_limited` result has the whole window as its
`retry_after` and the output is the same on every run.

Unknown fields are rejected. Before deciding any case, `test` checks the
whole file for unknown vaults, services and tools, grants outside the
session, duplicate grants, and methods or URLs the proxy would refuse.
It reports the location of an invalid case (for example,
`cases[3].url: path is not accepted`). Exit code 1 means the trust file or
the cases file cannot be read or is not valid. A case that runs and gets
another outcome, reason, or rule fails with exit code 4.

**Suite limits** apply even with `-o none`:

- 1 MiB, 1–10,000 cases and at most 200 distinct sessions, including the
  top-level session. Identical session definitions count once. Keep service
  and grant lists in the same order to reuse a definition.
- 50,000,000 estimated work units. Before expanding sessions or deciding
  calls, `test` accounts for session validation, vault and service lookups,
  session membership, method and path matching, sample bodies and body
  conditions, grant scans and reporting.
  The estimate includes all patterns on the target service even if a rule
  would stop the call early. The error identifies the largest cost.
- 250,000 matched tool names across all results, counting each occurrence.
  This is checked as cases run, before any output is written.

Exceeding a limit exits 1 with no partial report. Split the cases into
smaller files, reuse sessions, or narrow their service and grant lists.
`--require-coverage` checks each file separately. Run untrusted inputs in a
resource-limited CI job.

`test` lists uncovered services (`vault/service`), tools (`vault/service/tool/name`)
and rules: a service's (`vault/service/service-rule/name`), a vault's
(`vault/vault-rule/name`), and the top-level ones (`global-rule/name`). A
service counts only if the
case gets past the session check (step 1). A tool must appear in `got.tools`;
a rule must decide a case (`got.rule`).
For a rate rule, include a case that exhausts it. This measures what the policy
reported, not whether every path or outcome was tested. `--require-coverage`
makes any gap fail the run even if all individual cases passed.

`-o` / `--output` is `json`, `table`, `tsv`, or `none`, with the same
default as the agent commands. The table has one line per case (`pass` or
`FAIL`, what it wanted, what it got, and the step, reason, and rule that
decided it), then a line for each failure that says what differed, and a
count. The table lists gaps as `uncovered:` lines; TSV appends rows with
`uncovered` in `result` and the qualified name in `name`.

In JSON, `config check` is an object with `config`, `vaults` (each
with `services`), `credential_files`, and `secrets`. `config test` is an
object with `config`, `cases_file`, `total`, `passed`, `failed`, `uncovered`
(a list of gaps), and `cases`. Each case has `index`, `name`, `vault`, `url`,
`sent_before`, `approved`,
`want` (`outcome`, and `reason` and `rule` when the case sets them), `got`
(the check route's answer), `pass`, and `failures` when it failed. Errors
go to stderr, with nothing on stdout.

| Exit code | Meaning |
|---|---|
| 0 | The trust file is valid, and for `test`, every case passed and any required coverage was met |
| 1 | The trust file or the cases file cannot be read, or is not valid |
| 2 | A usage error, or no `--config` and no `BOOPIE_CONFIG` |
| 4 | `test`: a case failed or required coverage is missing |

In CI, run it on every change to the trust file:

```sh
boopie config test --config trust.json --require-coverage policy-tests.json -o table
```
