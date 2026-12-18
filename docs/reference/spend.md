# Spend caps for model APIs

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

Metering is off unless a service has `spend` in the trust config. For example,
this vault gives each session 50,000 tokens or one currency unit, whichever
comes first. All sessions together may use 200,000 tokens on `model`:

```json
{
  "vaults": [{
    "name": "agents",
    "session_spend": {"tokens": 50000, "cost_micros": 1000000},
    "services": [{
      "name": "model", "host": "api.example.com", "scheme": "https",
      "credential": {"header": "authorization", "prefix": "Bearer ", "value_file": "model-key"},
      "permission": "approval",
      "spend": {
        "shared": {"tokens": 200000}, "reset": 0,
        "input_micros_per_million": 2000000,
        "output_micros_per_million": 8000000,
        "cache_read_micros_per_million": 200000,
        "cache_creation_micros_per_million": 4000000
      }
    }]
  }]
}
```

- `session_spend` is a lifetime budget across **metered services only** in
  this vault. All issuers use it. The New agent session form can lower either
  configured limit; blank uses the default. Adding defaults covers existing
  uncapped sessions from then on. Already assigned limits and totals stay
  with a session, even across expiry extensions and changes to defaults.
- `spend.shared` belongs to the vault and service name, not the session,
  key file or host. **Machine-issued sessions, including per-command runs,
  require a shared cap on each metered service they request.** A fresh session
  gets a fresh personal allowance; there is no per-machine ledger. Removing
  the shared cap while keeping metering denies those calls even for existing
  machine sessions. For non-machine sessions with only a session cap, use
  `"spend": {}` on each participating service. Use `tokens`,
  `cost_micros`, or both in a budget. Caps and prices are positive integers.
  Do not expose the same key through an unmetered service.
- One million micros is one currency unit. For **any** cost cap, set input
  and output prices on each applicable service, in micros per million tokens
  in the same currency. Here input costs 2 and output costs 8 per million.
  For separately reported cache reads or writes, also set the corresponding
  `cache_read_micros_per_million` or `cache_creation_micros_per_million`.
  Choose rates covering the most expensive model and cache lifetime allowed
  by policy. Boopie uses the prices in force at dispatch and sums exact
  fractions of a micro. It does not infer prices or include other fees.
  Restrict policy to trusted completion endpoints reporting accurate counts.

## What counts

Forward, reverse and intercepted HTTPS use the same accounting. The upstream
must use HTTPS except on loopback. Use a file, secret store or OAuth
credential and a non-streaming `application/json` POST
object without a client query. Omit `stream` or set it to `false`. The
bounded JSON response must have a top-level `usage` object with nonnegative
integer `input_tokens` and `output_tokens`, or `prompt_tokens` and
`completion_tokens`. With the first pair, Boopie also adds any top-level
`cache_read_input_tokens` and `cache_creation_input_tokens` in `usage`.
For example, 1 input, 1 output and 98 cache reads count as 100 tokens.
Do not mix these separate counters with the prompt/completion format.
Nested cache breakdowns are already included in their parent counts and
are not added again. `total_tokens`, if present, must match the inclusive
sum. A nonzero separate cache count without its own price makes the cost
unknown, even for a session whose cost limit predates a config reload.
Token-only budgets still count all tokens without requiring prices.

The proxy's 1 MiB limit and the JSON inspection bounds
(32 levels, 8192 values, no duplicate keys) apply. Boopie accounts before
scrubbing the response, even if the client disconnects.

**The final call can overshoot.** Usage arrives after the upstream runs.
Boopie allows only one outstanding call per capped scope; competing calls
get 403, not a queue. Checks and approval prompts reserve nothing. At or
above a cap, Boopie ends the spending session, closes its windows and blocks
that shared service if its budget ran out. Other sessions keep unrelated
access. Each budget queues a best-effort notifier push at 80% and at the
cap (`spend_alert` in the audit log); crossing both at once sends only the
cap alert. Only identifiers, scope and reason are reported, never prompts,
responses or keys. Notification failures do not relax enforcement.

Reservations and totals live in `sessions.json`. **An error status does not
prove zero spend.** Boopie charges valid usage even on error responses.
Missing or ambiguous usage, including a 429 or 5xx without counts, returns
a generic 502 instead of the upstream response, ends the spending session
and blocks any shared budget for **all sessions** until operator recovery.
Even a wrong path returning 404 without counts can cause this: restrict
allowed paths and methods. Restart alone does not clear the block. Missing
prices block the affected cost budgets. Overflow, a truncated response or an
ambiguous transport failure also blocks affected spending. Cancellation
before send or a definite connection failure releases the reservation at
zero. Metered calls allow 180 seconds for the upstream request and response
(instead of 30), including up to 10 seconds to connect. A timeout can still
mean a billed completion with unknown usage. Set client deadlines accordingly.

## Recover or reset

A failed settlement write leaves the reservation in force. Fix storage and
restart to recover interrupted reservations; inspect upstream charges and
correct any missing prices before issuing replacement sessions or resetting
a shared budget. Import keeps local shared ledgers and blocks newly restored
ones because a snapshot may omit later charges. Older binaries cannot read
metered state.

To unblock an **unknown** shared budget without discarding recorded totals,
first reconcile against provider records. If you cannot account for missing
usage safely, leave it blocked. Otherwise increase `spend.recover` (an integer,
default `0`, for example to `1`) and reload, keeping limits and `reset` unchanged.
This acknowledges one incident; it cannot add missing charges, clear an
exhausted cap, release an in-flight reservation or reopen a stopped session.
Keep the new number in config. A later incident requires another increase.

To start a new shared budget or change its limits, wait for calls to finish,
**increase** `spend.reset` (default `0`) and reload the trust config. Do not
roll the number back. This clears only that shared budget, never reopens a
session, and, like other service definition changes, retires stale grants
and windows. Restarting, reloading unchanged settings, removing and adding
back a service or rotating its key does not reset the counters.

## Verify without a paid API

Save the example as `budget.json` in a new private test directory. From
there, with `boopie` on `PATH`, run:

```sh
boopie config check --config budget.json -o table
```

Expect one vault with service `model` and required file `model-key`.
If validation fails, check the budget units and supply both input and output
prices for cost caps. This checks configuration only. For enforcement tests
use a disposable service with synthetic usage, not a production endpoint:
return exactly the token limit and verify the session ends; omit usage on a
separate test and verify the shared service stays blocked after restart.
Remove the test directory and retire the fixture. Never zero a live budget
as a test.
