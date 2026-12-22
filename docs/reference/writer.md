# Write-only secret changes

[Handbook](../README.md) · [Reference](README.md) · [Operations](../operations.md)

Operators can create, rotate and delete secrets through the console. This
is **off by default**. A read grant, session, vault permission or access to
an approval page does not authorize a write. A change affects every consumer
of that name in the selected scope, not just one vault. It does not create a
read grant, update running processes or revoke a credential at its issuer.

**Write-only describes the operator interface, not process isolation.** The
agent-facing console holds the read/write token in memory for its lifetime.
A compromised console can read or change **every project the token covers**,
not just the names allowed below. Keep service credentials, OAuth client
secrets and issuer keys in separate projects outside that token's reach.
If you need a process boundary, leave the writer disabled and manage those
changes externally. The emergency pause blocks new writes through Boopie.

## Enable the writer

1. Give the console a separate secret-store machine token with read and write
   access **only** to the managed projects. It needs to see every name and
   project membership in those projects to check uniqueness. Do not upgrade
   the broker's or proxy's read token. Use one writing console and no competing
   writers: the example provider has no atomic create-if-absent or conditional
   update/delete. An external edit after the final check can still race a write.
2. The example adapter uses the Bitwarden Secrets Manager SDK instead of
   passing a value on a CLI command line. Provision a trusted, isolated Python
   environment accessible to the console, for example:

   ```sh
   python3 -m venv /opt/secret-writer
   /opt/secret-writer/bin/python -m pip install bitwarden-sdk==2.1.0
   ```

   The helper is embedded in `boopie`; the interpreter and SDK are not in the
   standard image. Protect the interpreter and packages from modification.
   The helper runs with an empty environment, private bounded pipes and no
   persistent login cache. The console uses the SDK defaults or a configured
   `BWS_SERVER_URL` (HTTPS origin only, no trailing slash; `/api` and
   `/identity` are appended).
3. On the **console**, configure `BOOPIE_BWS_PROJECTS` with the same
   `alias=UUID` mapping as the broker, and/or `BOOPIE_BWS_PROJECT` for the
   default. Set `BOOPIE_SECRET_WRITER_DIR` to a separate absolute directory
   owned by the console user, mode 0700, outside credentials and state.
   Put `writer_token` (one line) and `writer.json` there, owned by that user,
   mode 0600, no links. Alternatively use `writer_token.sealed` and `seal_key`
   there instead of the plain token. Example `writer.json`:

   ```json
   {
     "python": "/opt/secret-writer/bin/python",
     "organization": "5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37",
     "scopes": [
       {"scope": "build", "names": ["BUILD_KEY"],
        "operators": ["operator@example.com"], "uids": [0],
        "approvers": ["review@example.com"]}
     ]
   }
   ```

   The writer is independent of reader aliases. A console using a custom
   reader file for service credentials cannot also use the legacy project
   variables required by this writer. Use separate deployments in that case.
   Each scope must reference a distinct configured project. Its required
   `names` list permits set, rotate and delete only for those exact names,
   including names not yet created. No empty lists, duplicates or wildcards.
   `""` enables the default; unknown aliases never fall back. `operators` are
   login-gate identities; `uids` are numeric operator-socket peers (still
   limited to root and the console user). Omit a channel to deny it. At least
   one operator is required per scope. **Omitting `approvers` permits direct
   writes**; if specified, it must be a nonempty list of gate identities.
   Configure independent people for approvals: the console cannot tell if one
   person controls both a local UID and a gate account. Restart the console
   after changes to these settings or credentials; trust reload does not
   replace them.

## Submit and review

Test **only** in an isolated, empty project using the example allowlist.
Confirm the name is unused and check each outcome in the store and audit log
before continuing. Use a trusted operator socket and a second, eligible reviewer.
Have them deny the first attempt; expect no change. Repeat and approve once:

```sh
printf %s demo-only | boopie admin secret set BUILD_KEY --scope build
```

After confirming creation, test replacement. For live values pipe from a
trusted producer, never put the secret in shell history.

```sh
printf %s replacement-demo | boopie admin secret rotate BUILD_KEY --scope build
```

After verifying rotation, remove **only the test entry**. Check it is gone,
then disable the test writer, restart and revoke its token at the provider.

```sh
boopie admin secret delete BUILD_KEY --scope build
```

Set and rotate read 1–4096 UTF-8 bytes from non-terminal stdin, including any
newlines, without NUL. Never supply a value in arguments. Names are environment
variable names (up to 64 ASCII characters). Delete takes no value. The CLI
returns status only. Set refuses an existing name; rotate and delete require
exactly one match in scope, not shared with other projects. Rotate keeps the
name, note and project. The writer checks the target and revision again before
committing.

On `GET /`, authorized operators see a masked, blank input and a separate
confirmed deletion form (`POST /secret-changes`). Use the CLI for multiline
values. Keep the request open. If approval is required, a different authorized
login must review the actor, action, scope and name on the overview and vote
once (`POST /secret-changes/{id}/decision`). Both forms require the login gate,
exact Origin, `Sec-Fetch-Site: same-origin` and a single-use CSRF token. Do not log or
spool request bodies at the gate. A configured notifier sends a link, never
the value. Neither approval windows nor socket votes count. Pending values
stay in memory. Denial, expiry (180 seconds), successful trust reload, pause
or restart invalidates a pending change. One change runs at a time; competing
requests are refused, not queued. Allow time for approval and up to 20 seconds
each for lookup, recheck and commit when configuring proxy timeouts.

Authenticated attempts rejected before approval or dispatch (including a busy
writer, invalid input and denied scope access) record `secret_change_refused`
with a fresh ID, actor, action when known and a reason code. Refusals omit the
submitted name, scope, body and parser details.

`secret_change_requested` and `secret_change_decision` share the change ID
with `secret_change_outcome`. Denial, expiry, a failed target recheck or
cancellation of a pending approval closes that request without a write. This
includes the server dropping the submitting request while waiting for a vote
or rechecking an approved target. A durable `secret_change_intent` must
precede the mutation. After dispatch, losing the caller does not cancel the
write: the console records `applied` or `uncertain` under the same ID. No
record includes values, provider IDs or tokens.

**An uncertain outcome, missing outcome after intent, or lost reply
may mean the write succeeded.** Check the store before retrying. The console
never retries a write automatically; pause cannot undo one already dispatched.
