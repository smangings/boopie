# Terminal break-glass approval

[Handbook](../README.md) · [Reference](README.md) · [Decide a request](../approvals.md)

If a push doesn't arrive, `boopie admin approvals list` shows unrestricted
calls still waiting and visible to the operator socket. With break-glass enabled, they offer only `break-glass` on
this socket. Run `boopie admin approvals break-glass ID` from a trusted
terminal, check the session, target, request and body digest, and enter the
code at the hidden prompt to approve **just that call**. Never put a code
in arguments or an environment variable. The CLI uses the controlling
terminal, not piped stdin. Notification delivery is asynchronous: the
console cannot detect an outage, and a missed push never approves a call.

Off by default. To enable it, while the console is stopped:

1. Configure [the operator socket](admin.md). Generate 32 random bytes with a
   cryptographic generator and provision a dedicated authenticator securely:
   RFC 6238, SHA-256, **8 digits**, 30-second period. Keep both clocks in sync;
   only the current step works. Do not reuse this seed across consoles.
2. Supply `CREDENTIALS_DIRECTORY/break_glass_seed` as 52 uppercase unpadded
   Base32 characters with an optional final newline, or `break_glass_seed.sealed`
   and `seal_key` (see [Sealed credential files](sealing.md)). Use private regular files
   owned by the console user, mode 0600 or 0400, no links. The seed name is
   reserved and cannot be a service, issuer or OAuth `value_file`.
3. **Only for a new seed**, as the console user, initialize the replay file
   once in the private state directory. Never truncate an existing file:

   ```sh
   (umask 077; set -C; printf '%s\n' '{"used_step":0,"attempts":[]}' > "$STATE_DIRECTORY/break-glass.json")
   ```

4. Set `BOOPIE_BREAK_GLASS=1` and restart. Missing or invalid configuration
   prevents startup. This **replaces** code-free socket approvals, including
   windows and remembered grants. The socket also refuses `grants set` with
   `always`. Existing grants and windows are not revoked. Web decisions,
   denials, grant revocation and other operator powers are unchanged. A code
   cannot supply a login-gate identity, satisfy a two-person or passkey
   requirement, approve a queued prompt, or
   override the kill switch. This is not protection
   against a compromised operator account: it can already read the seed.

The console allows five attempts per rolling minute across all operators and
requests. `break-glass.json` (0600) stores attempt times and the highest used
step, never a code or seed. A match spends that step before the approval,
even if the call then expires or the audit fails. Wait for a fresh code.
`break_glass` audit events record the peer, known approval ID and check
outcome. `verified` alone does not mean approved: look for the normal
`approve` decision and check for cancellation. State or audit errors fail
closed. After clock rollback, correct the clock and wait until the saved
step has passed, or retire the seed and state together and provision a fresh
pair. Never clear state while retaining the seed.

To rotate, replace the seed and re-enroll the authenticator, keep the state
file and restart (reload does not rotate it). State export excludes this
file. If state is lost, damaged or restored to an earlier version, stop the
console, retire the old seed and state, and provision a fresh pair. Setting
`BOOPIE_BREAK_GLASS=0` or unsetting it restores ordinary socket approvals
on restart; remove the operator socket too if those should not be available.
