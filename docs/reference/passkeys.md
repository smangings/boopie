# Passkey step-up

[Handbook](../README.md) · [Reference](README.md) · [Decide a request](../approvals.md)

Set `"step_up": true` on a console service (default `false`), or list secret
names in the broker's top-level `step_up` array (default empty). This requires
**Verify and approve once** even with an allow rule, `always` or a standing
approval. It never turns a denial into permission. Each vote requires a fresh
WebAuthn assertion with user presence and verification (for example a device
PIN or biometric). The login gate and any vault approver list still apply.
**Deny** needs no passkey. There is no window, Remember, operator socket or
login-only fallback. Protect every service or grant that exposes the value.

Set up trust **separately for each server** before marking requests. Use a
stable HTTPS origin with a DNS name. The relying party ID is the exact host
of `BOOPIE_ORIGIN` or `AAC_BROKER_ORIGIN`; the origin check includes the
port. Use a current phone browser with JavaScript, WebAuthn JSON support
(`parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON`)
and a user-verifying authenticator. Synced passkeys are supported: this is
proof of key use, not proof of a particular phone.

1. As the service user, create `passkeys/` mode 0700 under `STATE_DIRECTORY`
   and restart. This enables the gated `GET /passkeys` enrollment page on
   the console or a broker with secret grants. Without the directory or a
   trusted key, marked requests cannot be approved.
2. Have the approver sign in on the phone, open `/passkeys` and choose
   **Create passkey candidate**. `POST /passkeys` submits `csrf` and the
   registration response in `assertion`. The server verifies it and replaces
   `passkeys/candidate.json` (0600). **This does not grant trust.** Anyone
   signed in can replace that single candidate. Enroll one person at a time.
3. Stop the service. Verify the approver's identity independently, in person
   or through a separate authenticated channel. Compare the **entire** SHA-256
   of the exact candidate file with the fingerprint on their phone. Check its
   `owner` (lowercase gate identity) and `origin`. On any mismatch, discard
   it and start again. Never automatically promote the most recent file.
4. Add that verified JSON object to the array in `passkeys/trusted.json`
   (initially `[]`, mode 0600, service-owned, at most 256 KiB). Keep the
   record intact. Only one key per identity; repeated identities, handles,
   credential IDs or public keys are refused. Delete the candidate and
   restart. To revoke or recover a lost key, stop the service, remove its
   object and restart; use the same independent checks for a replacement.
   Trust changes require restart, not a console config reload. Protect this
   directory separately from state exports. It holds public credentials and
   `counter-<SHA256 of credential ID>` files for nonzero signature counters,
   not private keys. Do not share it between servers.

The gated `GET /approvals/{id}` and `GET /g/{id}` pages issue one-use
challenges for that waiting request, voter and CSRF token, valid for at most
90 seconds and never beyond the request. Reload to retry if verification is
cancelled or expires. `POST /approvals/{id}/approve` (once only) and
`POST /g/{id}/approve` submit `csrf` and the signed `assertion`; the ordinary
Origin, Fetch Metadata and size checks still apply. Do not log form bodies at
the login gate. Protected pushes leave request details on the gated page.

**Verify before rollout:** mark a test service with `"step_up": true` or
add `"step_up": ["DEMO_VALUE"]` to a [test identity registry](identities.md).
Use a harmless call or dummy value. Confirm cancellation on the device releases
nothing, then refresh and verify once. With paired approval check that the
second person also has to verify. If the button is unavailable, check browser
support, origin and trusted owner; don't remove verification to clear a hold.
End the test session or revoke the test pairing, and remove test keys using
the stopped-service procedure above.
