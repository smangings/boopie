# Pushes

[Handbook](../README.md) · [Reference](README.md) · [Installation](../install.md)

Except for [backup prompts](scheduling.md), each broker push goes to
every notifier in `AAC_BROKER_NOTIFIERS`. The usual prompt names
the requester, the item label and the reason, never a value. High priority
for new requests, reminders, denials made by the broker and new pairings;
default for approvals, releases under a window, expiries and page actions.

| Notifier | What is sent |
|---|---|
| `ntfy` | Plain text to `$AAC_BROKER_NTFY_URL/$AAC_BROKER_NTFY_TOPIC`, with `X-Click` and a `view` action to the request's page, and the priority as `X-Priority`. |
| `slack` | A Block Kit message to the webhook in `slack_webhook_url`: a header and body, with an **Open** button when there is a page link. High priority starts with 🚨. Only `AAC_BROKER_SLACK_MENTION=here` adds `@here` to high-priority broker pushes. |
| `gotify` | POST JSON to the message endpoint. Application token in `X-Gotify-Key`, priority 5 or 8, page link in the notification click action. |
| `pushover` | POST form to the messages endpoint. Application token and user key in separate fields, priority 0 or 1 (never emergency), page link in `url` when at most 512 bytes. |
| `matrix` | Homeserver base URL, room ID (not alias), and bearer token for a joined account. Sends plain `m.text` with empty `m.mentions` via the v3 room API. **Unencrypted rooms only**; see below. |
| `signal` | POST to an operator-managed `signal-cli-rest-api` HTTPS bridge at `/v2/send`. Require bearer authentication at the bridge or its reverse proxy. Register the sender there first. Use `+` and 2–15 digits for the sender and each fixed recipient. The bridge sees plaintext. |
| `email` | Authenticated SMTP with implicit, certificate-verified TLS (usually port 465). No STARTTLS or plaintext fallback. One bare sender and recipient address, fixed subject `Boopie notification`, plain-text body. The SMTP relay and subsequent mail systems can read it. |
| `webhook` | POST `application/json` to the exact secret URL. Fields: `title`, `body`, `priority` (`default` or `high`), and `click` only when a page link exists. A 2xx status means success. Response content is ignored. |

For example, set `AAC_BROKER_NOTIFIERS=ntfy,webhook` or
`BOOPIE_NOTIFIERS=email,signal` and provide each [credential file](broker.md#json-notifier-credentials-both-binaries).
The six JSON-configured destinations use plain text, limit titles to 240 and
bodies to 1024 UTF-8 bytes, and replace controls, direction overrides and
link/mention punctuation. Check full details on the page. Only the separate
HTTPS page link is intended to be actionable. Matrix, Signal and email append
this link and mark high priority with `[High]`. Webhook receivers must treat
the strings as untrusted plain text, not HTML, markup or commands. HTTP
transports require HTTPS and refuse redirects. URLs cannot include user info
or fragments.

Use a dedicated private **unencrypted** Matrix room. Before every send the
account must be able to read room state (up to 1 MiB). An encryption event,
missing creation event or failed check stops delivery. This check and the send
are not atomic: stop the notifier before changing the room's encryption. There
is no key management, decryption or fallback from an encrypted send.

Approval stays on the page behind the login gate. A Slack message has no
approve or deny button, because Slack would need a public endpoint to call
back. Leave interactivity off and use a private channel for approvers only.
Anyone with the webhook URL can post as the app. Sign in only at your own
origin. If the URL leaks, revoke it, generate a new one, replace the file and
restart each service that uses it.

Every destination receives metadata including reasons, names, labels,
page links and **console query strings**. Limit recipients to approvers;
consider provider retention, forwarding, previews and backups before enabling
one. Keep sensitive data out of reasons and queries. HTTP notifiers honor
`HTTPS_PROXY`; a CONNECT proxy sees the destination host and port, not the
path or message, unless it intercepts TLS.

Slack titles and bodies use `plain_text` with `&`, `<` and `>` escaped.
A reason like `<!channel>` or `<https://example.com|docs>` cannot add a
mention or link. Direction overrides and common invisible format characters
become `�`. The header is limited to 150 characters and the body to 2500.
Link previews are off. The notification fallback contains no requester text.

Sending never blocks a request or an approval. Each notifier has its own queue
of 32 pushes and one sender. Linkless high-priority alerts (including canaries
and emergency pauses) go first, then prompts and other high-priority page
links, then high-priority origin links, then default pushes. Within each
group the oldest goes first. A full queue drops the oldest lower-priority push, or the new push if
none ranks lower. Immediate denials, including unmatched request IDs, use the
audit throttle for all notifiers: at most one push per fingerprint and
refusal reason per minute. Every request still gets its own decision.

Each send times out after 10 s. A 429
(Slack rate-limits webhooks) pauses that sender for the server's
`Retry-After`, at most 30 s, then the push is tried once more. Failures are
logged by notifier name and status, such as
`push failed: slack answered 404 (no_service)`, never with the URL or a
token.
