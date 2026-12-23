# Product reference

[Handbook and task guides](../README.md) · [Command syntax and exit codes](../commands.md) · [Troubleshooting](../troubleshooting.md)

Use the reference for your binary version. Optional features require explicit
setup. Examples use synthetic names and origins: substitute your own **trusted**
endpoints and private file paths. Run source-tree commands from a trusted
checkout of the matching revision, not the extracted binary archive.

## Install and configure

- [Security boundaries](security.md) — who can act as an approver, what the relay sees and what the proxy protects.
- [Signed releases and updates](downloads.md) — platforms, installer variables, verification and rollback.
- [Broker deployment](deployment.md) — image mounts, [alternative gates](deployment.md#alternative-login-gates), [Helm](deployment.md#kubernetes-helm) and [systemd units](deployment.md#systemd-socket-activation).
- [Broker environment](broker.md) · [Console environment and units](console.md) · [Credential file formats](broker.md#credential-files) · [Sealing and key rotation](sealing.md).
- [Notifier credentials](broker.md#json-notifier-credentials-both-binaries) · [Delivery, priorities and privacy](notifications.md) · [Quiet hours, escalation and digests](scheduling.md).

## Broker and requester

- [Broker identity, pairing and wrapper](pairing.md) · [Item requests, devices, revocation and phone routes](requests.md).
- [Secret identities, grants and bundles](identities.md) · [Store projects and reader adapters](readers.md).
- [Client profiles and overrides](profiles.md) · [Attach a coding agent](attach.md) · [Run or reuse a session](run.md) · [Secret release and exit codes](run.md#exit-codes-and-secret-requests) · [Stdout](run.md#read-one-secret-on-stdout).

## Console and proxy

- [Permission order and body conditions](policy.md) · [Policy test format and coverage](tests.md) · [Reload, migration and stale grants](reload.md).
- [Vault voters, quorum, windows and remembered decisions](votes.md) · [Passkey setup and recovery](passkeys.md) · [Terminal emergency codes](emergency.md).
- [Machine keys, connect and session issuer API](sessions.md) · [Model usage budgets and recovery](spend.md).
- [Credentials and placement](credentials.md) · [Template matrix](templates.md) · [On-demand credentials](mint.md) · [OAuth settings, consent and rotation](oauth.md).
- [Forward and reverse HTTP, headers and errors](proxy.md) · [HTTPS interception and CA rotation](https.md) · [Git and gh](git.md) · [SSH keys, agent and git signing](ssh.md) · [Response scrubbing and limits](scrubbing.md).
- [Agent API, decision reasons and output](agent.md) · [Admin pages and Activity](page.md) · [Operator socket and CLI](admin.md) · [Python and TypeScript SDKs](sdk.md).

## Operations

- [Write-only secret changes and reconciliation](writer.md) · [Canaries and unusual activity](detection.md) · [Emergency pause, scope and recovery](pause.md).
- [Metrics and scrape configuration](metrics.md) · [Audit events, verification and shipping](audit.md) · [State export, import and merge rules](backup.md).
