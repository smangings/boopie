# Boopie handbook

**New to Boopie?** [Approve a local request](first-request.md) with dummy data.
For a deployment, read the [security boundaries](reference/security.md) first.

[Find a command](commands.md) · [Look up a setting or API](reference/README.md) · [Troubleshoot a failure](troubleshooting.md) · [Pause releases](operations.md#pause-and-recover)

## Choose who should hold the credential

You can run the console and broker independently. Neither needs an account on the other.

| Job | Requester needs | Who gets the value? |
| --- | --- | --- |
| [Call an HTTP API](proxy.md) | A console session and a protected route to the proxy | The proxy adds the credential on the upstream hop. The requester holds only a session token. |
| [Use HTTP APIs through MCP](mcp.md#use-an-http-api-without-proxy-settings) or [call hosted MCP tools](mcp.md) | A console session, a protected link and connection approval | Use `services`, `check` and `call` without client proxy settings, or invoke a hosted tool. Each call still goes through policy. |
| [Bind access to one process](process-runs.md) | A local Linux machine key and a Unix-socket client | The console holds the session credential. Only the direct child can open new proxy connections. |
| [Use one copied item](broker.md#request-an-item) | `aac`, the wrapper, a requester pairing token and the relay URL | The paired requester gets the item. The command receives the selected fields. |
| [Run with named secrets](broker.md#run-with-secrets) | `boopie`, an identity pairing token and the relay URL | The requester gets the approved values and sets them on the child process. |
| [Read one value](broker.md#read-one-value) | The same identity setup, an explicitly readable grant and fresh approval | The requester gets the exact bytes on stdout. Protect the entire output path. |

Prefer the proxy when possible. An environment variable can be read or
copied by the program that receives it. Neither a session nor a pairing
token is safe to publish. A **vault** here groups proxy services; it isn't
a password database. The broker holds no vault login.

## Start here

- **Operator:** [Build and try a loopback request](first-request.md), then
  [choose a deployment and login gate](install.md). Set up and test the
  [emergency pause and local resume](operations.md#pause-and-recover) before rollout. For the single-item
  broker with Compose, go straight to [self-hosting](self-hosting.md).
- **Approver:** [Check the prompt and choose the narrowest decision](approvals.md).
  [Check who can vote](approvals.md#who-can-vote), [review Activity](operations.md#review-activity),
  [close a window](approvals.md#stop-standing-access) or
  [revoke compromised access](operations.md#revoke-access) if something looks wrong.
- **Requester:** No token? Ask about [connect or a machine key](console.md#obtain-a-session-over-https).
  Given a session? [Inspect it and preview the call](proxy.md#inspect-your-access)
  or [request an approval window](proxy.md#request-an-approval-window).
  For machine jobs on Linux, [restrict a command to the proxy](proxy.md#restrict-a-command-to-the-proxy).
  Given a pairing token? Ask which kind: [item](broker.md#request-an-item)
  and [identity](broker.md#run-with-secrets) tokens look alike but aren't interchangeable.

## Feature index

| Area | Guides and references |
| --- | --- |
| Install and update | [Source, signed binaries and upgrades](install.md#install-the-binaries) · [Compose](self-hosting.md) · [systemd and Helm](install.md#run-the-services) · [Helm values](../deploy/helm/boopie/README.md#values) |
| Connections | [Sockets, files and environment](install.md#run-the-services) · [Basic auth, OIDC, private network identity](install.md#protect-the-pages) · [Relay](broker.md#pair-a-requester) · [Postgres sibling](self-hosting.md#postgres) |
| Decisions | [Notifications](install.md#send-notifications) · [Phone and admin pages](approvals.md) · [Windows vs remembered approvals](approvals.md#proxy-calls) · [Pairings and deny-list](broker.md#suspend-or-revoke-a-pairing) |
| Broker | [Item and wrapper](broker.md) · [Secret store](broker.md#connect-a-secret-store) · [Identity grants and bundles](broker.md#grant-named-secrets) · [Command environment and shell](broker.md#run-with-secrets) |
| Console | [Create and manage sessions](console.md#issue-a-session) · [Session templates](console.md#session-templates) · [Admin socket](console.md#operator-socket) · [Vaults, services and templates](console.md#describe-a-vault) · [Permissions, rules and rates](console.md#predict-the-decision) · [Offline tests](console.md#test-before-deploying) · [Reload and migration](console.md#change-a-running-policy) |
| Restrictions | [Vault approvers and two-person decisions](approvals.md#who-can-vote) · [Masked previews](approvals.md#what-the-preview-leaves-out) · [JSON and GraphQL rules](console.md#match-a-request-body) · [Store scopes](broker.md#bind-grants-to-projects) |
| Credentials | [Sources and placements](console.md#choose-a-credential) · [Per-request issuers](console.md#mint-a-credential-per-call) · [OAuth consent and renewal](oauth.md) · [Sealing and key rotation](operations.md#seal-credentials) · [Secret ages and rotation reminders](console.md#track-secret-rotation) |
| Requests | [Private profiles](proxy.md#select-a-client-profile) · [HTTPS interception](proxy.md#use-an-https-client) · [Agent discovery and checks](proxy.md#inspect-your-access) · [Forward proxy and reverse route](proxy.md#send-a-call) · [Response scrubbing](proxy.md#what-comes-back) · [HTTP failures](proxy.md#diagnose-a-failure) |
| Detection and response | [Activity filters](operations.md#review-activity) · [Unusual activity alerts](operations.md#watch-for-unusual-activity) · [Canaries](operations.md#set-a-canary) · [Kill switch and recovery](operations.md#pause-and-recover) · [Revocation](operations.md#revoke-access) |
| Operations | [Health and troubleshooting](operations.md) · [Metrics](operations.md#scrape-metrics) · [Verify and ship audit logs](operations.md#verify-and-ship-audit-logs) · [Backup and recovery](operations.md#back-up-and-restore) |
| Command setup | [Run-scoped sessions](reference/run.md#a-session-for-one-command) · [Agent configuration](reference/attach.md) · [Git and gh](reference/git.md) · [SSH agent and git signing](reference/ssh.md) |
| Approval safeguards | [Passkeys](reference/passkeys.md) · [Scheduling](reference/scheduling.md) · [Emergency codes](reference/emergency.md) · [Device revocation](broker.md#suspend-or-revoke-a-pairing) |
| Operator controls | [Read-only stores](reference/readers.md) · [Secret changes](reference/writer.md) · [Model API budgets](reference/spend.md) |
| Automation | [CLI and flags](commands.md) · [Shell completions](commands.md#shell-completions) · [Python and TypeScript page clients](clients.md) · [Trust example](../examples/trust.json) · [Policy cases](../examples/policy-tests.json) |

## For contributors

[Build, regenerate and test](reference/building.md) · [Maintain and check the handbook](maintaining.md) · [Publish a release](releasing.md)
