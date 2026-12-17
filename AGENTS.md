# Working on boopie

boopie is a public, self-hostable product. These rules apply to every contributor,
human or agent.

## Keep deployment details out

Code, docs, examples, commit messages, branch names, pull request titles, descriptions,
and comments are all public. None of them may describe a particular deployment.

- No real hostnames, domains, IP addresses, machine names, user names, or people's names.
  Say "the approver" or "the operator".
- No ticket or issue keys from an outside tracker, and no names of internal tools used to
  run a deployment.
- No secret-store project or item IDs, account names, topic names, or tokens, even fake-looking
  ones copied from a real setup.
- Examples use `example.com`, `approvals`, and obvious placeholders such as
  `5f0c7a2e-3b1d-4e8a-9c6f-0d2b4a8e1c37`.

How a given site wires boopie up (its hosts, notifier, login gate, secret store, and policy)
belongs in that site's own configuration, not here.

## Providers are pluggable

boopie depends on roles, not products. Each role must be able to take another
implementation.

| Role | What it does | Example implementation |
|---|---|---|
| Notifier | Delivers an approval prompt with a link | ntfy, a Slack incoming webhook |
| Audit sink | Receives a copy of each audit line | A syslog or OpenTelemetry collector |
| Login gate | Authenticates the approver and sets the approver header | Caddy with basic auth, OIDC forward-auth or Tailscale Serve identity headers |
| Secret store | Holds secrets that boopie fetches on demand | Bitwarden Secrets Manager |
| Relay | Carries requester traffic to the broker | The Agent Access relay |

New code goes behind the role it serves and is named after the role. Docs name a product
only as an example of that role. A change that ties boopie to one provider needs a reason in
the pull request.

## Before opening a pull request

Read your diff, title, and description once more for anything in "Keep deployment details out".
