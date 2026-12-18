# Service templates

[Handbook](../README.md) · [Reference](README.md) · [Configure the console](../console.md)

A service can name a built-in `template` for a common API instead of writing
out its host, scheme, credential placement, and tools. The trust file still
names the credential source (`value_file`, `secret`, `oauth`, or `mint`) and the
`permission`. A template never supplies either.

Example `services` array:

```json
[
  {"name": "code", "template": "github", "credential": {"secret": "EXAMPLE_CODE_TOKEN"}, "permission": "approval"},
  {"name": "example-git", "template": "gitlab", "host": "git.example.com", "credential": {"secret": "EXAMPLE_GIT_TOKEN"}, "permission": "approval"}
]
```

A field the service sets wins over the template:

| The service sets | Result |
|---|---|
| `host`, `scheme` | Used instead of the template's, but the template's default host requires `https` on every port |
| Any placement field in `credential`: `placement`, `header`, `prefix`, `param`, `template`, or `user` | The whole placement is the service's, and none of it comes from the template. A `prefix` alone is missing its `header` and stops startup |
| `tools` | Replaces the template's list. `[]` means no tools, so the service `permission` decides every call |
| `rules` | Applied as usual. Templates have no rules |

The service `permission` is the most any **inherited** tool allows. With
`always`, the tools keep the permissions in the table below. With `approval`,
even reads need approval. With `never`, inherited tools deny by default. A
matching `allow` rule can override this or open a path with no matching tool.
Explicit `tools` keep their own permissions. Rules and session grants still
apply as described in [Trust model](policy.md).

Templates can change on upgrade. To keep a policy fixed across upgrades,
write the service out in full instead of using a template.

| `template` | Host | The upstream request gets | Tools |
|---|---|---|---|
| `anthropic` | `api.anthropic.com` | `x-api-key: value` | always: `models` (GET, HEAD `/v1/models*`), `messages` (POST `/v1/messages`), `count-tokens` (POST `/v1/messages/count_tokens`). approval: `batches` (GET, POST, DELETE `/v1/messages/batches*`) |
| `github` | `api.github.com` | `authorization: Bearer value` | always: `read` (GET, HEAD `*`). approval: `write` (POST, PUT, PATCH, DELETE `*`), which includes GraphQL queries |
| `gitlab` | `gitlab.com` | `private-token: value` | always: `read` (GET, HEAD `/api/v4/*`). approval: `write` (POST, PUT, PATCH, DELETE `/api/v4/*`), `graphql` (POST `/api/graphql`) |
| `home-assistant` | None: set `host` | `authorization: Bearer value`, a long-lived access token | always: `read` (GET `/api/*`). approval: `write` (POST, DELETE `/api/*`) |
| `openai` | `api.openai.com` | `authorization: Bearer value` | always: `models` (GET, HEAD `/v1/models*`), `responses` (POST `/v1/responses`), `chat` (POST `/v1/chat/completions`), `embeddings` (POST `/v1/embeddings`) |
| `proxmox` | None: set `host` | `authorization: PVEAPIToken=value`, where the value is `<user>@<realm>!<token id>=<secret>` | always: `read` (GET `/api2/json/*`). approval: `write` (POST, PUT, DELETE `/api2/json/*`) |
| `telegram` | `api.telegram.org` | `path_template` `/bot{value}` | always: `read` (GET, POST `/get*`). approval: `send` (POST `/send*`) |

All templates default to `https`. Setting `"scheme": "http"` for a template's
public host stops startup, even if you set that host explicitly. You can use
plain HTTP for a different host or a self-hosted API, but it sends the
credential unencrypted. Put any nonstandard port in `host` (`app.example.com:8443`).

A `template` that is not one of these names stops startup. The error lists
the known names and does not repeat the value. The templates are JSON files
in `src/console/config/templates/`, built into the binary. Each one is shaped
like a service in the trust file, without `name`, `permission`, `rules`, or a
credential source. The agent routes and `boopie services` do not say whether
a service came from a template.
