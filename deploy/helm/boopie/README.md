# boopie Helm chart

Runs the approval broker (`aac-broker`) and, optionally, the management
console (`boopie`) from the release image. The repository README explains
both; this file is the chart's values.

```sh
helm install boopie deploy/helm/boopie -f my-values.yaml
```

## What it creates

| Resource | For |
|---|---|
| Deployment `<release>-broker` | One pod: `prepare` (init), `broker`, and `login-gate` |
| Deployment `<release>-console` | When `console.enabled`: `prepare`, `console`, and `login-gate` |
| Service `<release>-broker`, `<release>-console` | Port 80 to the login gate |
| Service `<release>-proxy` | The console's proxy, `console.proxy.port`, plain TCP |
| PersistentVolumeClaim per component | State and the audit log. Kept by `helm uninstall` |
| ConfigMap `<release>-login-gate` | The gate's configuration |
| ConfigMap `<release>-console-trust` | `console.trust` as `trust.json` |
| Ingress per component | When `ingress.enabled`. The host is the origin's |
| NetworkPolicy per component | When `networkPolicy.enabled` |
| ServiceAccount | No API access and no token mounted |

One replica each, with the `Recreate` strategy: the broker holds the relay
connection, the console holds sessions and approvals, and each keeps its
state on one volume.

## Secrets you create

The chart takes no secret value and renders no Secret.

| Secret | Keys |
|---|---|
| `broker.credentialsSecret` | `items.json`, `ntfy_token`, `identity`, `psks.json`; optionally `identity_psks.json` and `bws_token`. The shapes are under *Credential files* in the README |
| `console.credentialsSecret` | Each `value_file` the trust model names, plus `ntfy_token` with ntfy and `bws_token` when a service names a `secret` |
| `loginGate.envSecret` | Environment for the gate. The default gate reads `AAC_APPROVER_EMAIL` and `AAC_APPROVER_HASH` (a bcrypt hash, `caddy hash-password`) |

```sh
kubectl create secret generic boopie-broker-credentials \
  --from-file=items.json --from-file=ntfy_token --from-file=identity --from-file=psks.json
kubectl create secret generic boopie-approver \
  --from-literal=AAC_APPROVER_EMAIL=approver@example.com \
  --from-file=AAC_APPROVER_HASH=approver.hash
```

A Secret volume holds each key as a symlink, readable by the pod's group.
Both binaries refuse that, so the `prepare` container copies every key to a
memory volume (`emptyDir`, `medium: Memory`) as a regular file, mode 0400,
owned by uid 65532. Nothing is written to the node's disk, and the copy is
gone with the pod.

Sealed credential files (`<name>.sealed`, see *Sealed credential files* in
the README) are copied the same way. A `seal_key` in the same Secret opens
them all, so it protects nothing against someone who can read that Secret.

## Values

| Value | Default | |
|---|---|---|
| `image.repository` | `ghcr.io/smangings/boopie` | |
| `image.tag` | the chart's `appVersion` | |
| `image.digest` | | `sha256:...`; when set, the image is pulled by digest |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `broker.enabled` | `true` | |
| `broker.origin` | | Required. `https://` plus a lowercase host and optional `:port`, no path |
| `broker.ntfy.url`, `broker.ntfy.topic` | | Required |
| `broker.relayUrl` | | `wss://`. Unset uses the default relay |
| `broker.credentialsSecret` | | Required |
| `broker.extraEnv` | `[]` | More variables, such as `BOOPIE_IDENTITIES_FILE` or `BOOPIE_BWS_PROJECT` |
| `broker.persistence.existingClaim`, `.storageClass`, `.size` | `1Gi` | |
| `broker.resources` | `{}` | |
| `console.enabled` | `false` | |
| `console.origin` | | Required when enabled |
| `console.trust` | `{}` | The trust model as YAML, stored as `trust.json` |
| `console.existingTrustConfigMap` | | Or a ConfigMap with a `trust.json` key. Not both |
| `console.credentialsSecret` | | Optional when the trust model names no file |
| `console.ntfy.url`, `console.ntfy.topic` | | Both, or neither |
| `console.extraEnv` | `[]` | For example `BOOPIE_BWS_PROJECT` |
| `console.proxy.port` | `10255` | |
| `console.proxy.bind` | `$(POD_IP):<port>` | Set `[$(POD_IP)]:<port>` on an IPv6 pod network |
| `console.persistence.*`, `console.resources` | | As for the broker |
| `loginGate.image` | `caddy:2.11.9@sha256:...` | |
| `loginGate.args` | `caddy run --config /etc/login-gate/config --adapter caddyfile` | |
| `loginGate.port` | `8080` | |
| `loginGate.envSecret` | | Required |
| `loginGate.config` | the default below | The gate's configuration file, at `/etc/login-gate/config` |
| `loginGate.resources` | `{}` | |
| `ingress.enabled`, `.className`, `.annotations` | `false` | |
| `ingress.brokerTlsSecret`, `ingress.consoleTlsSecret` | | TLS certificates for each host |
| `networkPolicy.enabled` | `false` | |
| `networkPolicy.gateFrom` | `[]` | Peers that may reach the login gates, such as the ingress controller's namespace. Empty lets nothing in |
| `networkPolicy.proxyFrom` | `[]` | Peers that may reach the console's proxy, such as the agents' pods. Empty lets nothing in |
| `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | | |
| `nameOverride`, `fullnameOverride` | | |

`helm template` stops with a message naming the value when a required one is
missing or malformed.

## The login gate

The gate is a role: it authenticates the approver and sets
`X-Approver-Email` from that login, replacing any copy a client sends. The
default is Caddy with basic auth, the same as `deploy/Caddyfile`, listening
on plain HTTP behind the ingress's TLS, with its admin API off because every
container in a pod shares `localhost`. `/healthz` stays open for the probes;
it only says whether the relay is connected (broker) or the proxy is up
(console).

To use another implementation, set `loginGate.image`, `loginGate.args`, and
`loginGate.config`. The gate container gets `LOGIN_GATE_SOCKET` (the unix
socket of the component it fronts) and `LOGIN_GATE_PORT`, and must listen on
that port. Never set the header to a constant: anyone who reaches the port
could then approve.

## Security notes

- Every container runs as non-root (the components as uid 65532, the gate as
  65533), with a read-only root filesystem, no capabilities, no privilege
  escalation, and the runtime's default seccomp profile.
- The gate reaches the socket through the pod's `fsGroup`, 65532. The socket
  is mode 0660.
- The proxy is plain TCP. Keep it inside the cluster and set
  `networkPolicy.proxyFrom`.
- The image does not include `bws`. A trust model or identities that use the
  secret store need an image that adds it, with `BOOPIE_BWS_BIN` set.
