# boopie

Approve [Bitwarden Agent Access](https://github.com/bitwarden/agent-access)
requests from your phone.

`aac run` normally needs a keypress in an `aac listen` window on one machine.
boopie adds a second listener, **aac-broker**, that runs on a server: it holds a
copy of **one** vault item and releases it to a paired `aac run` only after
someone approves the request on a web page behind your login gate. Each request
is pushed to [ntfy](https://ntfy.sh) with a link to that page. An optional
self-hosted relay keeps the route off Bitwarden's public relay.

It does not replace `aac listen`; it adds a remote route next to it.

| Part | What | Where |
|---|---|---|
| `aac-broker` | The listener and its approval page (Rust, on `ap-client` 0.11.0) | `pkgs/aac-broker/`, `nixosModules.broker` |
| `ap-proxy` | Bitwarden's relay, built from `agent-access` v0.11.0 | `pkgs/ap-proxy/`, `nixosModules.relay` |
| `aac` | Bitwarden's CLI, same source | `pkgs/aac/`, `nixosModules.requester` |
| `aac-broker-run` | Wrapper: `aac run` against the broker with a pairing token | `scripts/`, `nixosModules.requester` |
| `aac-pairings` | Makes the identity, PSKs and tokens as sops files in your config repo | `scripts/` |

The crate's own README (`pkgs/aac-broker/README.md`) documents its inputs,
request handling, page routes, pushes and audit log in detail.

## Security model

What it is built to prevent:

- **Only your login session can approve.** The page is served on a unix socket
  only root, the reverse proxy's group and the broker can open; the broker opens
  no TCP port, so no other local user can reach the page around the login gate.
  The proxy injects `X-Approver-Email` from the session. Every state change is a
  POST with an exact `Origin` match, `Sec-Fetch-Site: same-origin` and a
  single-use CSRF token bound to the request and the approver; the page can't be
  framed and isn't cached.
- **A late tap releases nothing.** A request expires 100 s after it arrives
  (below `aac run`'s 120 s timeout), atomically with any tap, so an approval
  after the requester gave up is a no-op.
- **No secret at rest outside its credential files.** The item, the ntfy token,
  the identity key and the PSKs reach the service through systemd
  `LoadCredential`; none is in the Nix store, the journal, the audit log or a
  push. The scripts never print a PSK, token or key.
- **One item only.** `items.json` holds exactly one item; any other ID, a search,
  a request without a reason, a replayed request ID or a deny-listed requester is
  denied at once, pushed and logged.
- **The relay is not trusted with identity.** Every session needs a PSK
  handshake (no cached sessions), a requester's name comes from the PSK it
  proved, and a fingerprint that turns up under another PSK name is denied and
  its approval windows closed.
- **Your existing `aac listen` keeps working.** `aac-broker-run` gives `aac` its
  own `HOME`, so plain `aac run` still reaches your usual listener.

Out of scope: root on the broker host (it can read everything), and backups of
that host (they hold the credential copy; rotate the item to retire them).
Keep the page and the relay off the public internet: reach them over a LAN or a
VPN such as Tailscale.

## NixOS modules

```nix
# flake.nix
inputs.boopie = {
  url = "github:smangings/boopie";
  inputs.nixpkgs.follows = "nixpkgs";
};
```

Each module does nothing until `enable` is set. Values below are examples.

### `nixosModules.broker` (`services.boopie.broker`)

Runs `aac-broker.socket` and `aac-broker.service`.

| Option | Default | |
|---|---|---|
| `origin` | required | Page origin, e.g. `https://aac.example.com` (lowercase, no path) |
| `ntfy.url` | required | ntfy server, e.g. `https://ntfy.example.com` |
| `ntfy.topic` | required | e.g. `approvals` |
| `relayUrl` | `null` (Bitwarden's public relay) | e.g. `wss://aac-relay.example.com` |
| `socket.path` | `/run/aac-broker/web.sock` | |
| `socket.group` | required | The reverse proxy's group, e.g. `caddy` |
| `user`, `group` | `aac-broker` | Created by the module |
| `secretsDir` | `/var/lib/aac-broker-secrets` | Root 0700, for the hand-made files |
| `itemsFile`, `ntfyTokenFile` | `<secretsDir>/items.json`, `<secretsDir>/ntfy_token` | |
| `identityFile`, `psksFile` | required | Decrypted paths, e.g. from sops-nix |
| `stateDirectory` | `aac-broker` | Audit log, replay set, deny-list, pairings |
| `after`, `wants` | `[ ]` | Extra ordering, e.g. `aac-relay.service`, your proxy |

The service is skipped (not failed) until all four credential files exist.
Declaring the identity and PSK secrets, and restarting `aac-broker.service` when
they change, is up to your configuration (with sops-nix: `restartUnits`).

Your reverse proxy serves `socket.path` at `origin`, behind a login gate that
injects `X-Approver-Email` and strips client copies. `/healthz` may be left
open for monitoring; it says only whether the relay is connected.

### `nixosModules.relay` (`services.boopie.relay`)

Runs `aac-relay.service` (`ap-proxy`, `DynamicUser`, `MemoryMax`, no swap,
`Restart=always`). It has no TLS, so put it behind your proxy as `wss://`.

| Option | Default |
|---|---|
| `listenAddress` | `127.0.0.1` |
| `port` | `878` (under 1024 on purpose: only the service, which holds `CAP_NET_BIND_SERVICE`, can bind it) |
| `memoryMax` | `128M` |

### `nixosModules.requester` (`services.boopie.requester`)

Installs `aac` and `aac-broker-run` for root, with the host's settings as
defaults (a caller's own environment still wins).

| Option | Default | |
|---|---|---|
| `relayUrl` | required | The broker's relay, `wss://` |
| `tokenFile` | required | The host's pairing token, e.g. `/run/secrets/aac-pair-token` (0400) |
| `home` | `/var/lib/aac-broker-client` | HOME for `aac`, created root 0700 |

### Example

```nix
{ inputs, ... }:
{
  imports = [ inputs.boopie.nixosModules.broker inputs.boopie.nixosModules.relay ];

  services.boopie.relay.enable = true;
  services.boopie.broker = {
    enable = true;
    origin = "https://aac.example.com";
    ntfy = { url = "https://ntfy.example.com"; topic = "approvals"; };
    relayUrl = "wss://aac-relay.example.com";
    socket.group = "caddy";
    identityFile = "/run/secrets/aac-broker-identity";
    psksFile = "/run/secrets/aac-broker-psks";
    after = [ "aac-relay.service" "caddy.service" ];
    wants = [ "aac-relay.service" ];
  };
}
```

## Pairing

There is no pairing step on the broker. `scripts/aac-pairings` makes every
pairing file at once, into **your** configuration repo (not this one), encrypted
with [sops](https://github.com/getsops/sops) to each host's SSH host key:

```sh
scripts/aac-pairings --repo ~/path/to/nixos-config   # or AAC_PAIRINGS_REPO=...
```

It reads `<repo>/secrets/aac/hosts.txt`, one requester per line:

```
laptop                      # this machine: token in ~/.aac-broker/pair-token
web1 ssh-ed25519 AAAA...    # a host, by its SSH host key
```

and writes, under `<repo>/secrets/aac/`:

| File | Holds | Encrypted to |
|---|---|---|
| `broker-identity.yaml` | `identity`, the broker's key (first run only) | the broker host |
| `broker.yaml` | `psks`, JSON name to PSK (every run) | the broker host |
| `<host>.yaml` | `token`, that host's pairing token | that host |
| `broker-fingerprint` | the broker's public fingerprint (first run only) | plain |

`<repo>/.sops.yaml` needs a rule for each of those paths with exactly that one
recipient (`ssh-to-age` of the host key); the script checks this before writing
anything. It needs `sops`, `ssh-to-age` and, on the first run, `cargo` (it
builds `aac-broker init-identity` from this checkout). Every run rotates every
PSK; to revoke a requester, delete its line and run it again. Then commit and
deploy the broker host and every requester.

The broker's other two inputs are made by hand on the broker host, root 600:
`items.json` (the one item, see the crate README) and `ntfy_token`.

## Requesting

```sh
aac-broker-run --id "<item id>::<reason>" --env VAR=password -- <command>
```

The reason is required and shown on the page. `aac-broker-run` runs `aac run`
with its own `HOME` (`~/.aac-broker`) and `AAC_TOKEN` from the pairing token
(a fresh PSK handshake every run), then starts the command with `AAC_TOKEN`
removed and your real `HOME`. It refuses `--timeout` under 100 and `--token` /
`--session`.

The relay is required: `AAC_BROKER_PROXY_URL=wss://…` or `--proxy-url`. On a
workstation, link `scripts/aac-broker-run` from this checkout onto your `PATH`
and set `AAC_BROKER_PROXY_URL` in your shell; NixOS requesters get both from
the module.

## Build and test

```sh
cd pkgs/aac-broker
cargo test
cargo clippy -- -D warnings
```

With Nix (x86_64-linux): `nix build .#aac-broker` (its check phase runs the same
tests, offline), `.#ap-proxy`, `.#aac`, `.#aac-broker-run`.
