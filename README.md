# Boopie

Boopie is a self-hosted approval service for agents and the people who
supervise them. Use either component or both:

- **`boopie`** runs a console and policy-checking proxy. Give a requester a
  limited session; the proxy adds credentials when it calls a trusted API.
  It can also [host MCP tools](docs/mcp.md) with an approval for each connection.
- **`aac-broker`** handles remote approvals for one copied item with
  [Agent Access](https://github.com/bitwarden/agent-access). It can also
  release named secrets to paired requesters. Unlike a proxy call, this
  gives the requester the values.

## Try it

From a trusted checkout with Rust 1.94.1+ and the [build dependencies](docs/install.md#install-the-binaries):

```sh
cargo build --locked --release --bins
export PATH="$PWD/target/release:$PATH"
boopie --version
```

[Approve your first request](docs/first-request.md) on loopback with dummy
data. For signed releases, containers, Helm or systemd, start with
[installation and upgrades](docs/install.md).

## Before granting access

Keep page sockets private to an authenticated login gate. Protect the plain
HTTP proxy hop with loopback or an encrypted private route. Keep operator
access, pairing tokens and session files away from untrusted processes.
A masked preview or digest **does not prove what a command will do**.
Verify the work independently or deny the request.

[Handbook](docs/README.md) · [Reference](docs/reference/README.md) · [Emergency pause](docs/operations.md#pause-and-recover) · [MIT license](LICENSE)
