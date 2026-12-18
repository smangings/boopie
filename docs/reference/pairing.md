# Pair and request an item

[Handbook](../README.md) · [Reference](README.md) · [Use the broker](../broker.md)

## Pairing

There is no pairing step on the broker. For each requester, make 32 random
bytes as its PSK, put every PSK into the broker's `psks.json`, and give the
requester its token, `<psk hex>_<broker fingerprint>`. The fingerprint comes
from [`aac-broker init-identity`](#aac-broker-init-identity). Deliver each token to its own
host only, for example with sops or agenix encrypted to that host's key.
Rotating a PSK is the real revoke.

## Requesting

```text
aac-broker-run --id "<item id>::<reason>" --env VAR=password -- <command>
```

- The reason is required and shown on the page.
- `aac-broker-run` runs `aac run` with its own `HOME` (`~/.aac-broker`) and
  `AAC_TOKEN` taken from the pairing token, so every run does a fresh PSK
  handshake.
- It then starts the command with `AAC_TOKEN` removed and your real `HOME`.
- It refuses `--timeout` under 100, `--token` and `--session`.

| Variable | |
|---|---|
| `AAC_BROKER_PROXY_URL` | The broker's relay, `wss://`. Required unless `--proxy-url` is given. |
| `AAC_BROKER_HOME` | HOME for `aac` (default `~/.aac-broker`) |
| `AAC_BROKER_TOKEN_FILE` | The pairing token, mode 600 or stricter (default `$AAC_BROKER_HOME/pair-token`) |
| `AAC_BIN` | The `aac` binary (default: `aac` on `PATH`) |

On a workstation, a small wrapper on your `PATH` can set
`AAC_BROKER_PROXY_URL` and exec this checkout's `scripts/aac-broker-run`. A
server can do the same with its own defaults.

## `aac-broker init-identity`

Makes a new identity offline (no relay, no files written):

- **stdout:** the key, in the [`identity` format](broker.md#identity), then a newline.
- **stderr:** only the broker fingerprint, 64 lowercase hex characters, then a
  newline. This is the fingerprint that goes after `_` in every PSK token, and
  the one `aac connections list` shows for the broker.
- Exit 0 on success; exit 2 if stdout is a terminal (it won't print a private
  key to a screen).

Choose **one** method. Use a trusted checkout and fresh output files.
Never replace a live key: changing identity requires re-pairing everyone.
Build first so Cargo's own output doesn't mix into stderr:

```sh
(
  set -eC
  cargo build --release --locked --quiet
  umask 077
  target/release/aac-broker init-identity > key.hex 2> fingerprint
)
```

Or, from the image:

```sh
(
  set -eC
  umask 077
  docker run --rm --log-driver none -i aac-broker init-identity > key.hex 2> fingerprint
)
```

`--log-driver none` keeps stdout out of Docker's log. The key is only the
redirected file.
