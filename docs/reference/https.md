# Opt-in HTTPS interception

[Handbook](../README.md) · [Reference](README.md) · [Use the proxy](../proxy.md)

Off by default. For tools that use an HTTPS URL and support an HTTP proxy:

1. Set `"intercept_https": true` at the top level of the console trust JSON,
   alongside `vaults`, and restart the console. Changing this switch on reload
   is refused. The first enabled start creates `proxy-ca.key` (private PKCS#8
   DER) and `proxy-ca.pem` (public certificate) in the console's private
   `STATE_DIRECTORY`, both mode 0600. Missing half a pair, mismatched keys
   and unsafe files stop startup. `boopie state export` includes neither.
2. Copy **only `proxy-ca.pem`** to the client over an authenticated channel.
   Protect the copy against replacement. Do not give the agent access to the
   console state directory, install this CA system-wide, or add it to the
   console's upstream trust store.
3. Set `BOOPIE_PROXY_CA_FILE` to the absolute path of that public PEM bundle
   (at most 2 MiB). For example:

   ```sh
   BOOPIE_PROXY_URL=http://127.0.0.1:10255 \
   BOOPIE_SESSION_FILE=/run/boopie/session \
   BOOPIE_PROXY_CA_FILE=/run/boopie/proxy-ca.pem \
     boopie exec --no-inherit-env -- curl -q --http1.1 -fsS https://api.example.com/v1/items
   ```

`run` and `exec` set `HTTPS_PROXY` and `https_proxy` to an authenticated
loopback adapter that exits with the command. Ordinary clients send Basic
proxy auth from the URL. The password is random per command, **not** the
session token. Keep the URL private. Only the loopback adapter accepts
HTTP/1.0 `CONNECT` without `Host` (as sent by older Python clients). If
present, `Host` must match; HTTP/1.1 always requires it. Malformed requests
get 400 and missing or invalid credentials get 407. The adapter connects
only to `BOOPIE_PROXY_URL`, sending a fresh HTTP/1.1 `CONNECT` with a matching
`Host` and `Proxy-Authorization: Bearer <session>`. Only commands reusing a
session have `BOOPIE_SESSION` for the existing HTTP flow. **Protect the console hop**:
the bearer travels before TLS starts.

A secrets-only `run` with neither proxy nor session ignores
`BOOPIE_PROXY_CA_FILE` and leaves environment inheritance unchanged. With a
proxy and session, a configured but unreadable or invalid bundle prevents
the command from starting; there is no direct fallback.

With interception enabled, both commands remove `NO_PROXY` and `no_proxy`
and set `SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` and `CURL_CA_BUNDLE` to the
bundle, even with `--no-inherit-env`. Some tools replace their default roots;
others add to them. Clients that ignore these variables or pin certificates
may not work. These settings are not network isolation.

The console accepts only a bodyless HTTP/1.1 `CONNECT <dns-name>:443` with
matching `Host` and one Bearer proxy header. The live session must include an
unambiguous HTTPS service in its vault (host with or without `:443`). No IP
literals, other ports or passthrough. The TLS handshake has 10 seconds; SNI
and the single inner `Host` must match. boopie reads one HTTP/1.1 request
with an origin-form path. It rejects session overrides, nested CONNECT and
proxy routes. Normal path checks, rules, limits, approvals, credential
injection and response scrubbing apply. A trust reload before evaluation or
while awaiting approval requires a new connection. boopie makes a separate,
certificate-verified TLS connection to the configured upstream.

**CA compromise.** The proxy caches up to 64 single-host, one-day leaf
certificates and their keys in memory only. The installation CA is not
name-constrained: the service list changes on reload, embedding it would
expose other vaults' hosts, and clients differ in how they enforce constraints
on trust anchors. Exact host checks protect the running proxy, not a stolen
key. With the CA key and a position on the network, an attacker could
impersonate **any site** to a client trusting that CA. To rotate, remove
trust in the old CA from clients, stop the console, remove both CA files,
restart and distribute the new public certificate. After a compromise,
revoke exposed sessions and rotate affected credentials too.
