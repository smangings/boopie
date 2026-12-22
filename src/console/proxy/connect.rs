//! CONNECT only selects the service. The decrypted request still has to
//! authorize through dispatch, including after any wait for approval.

use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio_rustls::LazyConfigAcceptor;

use super::{
    Authority, Client, Console, Decision, HEADER_DEADLINE, MAX_HEAD, MAX_HEADERS, Via,
    canonical_host, header_end, session_token, write_stop, write_text,
};
use crate::console::{Stop, TrustConfig, deny_stop, lock};
use crate::util::unix_now;

pub(super) struct Binding {
    pub host: String,
    pub token: String,
    pub config: Arc<TrustConfig>,
}

struct Refusal {
    stop: Stop,
    // Only authenticated session metadata, never a caller-chosen authority.
    session: Option<(String, String)>,
}

impl Binding {
    fn select(
        console: &Console,
        name: &str,
        token: &str,
        process_bound: bool,
    ) -> Result<Self, Refusal> {
        let inner = lock(&console.inner);
        let session = inner
            .sessions
            .find_proxy(token, process_bound)
            .ok_or_else(|| Refusal {
                stop: Stop {
                    status: 407,
                    message: "session refused".into(),
                    retry_after: None,
                    decision: Decision::Unauthenticated,
                },
                session: None,
            })?;
        let denied = || Refusal {
            stop: deny_stop(403, "HTTPS service unavailable".into()),
            session: Some((session.id.clone(), session.vault.clone())),
        };
        if !session.is_open(unix_now()) {
            return Err(denied());
        }
        let vault = inner.config.vault(&session.vault).ok_or_else(denied)?;
        let mut matches = vault.services.iter().filter(|s| dns_name(&s.host) == name);
        let service = matches.next().ok_or_else(denied)?;
        if matches.next().is_some()
            || service.mcp_path.is_some()
            || service.scheme != "https"
            || !session.services.contains(&service.name)
        {
            return Err(denied());
        }
        Ok(Self {
            host: service.host.clone(),
            token: token.to_owned(),
            config: Arc::clone(&inner.config),
        })
    }

    pub(super) fn check_headers(&self, headers: &[(String, String)]) -> Result<(), &'static str> {
        let mut host = None;
        for (name, value) in headers {
            if super::reject_token_in_url(value, &self.token).is_err() {
                return Err("session token in a service header");
            }
            match name.as_str() {
                "host" if host.is_none() => host = Some(dns_name(value)),
                "host" | "proxy-authorization" | "x-boopie-session" | "upgrade" => {
                    return Err("unexpected service header");
                }
                _ => {}
            }
        }
        if !host.is_some_and(|h| h.eq_ignore_ascii_case(dns_name(&self.host))) {
            return Err("Host does not match CONNECT");
        }
        Ok(())
    }
}

fn dns_name(host: &str) -> &str {
    host.strip_suffix(":443").unwrap_or(host)
}

/// Share the exact CONNECT boundary with child URL rewrites: require a
/// canonical DNS name for SNI, with no port, IP literal or URL-parser alias.
pub(crate) fn valid_connect_name(name: &str) -> bool {
    !name.contains(':')
        && canonical_host(name).is_ok()
        && reqwest::Url::parse(&format!("https://{name}/"))
            .is_ok_and(|url| url.domain() == Some(name))
}

enum Hop {
    Adapter,
    Console,
}

/// Only the loopback adapter accepts legacy HTTP/1.0 CONNECT without Host.
/// It rebuilds the request from the validated target, never from Host.
fn parse_connect(bytes: &[u8], hop: Hop) -> Result<(String, Option<&str>), &'static str> {
    const BAD: &str = "expected a bodyless CONNECT host:443 with matching Host";
    if bytes.len() > MAX_HEAD || header_end(bytes) != Some(bytes.len()) {
        return Err(BAD);
    }
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut fields);
    if req.parse(bytes) != Ok(httparse::Status::Complete(bytes.len()))
        || req.method != Some("CONNECT")
    {
        return Err(BAD);
    }
    let host_required = match (hop, req.version) {
        (Hop::Adapter, Some(0)) => false,
        (_, Some(1)) => true,
        _ => return Err(BAD),
    };
    let name = req
        .path
        .and_then(|s| s.strip_suffix(":443"))
        .ok_or(BAD)?
        .to_ascii_lowercase();
    if !valid_connect_name(&name) {
        return Err(BAD);
    }
    let mut auth = None;
    let mut host = None;
    for field in req.headers.iter() {
        let value = std::str::from_utf8(field.value).map_err(|_| BAD)?;
        match field.name.to_ascii_lowercase().as_str() {
            "host" if host.is_none() => host = Some(dns_name(value)),
            "proxy-authorization" if auth.is_none() => auth = Some(value),
            "host"
            | "proxy-authorization"
            | "authorization"
            | "x-boopie-session"
            | "transfer-encoding"
            | "content-length"
            | "expect"
            | "upgrade" => return Err(BAD),
            _ => {}
        }
    }
    match host {
        Some(h) if !h.eq_ignore_ascii_case(&name) => Err(BAD),
        None if host_required => Err(BAD),
        _ => Ok((name, auth)),
    }
}

pub(crate) enum AdapterError {
    Malformed,
    Unauthenticated,
}

pub(crate) enum AdapterRequest {
    Connect(String),
    Http { head: String, body: Vec<u8> },
}

pub(crate) async fn adapter_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    expected: Option<&[u8]>,
    http: bool,
    https: bool,
) -> Result<AdapterRequest, AdapterError> {
    use AdapterError::{Malformed, Unauthenticated};
    let mut bytes = super::read_headers(stream).await.map_err(|_| Malformed)?;
    // A Unix peer has already authenticated at accept. Reject, never
    // substitute, additional client credentials on that transport.
    let authenticated = |value: Option<&[u8]>| match (expected, value) {
        (None, None) => true,
        (Some(expected), Some(value)) => crate::util::ct_eq(value, expected),
        _ => false,
    };
    if https && bytes.starts_with(b"CONNECT ") {
        let (name, auth) = parse_connect(&bytes, Hop::Adapter).map_err(|_| Malformed)?;
        if !authenticated(auth.map(str::as_bytes)) {
            return Err(Unauthenticated);
        }
        return Ok(AdapterRequest::Connect(name));
    }
    if !http {
        return Err(Malformed);
    }

    // Never replace a header in raw client bytes: rebuild one absolute-form
    // service request. In particular, origin-form console routes cannot pass.
    let end = header_end(&bytes).ok_or(Malformed)?;
    let got = bytes.split_off(end);
    let mut fields = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut fields);
    if req.parse(&bytes) != Ok(httparse::Status::Complete(end)) {
        return Err(Malformed);
    }
    let method = req
        .method
        .filter(|m| super::proxy_method(m))
        .ok_or(Malformed)?;
    let target = req.path.ok_or(Malformed)?;
    let (host, path, _) = super::parse_target(target).map_err(|_| Malformed)?;
    if path.starts_with(super::ROUTE_PREFIX)
        || path.starts_with(super::REVERSE_PREFIX)
        || path == "/metrics"
    {
        return Err(Malformed);
    }
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    let mut auth = None;
    let mut saw_host = false;
    let mut length = None;
    for field in req.headers.iter() {
        let name = field.name.to_ascii_lowercase();
        let value = std::str::from_utf8(field.value).map_err(|_| Malformed)?;
        if !super::safe_token(value) {
            return Err(Malformed);
        }
        match name.as_str() {
            "host"
                if !saw_host
                    && canonical_host(&value.to_ascii_lowercase()).as_ref() == Ok(&host) =>
            {
                saw_host = true
            }
            "proxy-authorization" if auth.is_none() => auth = Some(field.value),
            "content-length" if length.is_none() && value.bytes().all(|b| b.is_ascii_digit()) => {
                let n = value.parse::<usize>().map_err(|_| Malformed)?;
                if n > super::MAX_BODY {
                    return Err(Malformed);
                }
                length = Some(n);
                head.push_str(&format!("Content-Length: {n}\r\n"));
            }
            "host"
            | "proxy-authorization"
            | "authorization"
            | "x-boopie-session"
            | "content-length"
            | "transfer-encoding"
            | "expect"
            | "upgrade"
            | "trailer" => return Err(Malformed),
            _ if super::is_hop(&name) => (),
            _ => head.push_str(&format!("{name}: {value}\r\n")),
        }
    }
    if !saw_host && req.version != Some(0) {
        return Err(Malformed);
    }
    if !authenticated(auth) {
        return Err(Unauthenticated);
    }
    let body = super::read_body(stream, got, length)
        .await
        .map_err(|_| Malformed)?;
    Ok(AdapterRequest::Http { head, body })
}

pub(super) async fn accept<'a>(
    console: &Console,
    ca: &Authority,
    mut sock: Client<'a>,
    buf: &[u8],
    process_token: Option<&str>,
) -> Result<Option<(Client<'a>, Binding)>, String> {
    let request = parse_connect(buf, Hop::Console).and_then(|(name, auth)| {
        let token = match (process_token, auth) {
            (Some(token), None) => token.to_owned(),
            (None, Some(auth)) => {
                session_token(&[("proxy-authorization".into(), auth.into())], Via::Proxy)?
            }
            _ => return Err("session token required"),
        };
        super::reject_token_in_url(&name, &token)?;
        Ok((name, token))
    });
    let (name, token) = match request {
        Ok(pair) => pair,
        Err(message) => {
            let (status, decision) = if message == "session token required" {
                (407, Decision::Unauthenticated)
            } else {
                (400, Decision::BadRequest)
            };
            write_text(sock, status, message, None, decision).await?;
            return Ok(None);
        }
    };
    let binding = match Binding::select(console, &name, &token, process_token.is_some()) {
        Ok(binding) => binding,
        Err(Refusal { stop, session }) => {
            let mut fields = serde_json::json!({"method": "CONNECT", "message": stop.message});
            let actor = if let Some((id, vault)) = session {
                fields["session"] = serde_json::json!(id);
                fields["vault"] = serde_json::json!(vault);
                id
            } else {
                "anon".to_owned()
            };
            console.audit_throttled(
                "proxy_deny",
                &format!("CONNECT\t{actor}\t{}", stop.status),
                fields,
            );
            write_stop(sock, &stop, Via::Proxy).await?;
            return Ok(None);
        }
    };
    let handshake = async {
        let failed = "proxy TLS handshake failed";
        sock.stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|_| failed)?;
        let hello = LazyConfigAcceptor::new(Default::default(), sock.stream)
            .await
            .map_err(|_| failed)?;
        if !hello
            .client_hello()
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&name))
        {
            return Err(failed);
        }
        // Revocation or reload can race the wait for ClientHello. Recheck
        // before signing or serving even a cached certificate.
        let current =
            Binding::select(console, &name, &token, process_token.is_some()).map_err(|_| failed)?;
        if !Arc::ptr_eq(&binding.config, &current.config) {
            return Err(failed);
        }
        hello.into_stream(ca.leaf(&name)?).await.map_err(|_| failed)
    };
    let tls = tokio::time::timeout(HEADER_DEADLINE, handshake)
        .await
        .map_err(|_| "proxy TLS handshake timed out")??;
    Ok(Some((
        Client {
            stream: Box::new(tls),
            series: sock.series,
        },
        binding,
    )))
}
