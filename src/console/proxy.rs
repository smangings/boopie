//! HTTP proxy that injects a service credential and does not tunnel.
//!
//! The agent sends an absolute `http://<service-host>/<path>` request with
//! `Proxy-Authorization: Bearer <session>`. boopie connects to the service's
//! configured scheme (http or https) and attaches the credential. `CONNECT`
//! and `https://` targets are refused: this is not a TLS intercepting proxy,
//! and it will not open a tunnel that hides the bytes it cannot see.
//!
//! The listener is plain TCP. Bind it to loopback, WireGuard, or Tailscale.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use super::config::canonical_host;
use super::policy::Injection;
use super::{Console, HoldNow, Start, Stop};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 40;
const HEADER_DEADLINE: Duration = Duration::from_secs(10);
const BODY_DEADLINE: Duration = Duration::from_secs(30);

pub async fn serve(console: Arc<Console>, listener: TcpListener) {
    console.set_proxy_up(true);
    let slots = Arc::new(Semaphore::new(64));
    loop {
        let sock = match listener.accept().await {
            Ok((sock, _)) => sock,
            Err(err) => {
                eprintln!("boopie proxy: accept ({})", err.kind());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let console = Arc::clone(&console);
        match slots.clone().try_acquire_owned() {
            Ok(permit) => {
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle(console, sock).await {
                        eprintln!("boopie proxy: {}", crate::util::scrub_hex_runs(&err));
                    }
                });
            }
            Err(_) => {
                tokio::spawn(async move {
                    let _ = write_text(sock, 503, "too many requests", None).await;
                });
            }
        }
    }
}

async fn handle(console: Arc<Console>, mut sock: TcpStream) -> Result<(), String> {
    let head_buf = match tokio::time::timeout(HEADER_DEADLINE, read_headers(&mut sock)).await {
        Ok(Ok(buf)) => buf,
        Ok(Err(HeadRead::TooLarge)) => {
            write_text(sock, 400, "headers are too large", None).await?;
            return Ok(());
        }
        Ok(Err(HeadRead::Closed)) => return Ok(()),
        Ok(Err(HeadRead::Failed(err))) => return Err(err),
        Err(_) => {
            write_text(sock, 408, "header read timed out", None).await?;
            return Ok(());
        }
    };
    let head_end = header_end(&head_buf).ok_or_else(|| "headers did not end".to_string())?;
    let mut buf = head_buf;
    let rest = buf.split_off(head_end);
    let head = std::str::from_utf8(&buf).map_err(|_| "headers are not utf-8".to_string())?;
    let parsed = match parse_head(head) {
        Ok(parsed) => parsed,
        Err(message) => {
            let status = if message == "session token required" {
                407
            } else {
                400
            };
            write_text(sock, status, message, None).await?;
            return Ok(());
        }
    };
    let body = match tokio::time::timeout(
        BODY_DEADLINE,
        read_body(&mut sock, rest, parsed.content_length),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(message)) => {
            write_text(sock, 400, message, None).await?;
            return Ok(());
        }
        Err(_) => {
            write_text(sock, 408, "body read timed out", None).await?;
            return Ok(());
        }
    };
    let request = Request {
        method: parsed.method,
        host: parsed.host,
        path: parsed.path,
        query: parsed.query,
        token: parsed.token,
        headers: parsed.headers,
        body,
    };
    dispatch(console, sock, request).await
}

struct Head {
    method: String,
    host: String,
    path: String,
    query: String,
    token: String,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
}

struct Request {
    method: String,
    host: String,
    path: String,
    query: String,
    token: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn dispatch(
    console: Arc<Console>,
    mut sock: TcpStream,
    request: Request,
) -> Result<(), String> {
    let start = console.start_request(
        &request.token,
        &request.method,
        &request.host,
        &request.path,
        &request.query,
        &request.body,
    );
    let Request {
        method,
        host,
        path,
        query,
        headers,
        body,
        token: _,
    } = request;
    match start {
        Start::Stop(stop) => write_stop(sock, &stop).await,
        Start::Forward(forward_now) => {
            forward(
                &console,
                &mut sock,
                Upstream {
                    method: &method,
                    path: &path,
                    query: &query,
                    headers: &headers,
                    body: &body,
                    injection: &forward_now.injection,
                },
            )
            .await
        }
        Start::Hold(hold) => {
            let HoldNow {
                approval_id,
                rx,
                session_id,
            } = hold;
            let decision = tokio::time::timeout(console.approval_wait(), rx).await;
            match decision {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return write_text(sock, 403, "denied", None).await,
                Ok(Err(_)) | Err(_) => {
                    console.note_timeout(&approval_id);
                    return write_text(sock, 403, "approval timed out", None).await;
                }
            }
            match console.release_request(&session_id, &method, &host, &path) {
                Ok(injection) => {
                    forward(
                        &console,
                        &mut sock,
                        Upstream {
                            method: &method,
                            path: &path,
                            query: &query,
                            headers: &headers,
                            body: &body,
                            injection: &injection,
                        },
                    )
                    .await
                }
                Err(stop) => write_stop(sock, &stop).await,
            }
        }
    }
}

struct Upstream<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
    injection: &'a Injection,
}

async fn forward(
    console: &Console,
    sock: &mut TcpStream,
    upstream: Upstream<'_>,
) -> Result<(), String> {
    let Upstream {
        method,
        path,
        query,
        headers,
        body,
        injection,
    } = upstream;
    let url = upstream_url(&injection.scheme, &injection.host, path, query);
    if !parsed_url_has_path(&url, path) {
        return write_text_ref(sock, 400, "path is not accepted", None).await;
    }
    let verb = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| "method is not accepted".to_string())?;
    let mut builder = console.http().request(verb, &url);
    for (name, value) in headers {
        if forward_request_header(name, &injection.header) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let credential = match console.credential_header(injection) {
        Ok(value) => value,
        Err(_) => return write_text_ref(sock, 502, "credential unavailable", None).await,
    };
    builder = builder.header(injection.header.as_str(), credential);
    if !body.is_empty() {
        builder = builder.body(body.to_vec());
    }
    let mut response = match builder.send().await {
        Ok(response) => response,
        Err(_) => return write_text_ref(sock, 502, "upstream failed", None).await,
    };
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        return write_text_ref(sock, 502, "upstream response is too large", None).await;
    }
    let status = response.status();
    let mut out_headers = Vec::new();
    for (name, value) in response.headers() {
        let name = name.as_str();
        if !forward_response_header(name) {
            continue;
        }
        let Ok(value) = value.to_str() else {
            continue;
        };
        if !safe_token(value) {
            continue;
        }
        out_headers.push((name.to_string(), value.to_string()));
        if out_headers.len() > MAX_HEADERS {
            return write_text_ref(sock, 502, "upstream response is too large", None).await;
        }
    }
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_BODY {
                    return write_text_ref(sock, 502, "upstream response is too large", None).await;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return write_text_ref(sock, 502, "upstream failed", None).await,
        }
    }
    let reason = status.canonical_reason().unwrap_or("OK");
    write_response(sock, status.as_u16(), reason, &out_headers, &bytes).await
}

fn parsed_url_has_path(url: &str, path: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|parsed| parsed.path() == path)
}

fn upstream_url(scheme: &str, host: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}{path}?{query}")
    }
}

fn forward_request_header(name: &str, credential: &str) -> bool {
    !is_hop(name)
        && name != "host"
        && name != "content-length"
        && name != credential
        && name != "x-http-method-override"
        && name != "x-original-url"
        && name != "x-rewrite-url"
}

fn forward_response_header(name: &str) -> bool {
    !is_hop(name) && name != "content-length" && name != "set-cookie"
}

fn is_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "x-boopie-session"
    )
}

enum HeadRead {
    TooLarge,
    Closed,
    Failed(String),
}

async fn read_headers(sock: &mut TcpStream) -> Result<Vec<u8>, HeadRead> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if header_end(&buf).is_some() {
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(HeadRead::TooLarge);
        }
        let n = sock
            .read(&mut tmp)
            .await
            .map_err(|e| HeadRead::Failed(format!("read ({})", e.kind())))?;
        if n == 0 {
            return Err(HeadRead::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_head(head: &str) -> Result<Head, &'static str> {
    let mut lines = head.split("\r\n");
    let request = lines.next().ok_or("empty request")?;
    let mut parts = request.split(' ');
    let method = parts.next().ok_or("bad request line")?;
    let target = parts.next().ok_or("bad request line")?;
    let version = parts.next().ok_or("bad request line")?;
    if parts.next().is_some() {
        return Err("bad request line");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("HTTP/1.1 is required");
    }
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        if method == "CONNECT" {
            return Err("boopie does not tunnel; call the service as http://<host>/<path>");
        }
        return Err("method is not accepted");
    }
    let (host, path, query) = parse_target(target)?;
    let mut headers = Vec::new();
    let mut content_length = None;
    let mut saw_length = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("folded headers are not accepted");
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("bad header");
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !safe_token(value)
        {
            return Err("bad header");
        }
        if name == "transfer-encoding" || name == "expect" {
            return Err("send Content-Length and no Expect header");
        }
        if name == "content-length" {
            if saw_length {
                return Err("one Content-Length");
            }
            saw_length = true;
            let n: usize = value.parse().map_err(|_| "bad Content-Length")?;
            if n > MAX_BODY {
                return Err("body is too large");
            }
            content_length = Some(n);
        }
        if headers.len() >= MAX_HEADERS {
            return Err("too many headers");
        }
        headers.push((name, value.to_string()));
    }
    let token = session_token(&headers)?;
    Ok(Head {
        method: method.to_string(),
        host,
        path,
        query,
        token,
        headers,
        content_length,
    })
}

fn session_token(headers: &[(String, String)]) -> Result<String, &'static str> {
    let mut bearer = None;
    let mut alt = None;
    for (name, value) in headers {
        if name == "proxy-authorization" {
            if bearer.is_some() {
                return Err("one proxy authorization");
            }
            bearer = Some(value.as_str());
        } else if name == "x-boopie-session" {
            if alt.is_some() {
                return Err("one session header");
            }
            alt = Some(value.as_str());
        }
    }
    let token = match (bearer, alt) {
        (Some(_), Some(_)) => return Err("send the session token in one header"),
        (Some(value), None) => {
            let Some(token) = value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
            else {
                return Err("proxy authorization must be Bearer");
            };
            token
        }
        (None, Some(token)) => token,
        (None, None) => return Err("session token required"),
    };
    if token.len() != 64
        || !token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("session token required");
    }
    Ok(token.to_string())
}

fn parse_target(target: &str) -> Result<(String, String, String), &'static str> {
    if target.starts_with("https://") {
        return Err("send http:// for the service host; boopie connects with the service scheme");
    }
    let Some(rest) = target.strip_prefix("http://") else {
        return Err("the proxy only accepts an absolute http:// URL");
    };
    if rest.contains('@') {
        return Err("userinfo is not accepted");
    }
    let (authority, path_and_query) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("missing host");
    }
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (path_and_query, String::new()),
    };
    if !valid_query(&query) {
        return Err("query is not accepted");
    }
    let host = canonical_host(authority).map_err(|_| "host is not accepted")?;
    let path = normalize_path(&host, &path, &query)?;
    Ok((host, path, query))
}

/// The path policy will see. Percent-encoded unreserved characters are
/// decoded first, so `.%2e` is a `..` segment and is refused. `%2f` and
/// `%5c` are refused rather than decoded. The URL parser must then report
/// this same path: a path it would rewrite is not the path that was matched.
fn normalize_path(host: &str, path: &str, query: &str) -> Result<String, &'static str> {
    if path.len() > 2048 || !path.starts_with('/') || path.contains("//") || path.contains('\\') {
        return Err("path is not accepted");
    }
    if !encoded_ok(path, true) || has_slash_or_backslash_escape(path) {
        return Err("path is not accepted");
    }
    let path = decode_unreserved(path);
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("path is not accepted");
    }
    let url = upstream_url("http", host, &path, query);
    if !parsed_url_has_path(&url, &path) {
        return Err("path is not accepted");
    }
    Ok(path)
}

fn has_slash_or_backslash_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let decoded = (hex_val(bytes[i + 1]) << 4) | hex_val(bytes[i + 2]);
            if decoded == b'/' || decoded == b'\\' {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn decode_unreserved(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let decoded = (hex_val(bytes[i + 1]) << 4) | hex_val(bytes[i + 2]);
            if is_unreserved(decoded) {
                out.push(decoded as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn valid_query(query: &str) -> bool {
    query.len() <= 2048 && !query.contains('\\') && encoded_ok(query, false)
}

fn encoded_ok(text: &str, path: bool) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
            continue;
        }
        let extra = if path {
            matches!(b, b'/' | b'-' | b'.' | b'_' | b'~' | b'+')
        } else {
            matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'=' | b'&')
        };
        if !(b.is_ascii_alphanumeric() || extra) {
            return false;
        }
        i += 1;
    }
    true
}

fn safe_token(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

async fn read_body(
    sock: &mut TcpStream,
    mut got: Vec<u8>,
    length: Option<usize>,
) -> Result<Vec<u8>, &'static str> {
    let Some(length) = length else {
        return if got.is_empty() {
            Ok(got)
        } else {
            Err("send Content-Length")
        };
    };
    if got.len() > length {
        return Err("trailing bytes after the body");
    }
    let mut tmp = [0u8; 2048];
    while got.len() < length {
        let n = sock.read(&mut tmp).await.map_err(|_| "read failed")?;
        if n == 0 {
            return Err("body ended early");
        }
        got.extend_from_slice(&tmp[..n]);
        if got.len() > length {
            return Err("trailing bytes after the body");
        }
    }
    Ok(got)
}

async fn write_stop(sock: TcpStream, stop: &Stop) -> Result<(), String> {
    write_text(sock, stop.status, &stop.message, stop.retry_after).await
}

async fn write_text(
    mut sock: TcpStream,
    status: u16,
    message: &str,
    retry_after: Option<u64>,
) -> Result<(), String> {
    write_text_ref(&mut sock, status, message, retry_after).await
}

async fn write_text_ref(
    sock: &mut TcpStream,
    status: u16,
    message: &str,
    retry_after: Option<u64>,
) -> Result<(), String> {
    let mut headers = vec![(
        "content-type".to_string(),
        "text/plain; charset=utf-8".to_string(),
    )];
    if let Some(secs) = retry_after {
        headers.push(("retry-after".to_string(), secs.to_string()));
    }
    if status == 407 {
        headers.push(("proxy-authenticate".to_string(), "Bearer".to_string()));
    }
    write_response(sock, status, reason(status), &headers, message.as_bytes()).await
}

async fn write_response(
    sock: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    sock.write_all(out.as_bytes())
        .await
        .map_err(|e| format!("write ({})", e.kind()))?;
    sock.write_all(body)
        .await
        .map_err(|e| format!("write ({})", e.kind()))?;
    let _ = sock.shutdown().await;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        407 => "Proxy Authentication Required",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::console::config::TrustConfig;
    use crate::console::{Console, OpenOpts};
    use crate::testutil::temp_dir;

    #[test]
    fn upstream_url_uses_the_service_scheme() {
        assert_eq!(
            upstream_url("https", "api.example.com", "/v1/items", "q=1"),
            "https://api.example.com/v1/items?q=1"
        );
    }

    #[test]
    fn targets_that_would_hide_or_smuggle_are_refused() {
        assert!(parse_target("https://api.example.com/v1").is_err());
        assert!(parse_target("http://user:pass@api.example.com/").is_err());
        assert!(parse_target("http://api.example.com/../secret").is_err());
        assert!(parse_target("http://api.example.com/v1/.%2e/admin/root").is_err());
        assert!(parse_target("http://api.example.com/v1/%2e%2e/admin").is_err());
        assert!(parse_target("http://api.example.com/v1/%2E/admin").is_err());
        assert!(parse_target("http://api.example.com/%2fadmin").is_err());
        assert!(parse_target("http://api.example.com/%5Cwindows").is_err());
        assert!(parse_target("http://api.example.com/./secret").is_err());
        assert!(parse_target("/v1/items").is_err());
        let (host, path, query) =
            parse_target("http://api.example.com/v1/items?q=1").expect("target");
        assert_eq!(host, "api.example.com");
        assert_eq!(path, "/v1/items");
        assert_eq!(query, "q=1");
        let (_, path, _) =
            parse_target("http://api.example.com/v1/file%2etxt").expect("decoded dot");
        assert_eq!(path, "/v1/file.txt");
        assert!(!forward_request_header(
            "x-http-method-override",
            "authorization"
        ));
        assert!(!forward_request_header("x-original-url", "authorization"));
        assert!(!forward_request_header("x-rewrite-url", "authorization"));
        assert!(!forward_response_header("set-cookie"));
    }

    struct Running {
        console: Arc<Console>,
        proxy: std::net::SocketAddr,
        hits: Arc<AtomicUsize>,
        token: String,
        port: u16,
    }

    async fn echo_upstream(mut sock: TcpStream, hits: Arc<AtomicUsize>) -> std::io::Result<()> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = sock.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let request_line = text.lines().next().unwrap_or("");
        if request_line.contains(" /huge ") {
            hits.fetch_add(1, Ordering::SeqCst);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
                .await;
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..20 {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            return Ok(());
        }
        hits.fetch_add(1, Ordering::SeqCst);
        let header = |name: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_string())
            })
        };
        let auth = header("authorization").unwrap_or_default();
        let from = header("x-from-agent").unwrap_or_default();
        let leaked = header("proxy-authorization").is_some();
        let override_present = header("x-http-method-override").is_some()
            || header("x-original-url").is_some()
            || header("x-rewrite-url").is_some();
        let body =
            format!("auth={auth}\nfrom={from}\nleaked={leaked}\noverride={override_present}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nset-cookie: session=nope\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await
    }

    async fn running(wait: Duration) -> Running {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let _ = echo_upstream(sock, seen).await;
                });
            }
        });
        let state = temp_dir("boopie-proxy-state");
        let creds = temp_dir("boopie-proxy-creds");
        write_secret(&creds, "up.token", "file-token");
        let json = format!(
            r#"{{"vaults":[{{"name":"lab","services":[{{"name":"up","host":"127.0.0.1:{port}","scheme":"http","credential":{{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}},"permission":"always","rules":[{{"name":"no-admin","path":"/admin/*","action":"block"}},{{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}}]}}]}}]}}"#
        );
        let config = TrustConfig::parse(json.as_bytes()).expect("config");
        let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
        opts.approval_wait = wait;
        let console = Console::open(config, &state, &creds, opts).expect("console");
        let id = console
            .create_session("agent", "a@example.com", "lab", &["up".into()], 2)
            .expect("session");
        let token = console.take_reveal(&id, "a@example.com").expect("token");
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("proxy");
        let proxy = proxy_listener.local_addr().expect("proxy addr");
        let background = Arc::clone(&console);
        tokio::spawn(async move {
            serve(background, proxy_listener).await;
        });
        Running {
            console,
            proxy,
            hits,
            token,
            port,
        }
    }

    fn write_secret(dir: &std::path::Path, name: &str, value: &str) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dir.join(name))
            .expect("secret");
        writeln!(file, "{value}").expect("write");
    }

    async fn raw(addr: std::net::SocketAddr, request: &str) -> String {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        sock.write_all(request.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.expect("read");
        String::from_utf8(buf).expect("utf-8")
    }

    async fn call(run: &Running, method: &str, path: &str, extra: &str) -> String {
        let url = format!("http://127.0.0.1:{}{path}", run.port);
        let request = format!(
            "{method} {url} HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {}\r\n{extra}Connection: close\r\n\r\n",
            run.token
        );
        raw(run.proxy, &request).await
    }

    #[tokio::test]
    async fn injects_the_file_and_drops_the_session_token() {
        let run = running(Duration::from_secs(3)).await;
        let resp = call(
            &run,
            "GET",
            "/v1/items",
            "Authorization: Bearer client-supplied\r\nX-From-Agent: keep-me\r\n\
X-HTTP-Method-Override: PUT\r\nX-Original-URL: /admin/root\r\nX-Rewrite-URL: /admin/root\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert!(resp.contains("auth=Bearer file-token\n"), "{resp}");
        assert!(resp.contains("from=keep-me\n"), "{resp}");
        assert!(resp.contains("leaked=false"), "{resp}");
        assert!(resp.contains("override=false"), "{resp}");
        assert!(!resp.to_ascii_lowercase().contains("set-cookie"), "{resp}");
        assert!(
            !resp.contains(&run.token),
            "session token reached the upstream"
        );
        assert!(!resp.contains("client-supplied"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn block_unknown_host_and_tunnel_do_not_reach_the_upstream() {
        let run = running(Duration::from_secs(3)).await;
        let blocked = call(&run, "GET", "/admin/root", "").await;
        assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
        assert!(blocked.contains("blocked by no-admin"), "{blocked}");
        let other = raw(
            run.proxy,
            &format!(
                "GET http://evil.example/x HTTP/1.1\r\nHost: evil.example\r\nProxy-Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
                run.token
            ),
        )
        .await;
        assert!(other.contains("no service for this host"), "{other}");
        let tunnel = raw(
            run.proxy,
            "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(tunnel.contains("does not tunnel"), "{tunnel}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn encoded_dot_segments_do_not_reach_the_upstream() {
        let run = running(Duration::from_secs(3)).await;
        let resp = call(&run, "GET", "/v1/.%2e/admin/root", "").await;
        assert!(resp.starts_with("HTTP/1.1 400 "), "{resp}");
        assert!(resp.contains("path is not accepted"), "{resp}");
        assert!(!resp.contains("file-token"), "{resp}");
        let slash = call(&run, "GET", "/%2fadmin/root", "").await;
        assert!(slash.starts_with("HTTP/1.1 400 "), "{slash}");
        let decoded = call(&run, "GET", "/v1/file%2etxt", "").await;
        assert!(decoded.starts_with("HTTP/1.1 200 "), "{decoded}");
        assert!(decoded.contains("auth=Bearer file-token"), "{decoded}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn upstream_body_over_the_limit_is_not_forwarded() {
        let run = running(Duration::from_secs(3)).await;
        let resp = call(&run, "GET", "/huge", "").await;
        assert!(resp.starts_with("HTTP/1.1 502 "), "{resp}");
        assert!(resp.contains("too large"), "{resp}");
        assert!(!resp.contains(&"a".repeat(64)), "{resp}");
    }

    #[tokio::test]
    async fn approval_holds_until_the_page_allows_it() {
        let run = running(Duration::from_secs(3)).await;
        let proxy = run.proxy;
        let token = run.token.clone();
        let port = run.port;
        let task = tokio::spawn(async move {
            let request = format!(
                "POST http://127.0.0.1:{port}/v1/items HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            raw(proxy, &request).await
        });
        let mut id = None;
        for _ in 0..50 {
            if let Some(approval) = run
                .console
                .approvals()
                .into_iter()
                .find(|a| a.state == crate::console::ApprovalState::Waiting)
            {
                id = Some(approval.id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let id = id.expect("approval waiting");
        run.console
            .decide_approval(&id, "a@example.com", true)
            .expect("approve");
        let resp = task.await.expect("task");
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert!(resp.contains("auth=Bearer file-token"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_unanswered_approval_times_out_without_a_forward() {
        let run = running(Duration::from_millis(200)).await;
        let resp = call(&run, "POST", "/v1/items", "Content-Length: 0\r\n").await;
        assert!(resp.contains("approval timed out"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn approval_shows_the_query_and_body_digest() {
        let run = running(Duration::from_secs(3)).await;
        let proxy = run.proxy;
        let token = run.token.clone();
        let port = run.port;
        let task = tokio::spawn(async move {
            let request = format!(
                "POST http://127.0.0.1:{port}/v1/items?q=1 HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {token}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
            );
            raw(proxy, &request).await
        });
        let mut found = None;
        for _ in 0..50 {
            if let Some(approval) = run
                .console
                .approvals()
                .into_iter()
                .find(|a| a.state == crate::console::ApprovalState::Waiting)
            {
                found = Some(approval);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let approval = found.expect("approval waiting");
        assert_eq!(approval.query, "q=1");
        assert_eq!(approval.body_len, 5);
        assert_eq!(
            approval.body_sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        run.console
            .decide_approval(&approval.id, "a@example.com", false)
            .expect("deny");
        let resp = task.await.expect("task");
        assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
    }

    #[tokio::test]
    async fn one_session_cannot_fill_the_approval_queue() {
        let run = running(Duration::from_secs(3)).await;
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let proxy = run.proxy;
            let token = run.token.clone();
            let port = run.port;
            tasks.push(tokio::spawn(async move {
                let request = format!(
                    "POST http://127.0.0.1:{port}/v1/items HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                raw(proxy, &request).await
            }));
        }
        let mut waiting = 0;
        for _ in 0..50 {
            waiting = run
                .console
                .approvals()
                .into_iter()
                .filter(|a| a.state == crate::console::ApprovalState::Waiting)
                .count();
            if waiting == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(waiting, 4);
        let extra = call(&run, "POST", "/v1/more", "Content-Length: 0\r\n").await;
        assert!(extra.starts_with("HTTP/1.1 503 "), "{extra}");
        assert!(extra.contains("this session"), "{extra}");
        for approval in run.console.approvals() {
            if approval.state == crate::console::ApprovalState::Waiting {
                run.console
                    .decide_approval(&approval.id, "a@example.com", false)
                    .expect("deny");
            }
        }
        for task in tasks {
            let resp = task.await.expect("task");
            assert!(resp.starts_with("HTTP/1.1 403 "), "{resp}");
        }
    }
}
