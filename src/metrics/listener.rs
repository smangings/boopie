use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::Counter;
use crate::util::ct_eq;

const DEADLINE: Duration = Duration::from_secs(5);
const MAX_HEAD: usize = 8192;
const SLOTS: usize = 4;
const TOKEN: &str = "metrics_token";

type DigestBytes = [u8; 32];

/// A disabled endpoint owns neither a credential nor a socket.
pub struct Endpoint(Option<(TcpListener, DigestBytes)>);

impl Endpoint {
    pub async fn from_env(var: &str, creds: &Path) -> Result<Self, String> {
        match std::env::var(var) {
            Err(std::env::VarError::NotPresent) => Ok(Self(None)),
            Err(_) => Err(format!("{var}: invalid address")),
            Ok(s) => Self::bind(&s, creds)
                .await
                .map_err(|e| format!("{var}: {e}")),
        }
    }

    pub(super) async fn bind(value: &str, creds: &Path) -> Result<Self, String> {
        let addr: SocketAddr = value.parse().map_err(|_| "expected ip:port")?;
        if addr.ip().to_canonical().is_unspecified() {
            return Err("expected a specific IP address".into());
        }
        let digest = {
            let token = crate::console::read_credential(creds, TOKEN)?;
            if token.len() < 32 || token.contains(' ') {
                return Err(
                    "metrics_token: need at least 32 non-space visible ASCII characters".into(),
                );
            }
            Sha256::digest(token.as_bytes()).into()
        };
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("cannot bind metrics ({})", e.kind()))?;
        Ok(Self(Some((listener, digest))))
    }

    pub fn address(&self) -> Option<SocketAddr> {
        self.0.as_ref()?.0.local_addr().ok()
    }

    /// Run until the owning binary shuts down. The renderer receives only
    /// a count of refused scrapes, never the HTTP request or its headers.
    pub async fn serve(self, render: impl Fn(u64) -> String + Send + Sync + 'static) {
        let Some((listener, digest)) = self.0 else {
            return std::future::pending().await;
        };
        let server = Arc::new(Server {
            digest,
            refused: Counter::default(),
            cache: Mutex::new(None),
            render: Box::new(render),
        });
        let slots = Arc::new(Semaphore::new(SLOTS));
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                server.refused.inc();
                // No unbounded queue of tasks or writers on overload.
                let _ = timeout(
                    Duration::from_millis(50),
                    respond(&mut sock, StatusCode::SERVICE_UNAVAILABLE, ""),
                )
                .await;
                continue;
            };
            let server = server.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let status = timeout(DEADLINE, request(&mut sock, &server.digest))
                    .await
                    .unwrap_or(StatusCode::REQUEST_TIMEOUT);
                let response = if status == StatusCode::OK {
                    server.scrape().await.ok_or(StatusCode::SERVICE_UNAVAILABLE)
                } else {
                    Err(status)
                };
                let (status, body) = match &response {
                    Ok(body) => (StatusCode::OK, body.as_ref()),
                    Err(status) => {
                        server.refused.inc();
                        (*status, "")
                    }
                };
                let _ = timeout(DEADLINE, respond(&mut sock, status, body)).await;
            });
        }
    }
}

struct Server {
    digest: DigestBytes,
    refused: Counter,
    cache: Mutex<Option<(Instant, Arc<str>)>>,
    render: Box<dyn Fn(u64) -> String + Send + Sync>,
}

impl Server {
    async fn scrape(self: &Arc<Self>) -> Option<Arc<str>> {
        let mut cache = self.cache.lock().await;
        if let Some((at, body)) = cache.as_ref()
            && at.elapsed() < Duration::from_secs(1)
        {
            return Some(body.clone());
        }
        // Only one renderer can wait for application locks. Never keep a
        // lock across writing to the scraper.
        let server = self.clone();
        let body: Arc<str> =
            tokio::task::spawn_blocking(move || (server.render)(server.refused.get()))
                .await
                .ok()?
                .into();
        *cache = Some((Instant::now(), body.clone()));
        Some(body)
    }
}

async fn request(sock: &mut TcpStream, digest: &DigestBytes) -> StatusCode {
    let mut buf = Zeroizing::new([0; MAX_HEAD]);
    let mut used: usize = 0;
    loop {
        let start = used.saturating_sub(3);
        match sock.read(&mut buf[used..]).await {
            Ok(0) | Err(_) => return StatusCode::BAD_REQUEST,
            Ok(n) => used += n,
        }
        if buf[start..used].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if used == MAX_HEAD {
            return StatusCode::BAD_REQUEST;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(end)) = req.parse(&buf[..used]) else {
        return StatusCode::BAD_REQUEST;
    };
    if req.path != Some("/metrics") {
        return StatusCode::NOT_FOUND;
    }
    if req.method != Some("GET") {
        return StatusCode::METHOD_NOT_ALLOWED;
    }
    let mut auth = None;
    let mut length = false;
    for header in req.headers {
        if header.name.eq_ignore_ascii_case("transfer-encoding")
            || header.name.eq_ignore_ascii_case("expect")
        {
            return StatusCode::BAD_REQUEST;
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            if length || header.value != b"0" {
                return StatusCode::BAD_REQUEST;
            }
            length = true;
        }
        if header.name.eq_ignore_ascii_case("authorization") && auth.replace(header.value).is_some()
        {
            return StatusCode::UNAUTHORIZED;
        }
    }
    if end != used {
        return StatusCode::BAD_REQUEST;
    }
    let Some(token) = auth.and_then(|v| v.strip_prefix(b"Bearer ")) else {
        return StatusCode::UNAUTHORIZED;
    };
    if ct_eq(&Sha256::digest(token), digest) {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    }
}

async fn respond(sock: &mut TcpStream, status: StatusCode, body: &str) -> std::io::Result<()> {
    let extra = match status {
        StatusCode::OK => "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n",
        StatusCode::UNAUTHORIZED => "WWW-Authenticate: Bearer\r\n",
        StatusCode::METHOD_NOT_ALLOWED => "Allow: GET\r\n",
        _ => "",
    };
    let head = format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body.as_bytes()).await?;
    sock.shutdown().await
}
