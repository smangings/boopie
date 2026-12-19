//! Dedicated TLS listener. Neither the forwarding proxy nor the login-gated
//! admin socket accepts these requests. No client-supplied text is logged.
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{
    ServerConfig, crypto,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use zeroize::Zeroizing;

use super::{Console, connections::StartError, lock};
use crate::safe_file::{self, ReadFile};
use crate::session_client::{CREATE, Create, END, End, POLL, Poll, RUN, Run, START};

pub struct Issuer(Option<(TcpListener, TlsAcceptor)>);

impl Issuer {
    pub async fn from_env() -> Result<Self, String> {
        let Some(addr) = std::env::var_os("BOOPIE_ISSUER_BIND") else {
            return Ok(Self(None));
        };
        let addr: SocketAddr = addr
            .to_str()
            .and_then(|a| a.parse().ok())
            .ok_or("invalid BOOPIE_ISSUER_BIND")?;
        if addr.ip().is_unspecified() {
            return Err("BOOPIE_ISSUER_BIND must be a specific address".into());
        }
        let read = |var| {
            let path = std::env::var_os(var).ok_or_else(|| format!("{var} required"))?;
            match safe_file::read_path(Path::new(&path), 128 * 1024)? {
                ReadFile::Bytes(data) => Ok(Zeroizing::new(data)),
                _ => Err(format!("{var} requires a readable private PEM file")),
            }
        };
        let cert = read("BOOPIE_ISSUER_CERT_FILE")?;
        let key = read("BOOPIE_ISSUER_KEY_FILE")?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|_| "cannot bind session issuer")?;
        Self::new(listener, &cert, &key)
    }

    pub fn new(listener: TcpListener, cert: &[u8], key: &[u8]) -> Result<Self, String> {
        let chain = CertificateDer::pem_slice_iter(cert)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "invalid issuer certificate")?;
        let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| "invalid issuer private key")?;
        let tls =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| "issuer TLS unavailable")?
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .map_err(|_| "invalid issuer key pair")?;
        Ok(Self(Some((listener, TlsAcceptor::from(Arc::new(tls))))))
    }

    pub async fn serve(self, console: Arc<Console>) {
        self.serve_with(console, TcpListener::accept).await;
    }

    pub(super) async fn serve_with(
        self,
        console: Arc<Console>,
        mut accept: impl AsyncFnMut(&TcpListener) -> std::io::Result<(TcpStream, SocketAddr)>,
    ) {
        let Some((listener, tls)) = self.0 else {
            return std::future::pending().await;
        };
        let slots = Arc::new(Semaphore::new(32));
        let limits = Arc::new(Mutex::new(Limits::default()));
        loop {
            let (stream, addr) = match accept(&listener).await {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("boopie issuer: accept ({})", err.kind());
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let tls = tls.clone();
            let console = console.clone();
            let limits = limits.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(Duration::from_secs(10), async {
                    let Ok(stream) = tls.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(move |req| {
                        handle(console.clone(), limits.clone(), addr.ip(), req)
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(false)
                        .max_buf_size(16384)
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                })
                .await;
            });
        }
    }
}

// Count peers in the bounded global queue, not an attacker-sized map.
pub(super) struct Budget<const TOTAL: usize, const PER_PEER: usize, P = IpAddr>(
    VecDeque<(Instant, P)>,
);

impl<const TOTAL: usize, const PER_PEER: usize, P> Default for Budget<TOTAL, PER_PEER, P> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<const TOTAL: usize, const PER_PEER: usize, P: PartialEq> Budget<TOTAL, PER_PEER, P> {
    pub(super) fn admit(&mut self, peer: P) -> bool {
        let now = Instant::now();
        while self
            .0
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.0.pop_front();
        }
        if self.0.len() >= TOTAL
            || self.0.iter().filter(|(_, addr)| *addr == peer).count() >= PER_PEER
        {
            return false;
        }
        self.0.push_back((now, peer));
        true
    }
}

#[derive(Default)]
pub(super) struct Limits {
    // Four outstanding connections per peer at two-second intervals need 120/min.
    polls: Budget<600, 150>,
    creates: Budget<60, 30>,
    // Invalid traffic cannot consume capacity reserved for known credentials.
    invalid_polls: Budget<600, 150>,
    invalid_creates: Budget<60, 30>,
    invalid_ends: Budget<120, 60>,
}

#[test]
fn distributed_attempts_still_hit_the_global_limits() {
    let mut limits = Limits::default();
    for n in 1..=4 {
        let peer = IpAddr::from([127, 0, 0, n]);
        for _ in 0..150 {
            assert!(limits.polls.admit(peer));
        }
        for _ in 0..15 {
            assert!(limits.creates.admit(peer));
        }
    }
    let fresh = IpAddr::from([127, 0, 0, 5]);
    assert!(!limits.polls.admit(fresh));
    assert!(!limits.creates.admit(fresh));
}

fn limited(console: &Console, path: &str) -> Reply {
    console.audit_throttled("issuer_rate_limit", path, json!({"route":path}));
    reply(StatusCode::TOO_MANY_REQUESTS, String::new())
}

type Reply = Response<Full<Bytes>>;
fn reply(status: StatusCode, body: String) -> Reply {
    Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Full::new(Bytes::from(body)))
        .expect("static headers")
}

pub(super) async fn handle<B>(
    console: Arc<Console>,
    limits: Arc<Mutex<Limits>>,
    peer: IpAddr,
    req: Request<B>,
) -> Result<Reply, Infallible>
where
    B: http_body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // Use the socket identity only, never a forwarding header or source port.
    let peer = peer.to_canonical();
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    if parts.method != http::Method::POST
        || parts.uri.query().is_some()
        || parts.uri.authority().is_some()
        || parts.headers.contains_key(header::ORIGIN)
        || !parts
            .headers
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/json")
        || !matches!(path, CREATE | RUN | END | START | POLL)
    {
        console.audit_throttled(
            "issuer_refused",
            "issuer_invalid",
            json!({"reason":"invalid request"}),
        );
        return Ok(reply(StatusCode::BAD_REQUEST, String::new()));
    }
    let bytes = Limited::new(body, 16384)
        .collect()
        .await
        .ok()
        .map(|body| body.to_bytes())
        .unwrap_or_default();
    // This check selects a budget only. Dispatch revalidates the credential
    // and scope under the same lock as the actual operation.
    let admitted = match path {
        POLL => {
            let valid = serde_json::from_slice::<Poll>(&bytes).is_ok_and(|p| {
                lock(&console.inner)
                    .connections
                    .authenticates(p.id, p.secret)
            });
            let mut limits = lock(&limits);
            if valid {
                limits.polls.admit(peer)
            } else {
                limits.invalid_polls.admit(peer)
            }
        }
        CREATE | RUN => {
            let key = if path == RUN {
                serde_json::from_slice::<Run>(&bytes).ok().map(|r| r.key)
            } else {
                serde_json::from_slice::<Create>(&bytes).ok().map(|r| r.key)
            };
            let valid = key.is_some_and(|key| lock(&console.inner).machines.authenticates(key));
            let mut limits = lock(&limits);
            if valid {
                limits.creates.admit(peer)
            } else {
                limits.invalid_creates.admit(peer)
            }
        }
        // Idempotent cleanup must remain available even after a flood.
        END => true,
        // Check starts atomically with pending capacity, before queuing a push.
        START => true,
        _ => unreachable!(),
    };
    if !admitted {
        return Ok(limited(&console, path));
    }
    Ok(dispatch(&console, peer, path, &bytes).unwrap_or_else(|| {
        if path == END && !lock(&limits).invalid_ends.admit(peer) {
            return limited(&console, path);
        }
        if path == START {
            console.audit_throttled(
                "issuer_refused",
                "issuer_start_invalid",
                json!({"route":path}),
            );
        } else {
            console.audit("issuer_refused", json!({"route":path}));
        }
        reply(StatusCode::FORBIDDEN, String::new())
    }))
}

fn dispatch(console: &Console, peer: IpAddr, path: &str, body: &[u8]) -> Option<Reply> {
    let token = match path {
        CREATE => {
            let input: Create = serde_json::from_slice(body).ok()?;
            console
                .machine_session(input.key, &input.services, input.hours)
                .ok()?
        }
        RUN => {
            let input: Run = serde_json::from_slice(body).ok()?;
            console.run_session(input.key, input.scope).ok()?
        }
        END => {
            let input: End = serde_json::from_slice(body).ok()?;
            console.end_run(input.token).ok()?;
            return Some(reply(StatusCode::NO_CONTENT, String::new()));
        }
        START if body == b"{}" => {
            let ticket = match console.start_connection(peer) {
                Ok(ticket) => ticket,
                Err(StartError::Limited) => return Some(limited(console, path)),
                Err(StartError::Unavailable) => return None,
            };
            return Some(reply(
                StatusCode::OK,
                json!({"id":ticket.id,"code":ticket.code,"secret":ticket.secret.as_str()})
                    .to_string(),
            ));
        }
        POLL => {
            let input: Poll = serde_json::from_slice(body).ok()?;
            match console.poll_connection(input.id, input.secret).ok()? {
                None => return Some(reply(StatusCode::ACCEPTED, String::new())),
                Some(token) => token,
            }
        }
        _ => return None,
    };
    Some(reply(StatusCode::OK, token.to_string()))
}
