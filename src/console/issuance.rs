//! Dedicated TLS listener. Neither the forwarding proxy nor the login-gated
//! admin socket accepts these requests. No client-supplied text is logged.
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{
    ServerConfig, crypto,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use zeroize::Zeroizing;

use super::{Console, lock};
use crate::safe_file::{self, ReadFile};
use crate::session_client::{CREATE, Create, POLL, Poll, START};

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
        let Some((listener, tls)) = self.0 else {
            return std::future::pending().await;
        };
        let slots = Arc::new(Semaphore::new(32));
        let limits = Arc::new(Mutex::new(Limits::default()));
        while let Ok((stream, _)) = listener.accept().await {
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
                    let service =
                        service_fn(move |req| handle(console.clone(), limits.clone(), req));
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

// Global rolling budgets, not attacker-controlled maps. Starts can ring a
// phone; an anonymous start flood must not consume the redemption budget.
#[derive(Default)]
struct Limits {
    starts: VecDeque<Instant>,
    polls: VecDeque<Instant>,
    creates: VecDeque<Instant>,
}

impl Limits {
    fn admit(&mut self, path: &str) -> bool {
        let (queue, max) = match path {
            START => (&mut self.starts, 4),
            POLL => (&mut self.polls, 600),
            CREATE => (&mut self.creates, 60),
            _ => return false,
        };
        while queue
            .front()
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
        {
            queue.pop_front();
        }
        if queue.len() >= max {
            return false;
        }
        queue.push_back(Instant::now());
        true
    }
}

#[test]
fn starts_cannot_consume_poll_or_machine_capacity() {
    let mut limits = Limits::default();
    for (path, budget) in [(START, 4), (POLL, 600), (CREATE, 60)] {
        for _ in 0..budget {
            assert!(limits.admit(path));
        }
        assert!(!limits.admit(path));
    }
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

async fn handle(
    console: Arc<Console>,
    limits: Arc<Mutex<Limits>>,
    req: Request<Incoming>,
) -> Result<Reply, Infallible> {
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
        || !matches!(path, CREATE | START | POLL)
    {
        console.audit_throttled(
            "issuer_refused",
            "issuer_invalid",
            json!({"reason":"invalid request"}),
        );
        return Ok(reply(StatusCode::BAD_REQUEST, String::new()));
    }
    if !lock(&limits).admit(path) {
        console.audit_throttled("issuer_rate_limit", path, json!({"route":path}));
        return Ok(reply(StatusCode::TOO_MANY_REQUESTS, String::new()));
    }
    let result = Limited::new(body, 16384)
        .collect()
        .await
        .ok()
        .and_then(|body| dispatch(&console, path, &body.to_bytes()));
    Ok(result.unwrap_or_else(|| {
        console.audit("issuer_refused", json!({"route":path}));
        reply(StatusCode::FORBIDDEN, String::new())
    }))
}

fn dispatch(console: &Console, path: &str, body: &[u8]) -> Option<Reply> {
    let token = match path {
        CREATE => {
            let input: Create = serde_json::from_slice(body).ok()?;
            console
                .machine_session(input.key, &input.services, input.hours)
                .ok()?
        }
        START if body == b"{}" => {
            let ticket = console.start_connection().ok()?;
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
