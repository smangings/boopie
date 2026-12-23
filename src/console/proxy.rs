//! HTTP proxy that injects a service credential and does not tunnel.
//!
//! The agent sends an absolute `http://<service-host>/<path>` request with
//! `Proxy-Authorization: Bearer <session>`. boopie connects to the service's
//! configured scheme (http or https) and attaches the credential: a header,
//! a query parameter, a path prefix, or basic auth. Optional CONNECT
//! terminates TLS here for a single service call; never a blind tunnel.
//!
//! A tool that cannot be pointed at a proxy calls the proxy as if it were
//! the service instead: origin-form `/r/<service-host>/<path>` with
//! `Authorization: Bearer <session>`. That is the same call to the policy,
//! the approval, the push, and the audit log. The token header is not
//! forwarded, and a redirect is kept on this route or dropped.
//!
//! `/mcp` and `/mcp/<service>` terminate Streamable HTTP here. Only validated tool
//! calls can authorize a credential-bearing request to an MCP service.
//!
//! An origin-form request under `/.boopie/` is answered by the proxy
//! itself (see `agent_routes`). Every refusal or error the proxy writes
//! itself carries `X-Boopie-Decision`; an upstream copy of that header is
//! dropped.
//!
//! The upstream's response is read whole and checked before the agent gets
//! it: the injected value, and well-known token formats, are replaced (see
//! `scrub`). Partial and compressed responses cannot be checked.
//!
//! The listener is plain TCP. Bind it to loopback, WireGuard, or Tailscale.

mod authority;
mod connect;
pub(super) mod mcp;

pub(crate) use authority::Authority;
pub(crate) use connect::{AdapterError, AdapterRequest, adapter_request, valid_connect_name};

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zeroize::Zeroize;

use super::config::canonical_host;
use super::issuer::{CredentialError, Issued};
use super::metrics::ServiceMetrics;
use super::{Console, ForwardNow, HoldNow, ResponseNote, SshHoldNow, Start, Stop};
use super::{placement, scrub};
use crate::agent_api::{
    CHECK_ROUTE, CheckRequest, DECISION_HEADER, Decision, GIT_SIGN_ROUTE, MAX_CHECK_BODY,
    MAX_GIT_SIGN_BODY, MAX_REQUEST_BODY, MAX_SSH_SIGN_BODY, REDACTED_HEADER, REQUEST_ROUTE,
    ROUTE_PREFIX, SESSION_ROUTE, SSH_SIGN_ROUTE,
};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 40;
// Limit concurrent decoded views independently of the listener's socket cap.
static SCRUB_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
const HEADER_DEADLINE: Duration = Duration::from_secs(10);
const BODY_DEADLINE: Duration = Duration::from_secs(30);
/// Origin-form `/r/<service-host>/<path>`: a service call from a client
/// that is not using a proxy.
pub(crate) const REVERSE_PREFIX: &str = "/r/";

pub async fn serve(console: Arc<Console>, listener: TcpListener) {
    console.set_proxy_up(true);
    let slots = &console.proxy_slots;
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
                    if let Err(err) = handle(&console, sock).await {
                        eprintln!("{}", log_line(&err));
                    }
                });
            }
            Err(_) => {
                tokio::spawn(async move {
                    let client = Client {
                        stream: Box::new(sock),
                        series: &console.metrics.unmatched,
                    };
                    let _ =
                        write_text(client, 503, "too many requests", None, Decision::Busy).await;
                });
            }
        }
    }
}

/// What the proxy prints about a failed connection. A run of hex as long
/// as a session token is cut short, whatever the error says.
fn log_line(err: &str) -> String {
    format!("boopie proxy: {}", crate::util::scrub_hex_runs(err))
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

// One service response per connection. Record the final decision at the
// writer, not at policy evaluation (an approval or forward can still fail).
struct Client<'a> {
    stream: Box<dyn Stream>,
    series: &'a ServiceMetrics,
}

async fn receive_head(sock: &mut Client<'_>) -> Result<Option<Vec<u8>>, String> {
    let (status, message, decision) =
        match tokio::time::timeout(HEADER_DEADLINE, read_headers(&mut sock.stream)).await {
            Ok(Ok(buf)) => return Ok(Some(buf)),
            Ok(Err(HeadRead::TooLarge)) => (400, "headers are too large", Decision::BadRequest),
            Ok(Err(HeadRead::Closed)) => return Ok(None),
            Ok(Err(HeadRead::Failed(err))) => return Err(err),
            Err(_) => (408, "header read timed out", Decision::Timeout),
        };
    write_text_ref(sock, status, message, None, decision).await?;
    Ok(None)
}

async fn handle(console: &Console, stream: TcpStream) -> Result<(), String> {
    handle_stream(console, stream, None).await
}

// Only the peer-checked Unix listener supplies a credential out of band.
pub(super) async fn handle_stream(
    console: &Console,
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    process_token: Option<&str>,
) -> Result<(), String> {
    let mut sock = Client {
        stream: Box::new(stream),
        series: &console.metrics.unmatched,
    };
    let Some(mut buf) = receive_head(&mut sock).await? else {
        return Ok(());
    };
    let mut binding = None;
    if buf.starts_with(b"CONNECT ")
        && let Some(ca) = &console.interception
    {
        let Some((client, service)) =
            connect::accept(console, ca, sock, &buf, process_token).await?
        else {
            return Ok(());
        };
        sock = client;
        binding = Some(service);
        let Some(inner) = receive_head(&mut sock).await? else {
            return Ok(());
        };
        buf = inner;
    }
    let head_end = header_end(&buf).ok_or_else(|| "headers did not end".to_string())?;
    let rest = buf.split_off(head_end);
    let head = std::str::from_utf8(&buf).map_err(|_| "headers are not utf-8".to_string())?;
    let via = Via::of(head);
    let parsed = match parse_head(head, binding.as_ref(), process_token) {
        Ok(parsed) => parsed,
        Err(message) => {
            let (status, decision) = if message == "session token required" {
                (via.unauthenticated(), Decision::Unauthenticated)
            } else {
                (400, Decision::BadRequest)
            };
            write_text(sock, status, message, None, decision).await?;
            return Ok(());
        }
    };
    let body = match tokio::time::timeout(
        BODY_DEADLINE,
        read_body(&mut sock.stream, rest, parsed.content_length),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(message)) => {
            write_text(sock, 400, message, None, Decision::BadRequest).await?;
            return Ok(());
        }
        Err(_) => {
            write_text(sock, 408, "body read timed out", None, Decision::Timeout).await?;
            return Ok(());
        }
    };
    let (host, path, query) = match parsed.target {
        Target::Service { host, path, query } => (host, path, query),
        Target::Mcp { ref service } => {
            // Leave time for approval and a bounded upstream exchange, but
            // don't let a stalled reader hold a listener slot indefinitely.
            let deadline = console.approval_wait() + Duration::from_secs(45);
            return tokio::time::timeout(
                deadline,
                mcp::handle(console, sock, service.as_deref(), &parsed, &body),
            )
            .await
            .map_err(|_| "MCP response timed out".to_owned())?;
        }
        Target::Proxy { path } => {
            return agent_route(
                console,
                sock,
                &parsed.method,
                &path,
                &parsed.token,
                process_token.is_some(),
                &body,
            )
            .await;
        }
    };
    let request = Request {
        mcp: None,
        binding: binding.map(|service| service.config),
        via: parsed.via,
        method: parsed.method,
        host,
        path,
        query,
        token: parsed.token,
        process_bound: process_token.is_some(),
        headers: parsed.headers,
        body,
    };
    dispatch(console, sock, request).await
}

/// Agent routes answer locally. Only `request` can prompt an approver.
async fn agent_route(
    console: &Console,
    sock: Client<'_>,
    method: &str,
    path: &str,
    token: &str,
    process_bound: bool,
    body: &[u8],
) -> Result<(), String> {
    match (method, path) {
        ("GET", SESSION_ROUTE) => match console.session_report(token, path) {
            Ok(report) => write_json(sock, &report).await,
            Err(stop) => write_stop(sock, &stop, Via::Proxy).await,
        },
        ("POST", SSH_SIGN_ROUTE) => {
            ssh_sign_route(console, sock, token, process_bound, path, body, false).await
        }
        ("POST", GIT_SIGN_ROUTE) => {
            ssh_sign_route(console, sock, token, process_bound, path, body, true).await
        }
        ("POST", CHECK_ROUTE) => {
            let call = match check_target(body, token) {
                Ok(call) => call,
                Err(message) => {
                    return write_text(sock, 400, message, None, Decision::BadRequest).await;
                }
            };
            match console.check_call(token, path, &call.0, &call.1, &call.2) {
                Ok(report) => write_json(sock, &report).await,
                Err(stop) => write_stop(sock, &stop, Via::Proxy).await,
            }
        }
        ("POST", REQUEST_ROUTE) => request_window(console, sock, token, body).await,
        (_, SESSION_ROUTE | CHECK_ROUTE | REQUEST_ROUTE | SSH_SIGN_ROUTE | GIT_SIGN_ROUTE) => {
            write_text(
                sock,
                405,
                "method is not accepted",
                None,
                Decision::BadRequest,
            )
            .await
        }
        _ => write_text(sock, 404, "no such proxy route", None, Decision::NotFound).await,
    }
}

async fn ssh_sign_route(
    console: &Console,
    mut sock: Client<'_>,
    token: &str,
    process_bound: bool,
    route: &str,
    body: &[u8],
    git: bool,
) -> Result<(), String> {
    let request = if git {
        super::ssh::SshRequest::git_from_json(body)
    } else {
        super::ssh::SshRequest::login_from_json(body)
    };
    let request = match request {
        Ok(request) => request,
        Err(message) => {
            return write_text(sock, 400, message, None, Decision::BadRequest).await;
        }
    };
    match console.start_ssh(token, process_bound, route, request) {
        super::ssh::SshStart::Stop(stop) => write_stop(sock, &stop, Via::Proxy).await,
        super::ssh::SshStart::Sign(job) => match console.ssh_signature(&job, false, route, None).await
        {
            Ok(reply) => write_json(sock, &reply).await,
            Err(stop) => write_stop(sock, &stop, Via::Proxy).await,
        },
        super::ssh::SshStart::Hold(hold, job) => {
            let SshHoldNow {
                deadline,
                approval_id,
                rx,
            } = hold;
            let mut extra = [0u8; 1];
            let decision = tokio::select! {
                result = tokio::time::timeout(deadline.saturating_duration_since(std::time::Instant::now()), rx) => result,
                _ = sock.stream.read(&mut extra), if console.schedule.scheduled() => {
                    console.cancel_pending(&mut super::lock(&console.inner), "request_ended", |p| p.id == approval_id);
                    return Ok(());
                }
            };
            let proof = match decision {
                Ok(Ok(Some(proof))) => proof,
                Ok(Ok(None)) => {
                    return write_text(sock, 403, "denied", None, Decision::ApprovalDenied).await;
                }
                Ok(Err(_)) | Err(_) => {
                    console.note_timeout(&approval_id);
                    return write_text(
                        sock,
                        403,
                        "approval timed out",
                        None,
                        Decision::ApprovalTimeout,
                    )
                    .await;
                }
            };
            match console
                .ssh_signature(&job, true, route, Some(&proof))
                .await
            {
                Ok(reply) => write_json(sock, &reply).await,
                Err(stop) => write_stop(sock, &stop, Via::Proxy).await,
            }
        }
    }
}

async fn request_window(
    console: &Console,
    mut sock: Client<'_>,
    token: &str,
    body: &[u8],
) -> Result<(), String> {
    // A derived struct alone would also accept a positional array.
    #[derive(serde::Deserialize)]
    struct Input(
        #[serde(deserialize_with = "super::config::object")] crate::agent_api::ElevationRequest,
    );
    let Ok(Input(input)) = serde_json::from_slice(body) else {
        return write_text(
            sock,
            400,
            "invalid window request",
            None,
            Decision::BadRequest,
        )
        .await;
    };
    let super::elevation::Wait { id, deadline, rx } = match console.request_window(token, input) {
        Ok(wait) => wait,
        Err(stop) => return write_stop(sock, &stop, Via::Proxy).await,
    };
    let mut extra = [0; 1];
    let result = tokio::select! {
        biased;
        _ = sock.stream.read(&mut extra) => {
            console.cancel_pending(&mut super::lock(&console.inner), "request_ended", |p| p.id == id);
            return Ok(());
        }
        result = tokio::time::timeout_at(deadline.into(), rx) => result,
    };
    match result {
        Ok(Ok(Some(report))) => write_json(sock, &report).await,
        Ok(Ok(None)) => {
            write_text(
                sock,
                403,
                "denied or cancelled",
                None,
                Decision::ApprovalDenied,
            )
            .await
        }
        _ => {
            console.note_timeout(&id);
            write_text(
                sock,
                403,
                "approval timed out",
                None,
                Decision::ApprovalTimeout,
            )
            .await
        }
    }
}

/// The method, host, and path a check asks about, parsed exactly as the
/// proxy parses a request line, so a check sees what the call would.
fn check_target(body: &[u8], token: &str) -> Result<(String, String, String), &'static str> {
    if body.is_empty() || body.len() > MAX_CHECK_BODY {
        return Err("send a JSON body of at most 4096 bytes");
    }
    let request: CheckRequest =
        serde_json::from_slice(body).map_err(|_| "send {\"method\": ..., \"url\": ...}")?;
    if !proxy_method(&request.method) {
        return Err("method is not accepted");
    }
    let (host, path) = call_target(&request.url)?;
    reject_token_in_url(&request.url, token)?;
    Ok((request.method, host, path))
}

/// The host and path policy sees for `http://<service-host>/<path>`, parsed
/// as a request line is. The check route and `boopie config test` both use
/// this, so neither can accept a URL the proxy would refuse.
pub(super) fn call_target(url: &str) -> Result<(String, String), &'static str> {
    if !safe_token(url) {
        return Err("the proxy only accepts an absolute http:// URL");
    }
    let (host, path, _query) = parse_target(url)?;
    Ok((host, path))
}

pub(super) fn proxy_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    )
}

/// How the client reached the proxy, which decides where it puts the
/// session token and how a refusal of that token reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// Absolute-form `http://<service-host>/<path>`, or a `/.boopie/`
    /// route: the client knows it is talking to a proxy, and sends
    /// `Proxy-Authorization`.
    Proxy,
    /// Origin-form `/r/<service-host>/<path>` or `/mcp/<service>`: the
    /// client is talking directly to the listener and sends `Authorization`.
    Reverse,
}

impl Via {
    /// Read from the request line alone, so a request refused while its
    /// headers are parsed is still answered the way its client expects.
    fn of(head: &str) -> Self {
        let target = head
            .split("\r\n")
            .next()
            .and_then(|line| line.split(' ').nth(1));
        if target.is_some_and(|target| {
            target.starts_with(REVERSE_PREFIX)
                || target == mcp::ROOT
                || target.starts_with(mcp::PREFIX)
        }) {
            Self::Reverse
        } else {
            Self::Proxy
        }
    }

    /// The header that carries `Bearer <session>`.
    fn bearer_header(self) -> &'static str {
        match self {
            Self::Proxy => "proxy-authorization",
            Self::Reverse => "authorization",
        }
    }

    /// A client that is not using a proxy gets 401, not 407.
    fn unauthenticated(self) -> u16 {
        match self {
            Self::Proxy => 407,
            Self::Reverse => 401,
        }
    }

    fn status(self, status: u16) -> u16 {
        if status == 407 {
            self.unauthenticated()
        } else {
            status
        }
    }
}

enum Target {
    /// `http://<service-host>/<path>` or `/r/<service-host>/<path>`: a call
    /// to forward.
    Service {
        host: String,
        path: String,
        query: String,
    },
    /// An origin-form path under `/.boopie/`: a question for the proxy.
    Proxy {
        path: String,
    },
    Mcp {
        service: Option<String>,
    },
}

struct Head {
    via: Via,
    method: String,
    target: Target,
    token: String,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
}

pub(super) struct Request {
    via: Via,
    pub(super) mcp: Option<mcp::Exchange>,
    pub(super) binding: Option<Arc<super::TrustConfig>>,
    pub(super) method: String,
    pub(super) host: String,
    pub(super) path: String,
    pub(super) query: String,
    pub(super) token: String,
    pub(super) process_bound: bool,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

/// Body predicates require a single, unambiguous UTF-8 JSON representation.
/// Other calls keep the proxy's usual media type and encoding behavior.
pub(super) fn json_representation(headers: &[(String, String)]) -> bool {
    if headers
        .iter()
        .any(|(name, _)| name == "content-transfer-encoding")
    {
        return false;
    }
    let mut types = headers.iter().filter(|(name, _)| name == "content-type");
    let Some((_, value)) = types.next() else {
        return false;
    };
    if types.next().is_some()
        || !utf8_media_type(value).is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
    {
        return false;
    }
    let mut encodings = headers
        .iter()
        .filter(|(name, _)| name == "content-encoding");
    encodings
        .next()
        .is_none_or(|(_, v)| v.eq_ignore_ascii_case("identity"))
        && encodings.next().is_none()
}

fn utf8_media_type(value: &str) -> Option<&str> {
    let mut parts = value.split(';').map(str::trim);
    let media = parts.next()?;
    if let Some(param) = parts.next() {
        let (key, charset) = param.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case("charset")
            || !["utf-8", "\"utf-8\""]
                .iter()
                .any(|v| charset.trim().eq_ignore_ascii_case(v))
            || parts.next().is_some()
        {
            return None;
        }
    }
    Some(media)
}

async fn dispatch<'a>(
    console: &'a Console,
    mut sock: Client<'a>,
    request: Request,
) -> Result<(), String> {
    let (start, series) = console.start_metered(&request);
    sock.series = series;
    let Request {
        mcp,
        binding,
        via,
        method,
        host: _,
        path,
        query,
        headers,
        body,
        token: _,
        process_bound: _,
    } = request;
    let permit = match start {
        Start::Stop(stop) => return write_stop(sock, &stop, via).await,
        Start::Forward(permit) => permit,
        Start::Hold(hold) => {
            let HoldNow {
                deadline,
                approval_id,
                rx,
                original,
            } = hold;
            // This connection carries only one request. Do not ring a backup
            // for a caller that hung up while the request was held.
            let mut extra = [0u8; 1];
            let decision = tokio::select! {
                result = tokio::time::timeout(deadline.saturating_duration_since(std::time::Instant::now()), rx) => result,
                _ = sock.stream.read(&mut extra), if mcp.is_some() || console.schedule.scheduled() => {
                    console.cancel_pending(&mut super::lock(&console.inner), "request_ended", |p| p.id == approval_id);
                    return Ok(());
                }
            };
            let proof = match decision {
                Ok(Ok(Some(proof))) => proof,
                Ok(Ok(None)) => {
                    return write_text(sock, 403, "denied", None, Decision::ApprovalDenied).await;
                }
                Ok(Err(_)) | Err(_) => {
                    console.note_timeout(&approval_id);
                    return write_text(
                        sock,
                        403,
                        "approval timed out",
                        None,
                        Decision::ApprovalTimeout,
                    )
                    .await;
                }
            };
            match console.release_bound(&approval_id, proof, binding.as_ref(), Some(&original)) {
                Ok(permit) => permit,
                Err(stop) => return write_stop(sock, &stop, via).await,
            }
        }
    };
    let output = match mcp {
        Some(rpc) if matches!(rpc.operation, mcp::Operation::Http { .. }) => {
            Some((rpc.id, rpc.client.expect("client scrubber for HTTP tool")))
        }
        Some(rpc) => return mcp::finish(console, sock, rpc, &permit, &path, body).await,
        None => None,
    };
    forward(
        console,
        &mut sock,
        Upstream {
            output,
            via,
            permit: &permit,
            method: &method,
            path: &path,
            query: &query,
            headers: &headers,
            body: &body,
        },
    )
    .await
}

struct Upstream<'a> {
    output: Option<(serde_json::Value, scrub::Scrubber)>,
    via: Via,
    permit: &'a ForwardNow,
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a [(String, String)],
    body: &'a [u8],
}

/// The issuer sees the final filtered request (including the exact body to
/// sign). Only OAuth needs to keep a cache identity for a possible 401.
async fn authenticate(
    console: &Console,
    permit: &ForwardNow,
    request: &mut reqwest::Request,
    path: &str,
    query: &str,
) -> Result<(Issued, Option<Arc<zeroize::Zeroizing<String>>>), CredentialError> {
    let injection = &permit.injection;
    let credential = &injection.credential;
    if let super::Source::Mint(issuer) = &credential.source {
        return issuer
            .issue(console, permit, request)
            .await
            .map(|issued| (issued, None));
    }
    let value = console
        .scalar_value(credential, &permit.session_id)
        .await
        .map_err(CredentialError::Unavailable)?;
    if permit.evidence.mcp.is_some()
        && (value.len() < scrub::MIN_VALUE_LEN || **value != value.trim())
    {
        return Err(CredentialError::Unavailable(
            "credential unsuitable for MCP".into(),
        ));
    }
    let placed = placement::place(&credential.placement, &value, path, query)
        .map_err(|reason| CredentialError::Unavailable(reason.into()))?;
    let url = zeroize::Zeroizing::new(upstream_url(
        &injection.scheme,
        &injection.host,
        &placed.path,
        &placed.query,
    ));
    *request.url_mut() = reqwest::Url::parse(&url)
        .ok()
        .filter(|u| u.path() == placed.path.as_str())
        .ok_or_else(|| CredentialError::Unavailable("the secret does not fit the path".into()))?;
    if let Some((name, value)) = placed.header {
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| CredentialError::Unavailable("invalid credential header".into()))?;
        request.headers_mut().insert(name, value);
    }
    let scrubber = scrub::Scrubber::new(&credential.placement, &value, injection.scrub_patterns);
    let oauth = matches!(credential.source, super::Source::OAuth(_)).then_some(value);
    Ok((
        Issued::Forward {
            scrubber,
            expires: u64::MAX,
            revoke: None,
        },
        oauth,
    ))
}

async fn forward(
    console: &Console,
    sock: &mut Client<'_>,
    upstream: Upstream<'_>,
) -> Result<(), String> {
    let Upstream {
        output,
        via,
        permit,
        method,
        path,
        query,
        headers,
        body,
    } = upstream;
    let session_id = &permit.session_id;
    let injection = &permit.injection;
    let url = upstream_url(&injection.scheme, &injection.host, path, query);
    if !parsed_url_has_path(&url, path) {
        return write_text_ref(
            sock,
            400,
            "path is not accepted",
            None,
            Decision::BadRequest,
        )
        .await;
    }
    let verb = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| "method is not accepted".to_string())?;
    if !console.fence(permit, method, path) {
        return write_text_ref(
            sock,
            403,
            "access changed before credential lookup",
            None,
            Decision::Denied,
        )
        .await;
    }
    let credential = &injection.credential;
    let mut builder = console.http().request(verb, url.as_str());
    if injection.spend.is_some() {
        // Non-streaming completions may take longer than the normal 30s.
        builder = builder.timeout(Duration::from_secs(180));
    }
    for (name, value) in headers {
        if forward_request_header(name, credential.header()) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    // A compressed answer could not be checked for the value.
    builder = builder.header("accept-encoding", "identity");
    if !body.is_empty() {
        builder = builder.body(body.to_vec());
    }
    let Ok(mut request) = builder.build() else {
        return write_text_ref(
            sock,
            400,
            "invalid upstream request",
            None,
            Decision::BadRequest,
        )
        .await;
    };
    let (issued, oauth) = match authenticate(console, permit, &mut request, path, query).await {
        Ok(result) => result,
        Err(CredentialError::Denied) => {
            return write_text_ref(
                sock,
                403,
                "access changed before issuance",
                None,
                Decision::Denied,
            )
            .await;
        }
        Err(CredentialError::BadRequest(reason)) => {
            return write_text_ref(sock, 400, reason, None, Decision::BadRequest).await;
        }
        Err(CredentialError::Busy) => {
            return write_text_ref(sock, 503, "credential issuers busy", None, Decision::Busy)
                .await;
        }
        Err(CredentialError::Unavailable(err)) => {
            console.note_credential_error(session_id, injection, &err);
            return write_text_ref(
                sock,
                502,
                "credential unavailable",
                None,
                Decision::CredentialUnavailable,
            )
            .await;
        }
    };
    let (scrubber, expires, revoke) = match issued {
        Issued::Certificate { public, expires } => {
            if output.is_some() {
                return write_text_ref(sock, 403, "not an HTTP service", None, Decision::Denied)
                    .await;
            }
            let Some(super::Dispatch {
                guard: _dispatch,
                alerts,
                ..
            }) = console
                .register_dispatch(permit, method, path, Some(expires))
                .and_then(super::Dispatch::before_send)
            else {
                return write_text_ref(
                    sock,
                    403,
                    "access changed before delivery",
                    None,
                    Decision::Denied,
                )
                .await;
            };
            sock.series.forwarded.inc();
            console.enqueue_anomalies(alerts);
            return write_response(
                &mut sock.stream,
                200,
                "OK",
                &[
                    ("cache-control".into(), "no-store".into()),
                    ("content-type".into(), "text/plain".into()),
                ],
                public.as_bytes(),
            )
            .await;
        }
        Issued::Forward {
            scrubber,
            expires,
            revoke,
        } => (scrubber, expires, revoke),
    };
    #[cfg(test)]
    console.before_dispatch().await;
    let registered = console.register_dispatch(permit, method, path, Some(expires));
    #[cfg(test)]
    if registered.is_some() {
        let barrier = super::lock(&console.after_registration).take();
        if let Some((ready, resume)) = barrier {
            let _ = ready.send(());
            let _ = resume.await;
        }
    }
    // Cancel queued work if revocation won the race. Otherwise the guard
    // keeps revoke waiting through execute, up to the upstream headers.
    let Some(super::Dispatch {
        guard: dispatch,
        alerts,
        reservation,
    }) = registered.and_then(super::Dispatch::before_send)
    else {
        if let Some(revoke) = revoke {
            revoke.send(console.http()).await;
        }
        return write_text_ref(
            sock,
            403,
            "access changed before the call was sent",
            None,
            Decision::Denied,
        )
        .await;
    };
    // Poll the send first, even if it fails immediately. The second branch
    // only tries the queue once; it never waits for capacity or reporting.
    let timer = sock.series.duration.timer();
    let (result, ()) = tokio::join!(biased; console.http().execute(request), async { console.enqueue_anomalies(alerts) });
    drop(dispatch);
    if let Some(revoke) = revoke {
        revoke.send(console.http()).await;
    }
    let mut response = match result {
        Ok(response) => response,
        Err(error) => {
            // No redirects or retries: a failed connection could not have
            // carried this request. Ambiguous failures still settle unknown.
            if error.is_connect()
                && let Some(reservation) = reservation
            {
                reservation.cancel_unsent();
            }
            return write_text_ref(sock, 502, "upstream failed", None, Decision::UpstreamError)
                .await;
        }
    };
    sock.series.response(response.status().as_u16());
    if response.status() == reqwest::StatusCode::UNAUTHORIZED
        && let (super::Source::OAuth(app), Some(value)) = (&credential.source, oauth)
    {
        console.reject_oauth_access(app, &value);
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        return write_text_ref(
            sock,
            502,
            "upstream response is too large",
            None,
            Decision::UpstreamError,
        )
        .await;
    }
    let status = response.status();
    let note = ResponseNote {
        session_id,
        injection,
        method,
        path,
        status: status.as_u16(),
    };
    // A slice can split a credential across responses, leaving no complete
    // match for the scrubber. Refuse unsolicited ranges, even on a 200.
    if status == reqwest::StatusCode::PARTIAL_CONTENT || ranged(response.headers()) {
        console.note_response_refused(note, "partial_content");
        return write_text_ref(
            sock,
            502,
            "upstream response is partial, so boopie cannot check it",
            None,
            Decision::UpstreamError,
        )
        .await;
    }
    let mut out_headers = zeroize::Zeroizing::new(Vec::new());
    for (name, value) in response.headers().iter().filter(|_| output.is_none()) {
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
        let value = if via == Via::Reverse && name == "location" {
            let Some(value) = reverse_location(value, &injection.scheme, &injection.host) else {
                continue;
            };
            value
        } else {
            value.to_string()
        };
        out_headers.push((name.to_string(), value));
        if out_headers.len() > MAX_HEADERS {
            return write_text_ref(
                sock,
                502,
                "upstream response is too large",
                None,
                Decision::UpstreamError,
            )
            .await;
        }
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if bytes.len().saturating_add(chunk.len()) > MAX_BODY {
                    return write_text_ref(
                        sock,
                        502,
                        "upstream response is too large",
                        None,
                        Decision::UpstreamError,
                    )
                    .await;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => {
                return write_text_ref(sock, 502, "upstream failed", None, Decision::UpstreamError)
                    .await;
            }
        }
    }
    drop(timer);
    // HEAD and 304 can describe an encoded representation without sending it.
    if !bytes.is_empty() && encoded(response.headers()) {
        console.note_response_refused(note, "content_encoding");
        return write_text_ref(
            sock,
            502,
            "upstream response is compressed, so boopie cannot check it",
            None,
            Decision::UpstreamError,
        )
        .await;
    }
    // Only the original, fully buffered upstream response is evidence. The
    // client may have disconnected; settle before attempting any delivery.
    if reservation.is_some_and(|r| !r.finish(&bytes)) {
        return write_text_ref(
            sock,
            502,
            "cannot account for upstream usage",
            None,
            Decision::UpstreamError,
        )
        .await;
    }
    if let Some(output) = output {
        return mcp::tools::respond(
            console,
            sock,
            note,
            response.headers(),
            bytes,
            output,
            scrubber,
        )
        .await;
    }
    drop(response);
    let permit = SCRUB_SLOTS
        .acquire()
        .await
        .expect("scrub slots never close");
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut found = scrub::Redactions::default();
        out_headers.retain_mut(|(name, value)| {
            // Never forward or record a name containing a match. Dropping
            // the field also removes its value, so count the drop once.
            if scrubber.drop_header(name, &mut found) {
                name.zeroize();
                value.zeroize();
                return false;
            }
            if let Some(clean) = scrubber.scrub(value.as_bytes(), &mut found) {
                value.zeroize();
                *value = String::from_utf8(clean).expect("ASCII response header");
                found.changed_header(name);
            }
            true
        });
        if let Some(clean) = scrubber.scrub(&bytes, &mut found) {
            bytes.zeroize();
            *bytes = clean;
            // A digest of the upstream body does not match the copy sent on.
            out_headers.retain(|(name, _)| !body_digest(name));
        }
        (out_headers, bytes, found)
    })
    .await;
    let Ok((mut out_headers, bytes, found)) = result else {
        return write_text_ref(sock, 502, "upstream failed", None, Decision::UpstreamError).await;
    };
    if found.total() > 0 {
        console.note_scrubbed(note, &found);
        out_headers.push((REDACTED_HEADER.to_string(), found.total().to_string()));
    }
    sock.series.forwarded.inc();
    let reason = status.canonical_reason().unwrap_or("OK");
    write_response(
        &mut sock.stream,
        status.as_u16(),
        reason,
        &out_headers,
        &bytes,
    )
    .await
}

/// Where a redirect from the service sends a `/r/` client: back through
/// this route. A client that followed an absolute URL would leave the
/// proxy, and some send their `Authorization` header (the session token)
/// along. The service's own origin and an absolute path are rewritten
/// under `/r/<host>`. A relative reference stays on the proxy as it is.
/// Any other absolute URL is dropped.
fn reverse_location(value: &str, scheme: &str, host: &str) -> Option<String> {
    if value.contains('\\') || value.starts_with("//") {
        return None;
    }
    if value.starts_with('/') {
        return Some(format!("{REVERSE_PREFIX}{host}{value}"));
    }
    let origin = format!("{scheme}://{host}");
    if let Some(head) = value.get(..origin.len())
        && head.eq_ignore_ascii_case(&origin)
    {
        let rest = &value[origin.len()..];
        return match rest.bytes().next() {
            None => Some(format!("{REVERSE_PREFIX}{host}/")),
            Some(b'/') => Some(format!("{REVERSE_PREFIX}{host}{rest}")),
            Some(b'?' | b'#') => Some(format!("{REVERSE_PREFIX}{host}/{rest}")),
            Some(_) => None,
        };
    }
    let scheme_end = value.find([':', '/', '?', '#']);
    if scheme_end.is_some_and(|i| value.as_bytes()[i] == b':') {
        return None;
    }
    Some(value.to_string())
}

fn body_digest(name: &str) -> bool {
    matches!(
        name,
        "content-md5" | "digest" | "content-digest" | "repr-digest"
    )
}

fn ranged(headers: &reqwest::header::HeaderMap) -> bool {
    headers.contains_key("content-range")
        || headers.get_all("content-type").iter().any(|value| {
            value.as_bytes().split(|&b| b == b',').any(|part| {
                part.split(|&b| b == b';').next().is_some_and(|ty| {
                    ty.trim_ascii()
                        .eq_ignore_ascii_case(b"multipart/byteranges")
                })
            })
        })
}

/// True when the body is in a coding other than identity (or chunked, for
/// the transfer). The proxy asks for identity, so this is an upstream that
/// compressed anyway. A coding that is not readable text counts as one.
fn encoded(headers: &reqwest::header::HeaderMap) -> bool {
    let other = |name: &str, plain: &[&str]| {
        headers.get_all(name).iter().any(|value| {
            value.to_str().map_or(true, |text| {
                text.split(',')
                    .map(|coding| coding.trim().to_ascii_lowercase())
                    .any(|coding| !coding.is_empty() && !plain.contains(&coding.as_str()))
            })
        })
    };
    other("content-encoding", &["identity"]) || other("transfer-encoding", &["identity", "chunked"])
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

pub(super) fn forward_request_header(name: &str, credential: Option<&str>) -> bool {
    !is_hop(name)
        && !is_provenance(name)
        && name != "host"
        && name != "content-length"
        && !matches!(name, "accept-encoding" | "range" | "if-range")
        && credential.is_none_or(|header| name != header)
        && name != "x-http-method-override"
        && name != "x-original-url"
        && name != "x-rewrite-url"
}

/// Headers that a proxy, CDN, or login gate sets to tell the next hop who the
/// client is, which host or scheme it asked for, or which user it signed in
/// as. Only a hop that saw the client can say those things, and boopie does
/// not send them, so a client copy is a claim no one checked. An upstream
/// that trusts the hop in front of it would believe the claim. `name` is
/// already lowercase.
fn is_provenance(name: &str) -> bool {
    const PREFIXES: &[&str] = &["x-forwarded-", "x-auth-request-"];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || matches!(
            name,
            "forwarded"
                | "via"
                | "x-forwarded"
                | "x-real-ip"
                | "x-client-ip"
                | "client-ip"
                | "true-client-ip"
                | "cf-connecting-ip"
                | "cf-connecting-ipv6"
                | "fastly-client-ip"
                | "x-cluster-client-ip"
                | "x-original-forwarded-for"
                | "x-originating-ip"
                | "x-remote-ip"
                | "x-remote-addr"
                | "x-envoy-external-address"
                | "x-envoy-internal"
                | "x-azure-clientip"
                | "x-azure-socketip"
                | "x-host"
                | "x-original-host"
                | "x-http-host-override"
                | "x-original-uri"
                | "x-approver-email"
                | "remote-user"
                | "remote-email"
                | "remote-groups"
                | "remote-name"
                | "x-remote-user"
        )
}

fn forward_response_header(name: &str) -> bool {
    !is_hop(name)
        && name != "content-length"
        && name != "set-cookie"
        && name != DECISION_HEADER
        && name != REDACTED_HEADER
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

async fn read_headers(sock: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, HeadRead> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(end) = header_end(&buf) {
            return if end <= MAX_HEAD {
                Ok(buf)
            } else {
                Err(HeadRead::TooLarge)
            };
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

fn parse_head(
    head: &str,
    binding: Option<&connect::Binding>,
    process_token: Option<&str>,
) -> Result<Head, &'static str> {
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
    if !proxy_method(method) {
        if method == "CONNECT" {
            return Err("boopie does not tunnel; call the service as http://<host>/<path>");
        }
        return Err("method is not accepted");
    }
    let raw_target = target;
    let (target, via) = if let Some(service) = binding {
        if version != "HTTP/1.1"
            || !target.starts_with('/')
            || target.starts_with(ROUTE_PREFIX)
            || target.starts_with(REVERSE_PREFIX)
            || target == "/metrics"
        {
            return Err("expected a service path over HTTP/1.1");
        }
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if !valid_query(query) {
            return Err("query is not accepted");
        }
        let host = service.host.clone();
        let path = normalize_path(&host, path, query)?;
        (
            Target::Service {
                host,
                path,
                query: query.into(),
            },
            Via::Proxy,
        )
    } else if target.starts_with(ROUTE_PREFIX) || target == "/metrics" {
        if target.len() > 64 || !target.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("no such proxy route");
        }
        let target = Target::Proxy {
            path: target.to_string(),
        };
        (target, Via::Proxy)
    } else if target == mcp::ROOT || target.starts_with(mcp::PREFIX) {
        let service = target.strip_prefix(mcp::PREFIX);
        if service.is_some_and(|s| !crate::secrets::valid_name(s)) || version != "HTTP/1.1" {
            return Err("invalid MCP target");
        }
        (
            Target::Mcp {
                service: service.map(str::to_owned),
            },
            Via::Reverse,
        )
    } else if let Some(rest) = target.strip_prefix(REVERSE_PREFIX) {
        let (host, path, query) = parse_reverse(rest)?;
        (Target::Service { host, path, query }, Via::Reverse)
    } else if target.starts_with('/') {
        return Err("send an absolute http:// URL, or /r/<service-host>/<path>");
    } else {
        let (host, path, query) = parse_target(target)?;
        (Target::Service { host, path, query }, Via::Proxy)
    };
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
        if matches!(target, Target::Mcp { .. })
            && (name.trim() != name || value.contains(['\r', '\n']))
        {
            return Err("bad header");
        }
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
            if n > MAX_BODY
                || (raw_target == REQUEST_ROUTE && n > MAX_REQUEST_BODY)
                || (raw_target == SSH_SIGN_ROUTE && n > MAX_SSH_SIGN_BODY)
                || (raw_target == GIT_SIGN_ROUTE && n > MAX_GIT_SIGN_BODY)
            {
                return Err("body is too large");
            }
            content_length = Some(n);
        }
        if headers.len() >= MAX_HEADERS {
            return Err("too many headers");
        }
        headers.push((name, value.to_string()));
    }
    if matches!(target, Target::Mcp { .. }) {
        mcp::check_headers(&headers)?;
    }
    let token = if let Some(service) = binding {
        service.check_headers(&headers)?;
        service.token.clone()
    } else if let Some(token) = process_token {
        if via != Via::Proxy
            || !matches!(target, Target::Service { .. })
            || headers.iter().any(|(name, _)| {
                matches!(
                    name.as_str(),
                    "proxy-authorization" | "authorization" | "x-boopie-session"
                )
            })
        {
            return Err("expected a service request without credentials");
        }
        token.to_owned()
    } else {
        session_token(&headers, via)?
    };
    reject_token_in_url(raw_target, &token)?;
    if via == Via::Reverse {
        headers.retain(|(name, _)| name != "authorization");
    }
    Ok(Head {
        via,
        method: method.to_string(),
        target,
        token,
        headers,
        content_length,
    })
}

/// Check both the original URL and a single decoding of unreserved bytes.
/// Do this before policy, including for check requests whose query is then
/// discarded. Never echo the offending URL or pass it on to another host.
fn reject_token_in_url(url: &str, token: &str) -> Result<(), &'static str> {
    let contains_token = |text: &str| {
        text.as_bytes()
            .windows(token.len())
            .any(|part| part.eq_ignore_ascii_case(token.as_bytes()))
    };
    if contains_token(url) || (url.contains('%') && contains_token(&decode_unreserved(url))) {
        return Err("the session token is not accepted in the URL");
    }
    Ok(())
}

/// The token from exactly one of the bearer header for `via` and
/// `X-Boopie-Session`. On `/r/`, `Authorization` is boopie's: a second
/// header for the service is refused rather than guessed at.
fn session_token(headers: &[(String, String)], via: Via) -> Result<String, &'static str> {
    let mut bearer = None;
    let mut alt = None;
    for (name, value) in headers {
        if name == via.bearer_header() {
            if bearer.is_some() {
                return Err("one authorization header");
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
                return Err(match via {
                    Via::Proxy => "proxy authorization must be Bearer",
                    Via::Reverse => "authorization must be Bearer <session token>",
                });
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

/// `<host>/<path>?<query>`, what follows `/r/`. The host is the first
/// segment and is checked as an absolute-form authority is. The rest is
/// checked as an absolute-form path is, so a `.` or `..` segment (encoded
/// or not), `//`, `%2f`, `%5c`, or a backslash cannot climb out of
/// `/r/<host>/` to another host.
fn parse_reverse(rest: &str) -> Result<(String, String, String), &'static str> {
    if rest.starts_with("http:") || rest.starts_with("https:") {
        return Err("send /r/<service-host>/<path>, with no scheme");
    }
    parse_target(&format!("http://{rest}"))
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

pub(super) fn decode_unreserved(text: &str) -> String {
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
    sock: &mut (impl AsyncRead + Unpin),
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

async fn write_stop(sock: Client<'_>, stop: &Stop, via: Via) -> Result<(), String> {
    write_text(
        sock,
        via.status(stop.status),
        &stop.message,
        stop.retry_after,
        stop.decision,
    )
    .await
}

async fn write_json<T: serde::Serialize>(mut sock: Client<'_>, value: &T) -> Result<(), String> {
    let body = serde_json::to_vec(value).map_err(|_| "cannot encode the reply".to_string())?;
    let headers = [
        ("content-type".to_string(), "application/json".to_string()),
        ("cache-control".to_string(), "no-store".to_string()),
    ];
    write_response(&mut sock.stream, 200, "OK", &headers, &body).await
}

async fn write_text(
    mut sock: Client<'_>,
    status: u16,
    message: &str,
    retry_after: Option<u64>,
    decision: Decision,
) -> Result<(), String> {
    write_text_ref(&mut sock, status, message, retry_after, decision).await
}

/// A response the proxy writes itself, so it always says why.
async fn write_text_ref(
    sock: &mut Client<'_>,
    status: u16,
    message: &str,
    retry_after: Option<u64>,
    decision: Decision,
) -> Result<(), String> {
    sock.series.decision(decision);
    let mut headers = vec![
        (
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ),
        (DECISION_HEADER.to_string(), decision.as_str().to_string()),
    ];
    if let Some(secs) = retry_after {
        headers.push(("retry-after".to_string(), secs.to_string()));
    }
    if status == 407 {
        headers.push(("proxy-authenticate".to_string(), "Bearer".to_string()));
    }
    if status == 401 {
        headers.push(("www-authenticate".to_string(), "Bearer".to_string()));
    }
    write_response(
        &mut sock.stream,
        status,
        reason(status),
        &headers,
        message.as_bytes(),
    )
    .await
}

async fn write_response(
    sock: &mut (impl AsyncWrite + Unpin),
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
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        407 => "Proxy Authentication Required",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

#[cfg(test)]
mod https_tests;

#[cfg(test)]
mod tests {
    mod issuer;
    mod mcp;

    mod anomalies;
    mod elevation;
    mod spend;

    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use std::collections::HashMap;

    use zeroize::Zeroizing;

    use super::*;
    use crate::console::config::TrustConfig;
    use crate::console::{Console, OpenOpts};
    use crate::push::{Notifier, Recorder};
    use crate::secret_store::SecretSource;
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
            Some("authorization")
        ));
        assert!(!forward_request_header("x-original-url", None));
        assert!(!forward_request_header(
            "x-rewrite-url",
            Some("authorization")
        ));
        assert!(!forward_request_header(
            "authorization",
            Some("authorization")
        ));
        assert!(forward_request_header("authorization", None));
        assert!(!forward_response_header("set-cookie"));
    }

    /// Client-claimed provenance headers, as `parse_head` stores them.
    const PROVENANCE: &[&str] = &[
        "forwarded",
        "via",
        "x-forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-prefix",
        "x-forwarded-port",
        "x-forwarded-server",
        "x-forwarded-user",
        "x-forwarded-email",
        "x-forwarded-access-token",
        "x-real-ip",
        "x-client-ip",
        "client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "fastly-client-ip",
        "x-cluster-client-ip",
        "x-original-forwarded-for",
        "x-originating-ip",
        "x-remote-ip",
        "x-remote-addr",
        "x-envoy-external-address",
        "x-envoy-internal",
        "x-azure-clientip",
        "x-azure-socketip",
        "x-host",
        "x-original-host",
        "x-http-host-override",
        "x-original-uri",
        "x-auth-request-user",
        "x-auth-request-email",
        "x-approver-email",
        "remote-user",
        "remote-email",
        "remote-groups",
        "remote-name",
        "x-remote-user",
    ];

    #[test]
    fn provenance_headers_are_not_forwarded() {
        for name in PROVENANCE {
            for credential in [Some("authorization"), Some("x-api-key"), None] {
                assert!(
                    !forward_request_header(name, credential),
                    "{name} would be forwarded with {credential:?}"
                );
            }
        }
        for name in [
            "accept",
            "content-type",
            "user-agent",
            "x-from-agent",
            "x-api-version",
            "idempotency-key",
            "forwarded-by-agent",
            "x-forwardedish",
        ] {
            assert!(
                forward_request_header(name, Some("authorization")),
                "{name} would be dropped"
            );
        }
    }

    /// `parse_head` only accepts lowercase letters, digits, and `-` once
    /// lowercased, so a mixed-case or underscore spelling cannot slip past
    /// the exact-name checks.
    #[test]
    fn provenance_spellings_are_lowercased_or_refused() {
        let token = "a".repeat(64);
        let head = format!(
            "GET http://api.example.com/v1 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\
X-FORWARDED-FOR: 1.2.3.4\r\nX-Real-Ip : 1.2.3.4\r\nForwarded: for=1.2.3.4\r\n\r\n"
        );
        let parsed = parse_head(&head, None, None).expect("head");
        let names: Vec<&str> = parsed.headers.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"x-forwarded-for"), "{names:?}");
        assert!(names.contains(&"x-real-ip"), "{names:?}");
        assert!(names.contains(&"forwarded"), "{names:?}");
        for (name, _) in &parsed.headers {
            if name != "proxy-authorization" {
                assert!(!forward_request_header(name, None), "{name}");
            }
        }
        let underscore = format!(
            "GET http://api.example.com/v1 HTTP/1.1\r\nProxy-Authorization: Bearer {token}\r\n\
X_Forwarded_For: 1.2.3.4\r\n\r\n"
        );
        assert!(parse_head(&underscore, None, None).is_err());
    }

    struct Running {
        console: Arc<Console>,
        push: Arc<Recorder>,
        proxy: std::net::SocketAddr,
        hits: Arc<AtomicUsize>,
        seen: Seen,
        token: String,
        port: u16,
        creds: std::path::PathBuf,
        state: std::path::PathBuf,
        id: String,
    }

    /// What the test upstream received, one entry per request, in the
    /// shape of its echo body. The agent's copy of that echo is scrubbed, so
    /// the tests read the upstream's copy to see what was injected.
    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    fn last_seen(seen: &Seen) -> String {
        seen.lock()
            .expect("seen")
            .last()
            .cloned()
            .expect("the upstream got a request")
    }

    /// A synthetic token in a well-known format. Not a real credential.
    fn synthetic_github_token() -> String {
        format!("ghp_{}", "Ab3x".repeat(9))
    }

    const PEM: &str = "-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----";

    async fn echo_upstream(
        mut sock: TcpStream,
        hits: Arc<AtomicUsize>,
        seen: Seen,
    ) -> std::io::Result<()> {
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
        let end = header_end(&buf).expect("complete test request");
        let text = String::from_utf8_lossy(&buf[..end]);
        let request_line = text.lines().next().unwrap_or("");
        if request_line.contains(" /disconnect ") {
            return Ok(());
        }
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
        if request_line.contains(" /clean ") {
            return sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        let header = |name: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_string())
            })
        };
        if request_line.contains(" /rpc ") {
            let length = header("content-length").and_then(|n| n.parse().ok());
            let start = header_end(&buf).expect("headers");
            let sent = read_body(&mut sock, buf[start..].to_vec(), length)
                .await
                .expect("body");
            seen.lock()
                .expect("seen")
                .push(String::from_utf8(sent).expect("UTF-8"));
            return sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
        let auth = header("authorization").unwrap_or_default();
        let key = header("x-api-key").unwrap_or_default();
        let from = header("x-from-agent").unwrap_or_default();
        let leaked = header("proxy-authorization").is_some();
        let override_present = header("x-http-method-override").is_some()
            || header("x-original-url").is_some()
            || header("x-rewrite-url").is_some();
        let target = request_line.split(' ').nth(1).unwrap_or("");
        let host = header("host").unwrap_or_default();
        let location = match target {
            "/moved" => Some(format!("http://{host}/v1/items?page=2")),
            "/rel" => Some("/v1/next".to_string()),
            "/away" => Some("http://evil.example/x".to_string()),
            _ => None,
        };
        if let Some(location) = location {
            let resp = format!(
                "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        // A session token is 64 hex characters; no credential here is.
        let hex = text
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|run| run.len() >= 64);
        let names: Vec<String> = text
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .map(|(key, _)| key.trim().to_ascii_lowercase())
            .collect();
        let names = names.join(",");
        let marker = text.contains(SPOOF);
        let enc = header("accept-encoding").unwrap_or_default();
        let body = format!(
            "auth={auth}\nkey={key}\nfrom={from}\nleaked={leaked}\noverride={override_present}\nhex={hex}\ntarget={target}\nnames={names}\nmarker={marker}\nenc={enc}\n"
        );
        let length = header("content-length").and_then(|s| s.parse().ok());
        let payload = read_body(&mut sock, buf[end..].to_vec(), length)
            .await
            .expect("request body");
        let received = format!("{body}{}", String::from_utf8_lossy(&payload));
        seen.lock().expect("seen").push(received);
        if target.starts_with("/partial-") {
            let status = match target {
                "/partial-status" => "206 Partial Content",
                "/partial-range" => "200 OK\r\nContent-Range: bytes 0-3/16",
                _ => {
                    "200 OK\r\nContent-Type: text/plain\r\nContent-Type: Multipart/ByteRanges ; boundary=example"
                }
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nX-Slice: part\r\nContent-Length: 4\r\nConnection: close\r\n\r\npart"
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        if target.contains("/gzip") {
            let (status, length, data) = match target {
                "/gzip-empty" => ("200 OK", 0, ""),
                "/gzip-204" => ("204 No Content", 0, ""),
                "/gzip-304" => ("304 Not Modified", 4, ""),
                _ if request_line.starts_with("HEAD ") => ("200 OK", 4, ""),
                _ => ("200 OK", 4, "zzzz"),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\ncontent-encoding: gzip\r\nx-echo-key: {key}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{data}"
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        if target.starts_with("/field-") {
            let (name, value) = match target {
                "/field-both" => (key.to_uppercase(), key.clone()),
                "/field-encoded" => (key.replacen('s', "%73", 1), "ok".into()),
                "/field-token" => (synthetic_github_token(), key.clone()),
                _ => (key.clone(), "ok".into()),
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nx-{name}: {value}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        if target == "/html" {
            let first = key.as_bytes()[0];
            let rest = &key[1..];
            let numeric = format!("&#{first}{rest}");
            let named = key.replace('_', "&lowbar;").replace('.', "&period;");
            let body = format!("<{numeric}> <%26%23{first}{rest}> <{named}>");
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nx-{numeric}: {key}\r\nx-custom: {numeric}\r\nlocation: /{named}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        if target == "/partial" {
            let path = key.replacen('s', "%73", 1);
            let body = key.replacen('s', r"\u0073", 1).replacen('o', "&#111;", 1);
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nlocation: /{path}/end\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        if target.contains("/leak") {
            let json = |text: &str| text.replace('/', "\\/");
            let body = format!(
                r#"{{"auth":"{}","key":"{key}","target":"{}","pat":"{}","pem":"{PEM}"}}"#,
                json(&auth),
                json(target),
                synthetic_github_token()
            );
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-length: {}\r\nlocation: {target}\r\nx-echo-auth: {auth}\r\nx-echo-key: {key}\r\nx-boopie-redacted: 0\r\ncontent-digest: sha-256=:AAAA:\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            return sock.write_all(resp.as_bytes()).await;
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nset-cookie: session=nope\r\nx-boopie-decision: denied\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await
    }

    async fn spawn_upstream(hits: Arc<AtomicUsize>, seen: Seen) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("upstream");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits);
                let seen = Arc::clone(&seen);
                tokio::spawn(async move {
                    let _ = echo_upstream(sock, hits, seen).await;
                });
            }
        });
        port
    }

    async fn running(wait: Duration) -> Running {
        running_with_rules(wait, "[]", "[]").await
    }

    async fn running_with_rules(wait: Duration, global: &str, vault: &str) -> Running {
        running_with(wait, global, vault, |creds| {
            write_secret(creds, "up.token", "file-token")
        })
        .await
    }

    /// `setup` puts `up.token` (or `up.token.sealed`) in the credentials directory.
    async fn running_with(
        wait: Duration,
        global: &str,
        vault: &str,
        setup: impl FnOnce(&std::path::Path),
    ) -> Running {
        running_scheduled(wait, global, vault, setup, Default::default()).await
    }

    async fn running_scheduled(
        wait: Duration,
        global: &str,
        vault: &str,
        setup: impl FnOnce(&std::path::Path),
        schedule: crate::schedule::Schedule,
    ) -> Running {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Seen::default();
        let port = spawn_upstream(Arc::clone(&hits), Arc::clone(&seen)).await;
        let state = temp_dir("boopie-proxy-state");
        let creds = temp_dir("boopie-proxy-creds");
        setup(&creds);
        let json = format!(
            r#"{{"rules":{global},"vaults":[{{"name":"lab","rules":{vault},"services":[{{"name":"up","host":"127.0.0.1:{port}","scheme":"http","credential":{{"header":"authorization","prefix":"Bearer ","value_file":"up.token"}},"permission":"always","rules":[{{"name":"no-admin","path":"/admin/*","action":"block"}},{{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}},{{"name":"slow","methods":["GET"],"path":"/slow/*","action":"rate_limit","max_requests":1,"window_secs":86400}}]}}]}}]}}"#
        );
        let config = TrustConfig::parse(json.as_bytes()).expect("config");
        let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
        opts.approval_wait = wait;
        opts.schedule = schedule;
        opts.config_path = Some(state.join("trust.json"));
        let push = Arc::new(Recorder::default());
        opts.notifier = Some(push.clone());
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
            push,
            proxy,
            hits,
            seen,
            token,
            port,
            creds,
            state,
            id,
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

    pub(super) async fn raw(addr: std::net::SocketAddr, request: &str) -> String {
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
    async fn a_sealed_value_file_is_opened_on_each_request_and_shown_nowhere() {
        use crate::sealed::{KEY_FILE, SealKey};
        use crate::testutil::seal_file;

        let key = SealKey::generate();
        let value = format!("sealed-file-{}", crate::util::random_hex(8));
        let encoded = key.encode();
        let (_, key_hex) = encoded.rsplit_once(':').expect("key text");

        // Without seal_key the console does not start, and says which file.
        let creds = temp_dir("boopie-sealed-nokey");
        seal_file(&creds, &key, "up.token", value.as_bytes());
        std::fs::remove_file(creds.join(KEY_FILE)).expect("rm key");
        let config = TrustConfig::parse(br#"{"vaults":[{"name":"lab","services":[{"name":"up","host":"api.example.com","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"always"}]}]}"#).expect("config");
        let refused = Console::open(
            config,
            &temp_dir("boopie-sealed-nokey-state"),
            &creds,
            OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
        )
        .err()
        .expect("no seal_key");
        assert!(refused.contains("seal_key: missing"), "{refused}");
        assert!(!refused.contains(&value), "{refused}");

        let run = running_with(Duration::from_secs(3), "[]", "[]", |creds| {
            seal_file(creds, &key, "up.token", value.as_bytes());
        })
        .await;
        let ok = call(&run, "GET", "/v1/items", "").await;
        assert!(ok.starts_with("HTTP/1.1 200 "), "{ok}");
        let up = last_seen(&run.seen);
        assert!(up.contains(&format!("auth=Bearer {value}\n")), "{up}");
        assert!(
            !up.contains("boopie-sealed"),
            "the sealed text went upstream: {up}"
        );
        assert!(ok.contains("auth=Bearer [redacted]\n"), "{ok}");
        assert!(!ok.contains(&value), "{ok}");

        // The key moves and the file is not resealed yet: nothing is sent.
        let other = SealKey::generate();
        crate::testutil::write_private(&run.creds.join(KEY_FILE), other.encode().as_bytes());
        let stale = call(&run, "GET", "/v1/items", "").await;
        assert!(stale.starts_with("HTTP/1.1 502 "), "{stale}");
        assert_eq!(decision(&stale).as_deref(), Some("credential_unavailable"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 1, "no upstream call");

        // Resealed for the new key: the next request works, with no restart.
        seal_file(&run.creds, &other, "up.token", value.as_bytes());
        let again = call(&run, "GET", "/v1/items", "").await;
        assert!(again.contains("auth=Bearer [redacted]\n"), "{again}");
        assert!(last_seen(&run.seen).contains(&format!("auth=Bearer {value}\n")));

        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log");
        assert!(audit.contains("\"credential_unavailable\""), "{audit}");
        let encoded_other = other.encode();
        let (_, other_hex) = encoded_other.rsplit_once(':').expect("key text");
        for secret in [value.as_str(), key_hex, other_hex] {
            assert!(!audit.contains(secret), "a secret reached the audit log");
            assert!(!stale.contains(secret), "a secret reached an error body");
        }
    }

    #[tokio::test]
    async fn injects_the_file_and_drops_the_session_token() {
        let run = running(Duration::from_secs(3)).await;
        let resp = call(
            &run,
            "GET",
            "/v1/items",
            "Authorization: Bearer client-supplied\r\nX-From-Agent: keep-me\r\n\
X-HTTP-Method-Override: PUT\r\nX-Original-URL: /admin/root\r\nX-Rewrite-URL: /admin/root\r\n\
Accept-Encoding: gzip, br\r\n",
        )
        .await;
        let upstream = last_seen(&run.seen);
        assert!(upstream.contains("auth=Bearer file-token\n"), "{upstream}");
        assert!(upstream.contains("enc=identity\n"), "{upstream}");
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert!(resp.contains("auth=Bearer [redacted]\n"), "{resp}");
        assert!(!resp.contains("file-token"), "{resp}");
        assert_eq!(header_of(&resp, REDACTED_HEADER).as_deref(), Some("1"));
        assert!(resp.contains("from=keep-me\n"), "{resp}");
        assert!(resp.contains("leaked=false"), "{resp}");
        assert!(resp.contains("override=false"), "{resp}");
        assert!(!resp.to_ascii_lowercase().contains("set-cookie"), "{resp}");
        assert_eq!(
            decision(&resp),
            None,
            "an upstream copy was forwarded: {resp}"
        );
        assert!(
            !resp.contains(&run.token),
            "session token reached the upstream"
        );
        assert!(!resp.contains("client-supplied"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    const SPOOF: &str = "spoof-203.0.113.7";

    /// Header lines that claim every provenance header in `PROVENANCE`, in
    /// batches that stay under `MAX_HEADERS` with the proxy's own headers.
    fn spoofed_batches() -> Vec<String> {
        PROVENANCE
            .chunks(30)
            .map(|batch| {
                batch
                    .iter()
                    .map(|name| format!("{name}: {SPOOF}\r\n"))
                    .collect()
            })
            .collect()
    }

    fn assert_no_provenance(resp: &str) {
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert!(resp.contains("from=keep-me\n"), "{resp}");
        assert!(resp.contains("marker=false\n"), "{resp}");
        let names = resp
            .lines()
            .find_map(|line| line.strip_prefix("names="))
            .expect("names line");
        let names: Vec<&str> = names.split(',').collect();
        assert!(names.contains(&"x-from-agent"), "{names:?}");
        for name in PROVENANCE {
            assert!(!names.contains(name), "{name} reached the upstream");
        }
    }

    #[tokio::test]
    async fn client_provenance_headers_do_not_reach_the_upstream() {
        let run = running(Duration::from_secs(3)).await;
        let batches = spoofed_batches();
        for spoofed in &batches {
            let resp = call(
                &run,
                "GET",
                "/v1/items",
                &format!("X-From-Agent: keep-me\r\n{spoofed}"),
            )
            .await;
            assert_no_provenance(&resp);
        }
        let mixed = call(
            &run,
            "GET",
            "/v1/items",
            &format!(
                "X-From-Agent: keep-me\r\nX-FORWARDED-FOR: {SPOOF}\r\nX-Forwarded-Host: {SPOOF}\r\n\
Forwarded: for={SPOOF}\r\nX-Real-IP: {SPOOF}\r\nTrue-Client-IP: {SPOOF}\r\n"
            ),
        )
        .await;
        assert_no_provenance(&mixed);
        assert_eq!(run.hits.load(Ordering::SeqCst), batches.len() + 1);
    }

    #[tokio::test]
    async fn held_requests_drop_client_provenance_headers() {
        let run = running(Duration::from_secs(3)).await;
        let proxy = run.proxy;
        let token = run.token.clone();
        let port = run.port;
        let spoofed = spoofed_batches().swap_remove(0);
        let task = tokio::spawn(async move {
            let request = format!(
                "POST http://127.0.0.1:{port}/v1/items HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {token}\r\nX-From-Agent: keep-me\r\n{spoofed}Content-Length: 0\r\nConnection: close\r\n\r\n"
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
        assert_no_provenance(&resp);
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    /// The `/r/` route forwards through the same filter, both straight away
    /// and after an approval. Its own `Authorization` (the session) is not
    /// forwarded either.
    #[tokio::test]
    async fn the_reverse_route_drops_client_provenance_headers() {
        let run = running(Duration::from_secs(3)).await;
        let batches = spoofed_batches();
        for spoofed in &batches {
            let resp = reverse(
                &run,
                "GET",
                "/v1/items",
                &format!("X-From-Agent: keep-me\r\n{spoofed}"),
            )
            .await;
            assert_no_provenance(&resp);
            assert!(last_seen(&run.seen).contains("auth=Bearer file-token\n"));
            assert!(resp.contains("auth=Bearer [redacted]\n"), "{resp}");
            assert!(resp.contains("hex=false\n"), "{resp}");
        }
        let mixed = reverse(
            &run,
            "GET",
            "/v1/items",
            &format!(
                "X-From-Agent: keep-me\r\nX-FORWARDED-FOR: {SPOOF}\r\nX-Forwarded-Host: {SPOOF}\r\n\
Forwarded: for={SPOOF}\r\nX-Real-IP: {SPOOF}\r\nTrue-Client-IP: {SPOOF}\r\n"
            ),
        )
        .await;
        assert_no_provenance(&mixed);

        let proxy = run.proxy;
        let request = format!(
            "POST /r/127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: proxy.example\r\nAuthorization: Bearer {}\r\nX-From-Agent: keep-me\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
            run.port, run.token, batches[0]
        );
        let held = tokio::spawn(async move { raw(proxy, &request).await });
        let approval = waiting_approval(&run.console).await;
        run.console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("approve");
        let resp = held.await.expect("task");
        assert_no_provenance(&resp);
        assert!(resp.contains("hex=false\n"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), batches.len() + 2);
    }

    #[tokio::test]
    async fn block_unknown_host_and_tunnel_do_not_reach_the_upstream() {
        let run = running(Duration::from_secs(3)).await;
        let blocked = call(&run, "GET", "/admin/root", "").await;
        assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
        assert!(blocked.contains("blocked by no-admin"), "{blocked}");
        assert_eq!(decision(&blocked).as_deref(), Some("denied"));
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
        assert_eq!(decision(&tunnel).as_deref(), Some("bad_request"));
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
        assert!(
            last_seen(&run.seen).contains("auth=Bearer file-token"),
            "{decoded}"
        );
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn upstream_body_over_the_limit_is_not_forwarded() {
        let run = running(Duration::from_secs(3)).await;
        let resp = call(&run, "GET", "/huge", "").await;
        assert!(resp.starts_with("HTTP/1.1 502 "), "{resp}");
        assert!(resp.contains("too large"), "{resp}");
        assert!(!resp.contains(&"a".repeat(64)), "{resp}");
        assert_eq!(decision(&resp).as_deref(), Some("upstream_error"));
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
        assert!(last_seen(&run.seen).contains("auth=Bearer file-token"));
        assert!(resp.contains("auth=Bearer [redacted]"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn scheduled_denials_and_expiry_never_reach_the_upstream() {
        for action in ["deny", "queue"] {
            let schedule = crate::schedule::Schedule::test(
                &format!(
                    r#"{{"quiet":{{"start":"23:00","end":"01:00","action":"{action}"}},"auto_deny_seconds":1}}"#
                ),
                0,
                Arc::new(Recorder::default()),
            );
            let run = running_scheduled(
                Duration::from_secs(30),
                "[]",
                "[]",
                |creds| write_secret(creds, "up.token", "file-token"),
                schedule,
            )
            .await;
            let response = call(&run, "POST", "/write", "Content-Length: 0\r\n").await;
            assert!(response.starts_with("HTTP/1.1 403"));
            assert_eq!(
                decision(&response).as_deref(),
                Some(if action == "queue" {
                    "approval_timeout"
                } else {
                    "denied"
                })
            );
            assert!(run.push.take().is_empty());
            assert_eq!(run.hits.load(Ordering::SeqCst), 0);
            let audit = std::fs::read_to_string(run.state.join("audit.log")).expect("audit");
            for text in [&audit, &response] {
                assert!(!text.contains(&run.token) && !text.contains("file-token"));
            }
        }
    }

    #[tokio::test]
    async fn an_unanswered_approval_times_out_without_a_forward() {
        let run = running(Duration::from_millis(200)).await;
        // Malformed JSON must produce neither a prefix nor a parser diagnostic.
        let payload = r#"{"action":"delete","password":"timeout-canary""#;
        let request = format!(
            "POST http://{}:{}/v1/items HTTP/1.1\r\nProxy-Authorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
            run.proxy.ip(),
            run.port,
            run.token,
            payload.len()
        );
        // Capture the same error stream the listener sends to stderr.
        let listener = TcpListener::bind((run.proxy.ip(), 0))
            .await
            .expect("listen");
        let addr = listener.local_addr().expect("addr");
        let (resp, handled) = tokio::join!(raw(addr, &request), async {
            let (stream, _) = listener.accept().await.expect("accept");
            handle(&run.console, stream).await
        });
        let log = handled.err().map(|e| log_line(&e)).unwrap_or_default();
        let push = run.push.take().pop().expect("timeout push");
        assert!(!push.body.contains("JSON (masked)"));
        let audit = std::fs::read_to_string(run.state.join("audit.log")).expect("audit");
        for output in [&log, &resp, &push.body, &audit] {
            assert!(!output.contains("timeout-canary") && !output.contains(&run.token));
        }
        assert!(log.is_empty());
        assert!(resp.contains("approval timed out"), "{resp}");
        assert_eq!(decision(&resp).as_deref(), Some("approval_timeout"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        let metrics = run.console.render_metrics(0);
        assert!(metrics.contains("boopie_approvals_total{outcome=\"timed_out\"} 1\n"));
        assert!(metrics.contains("service=\"up\",outcome=\"approval_timeout\"} 1\n"));
        assert!(metrics.contains("boopie_approval_wait_seconds_count 1\n"));
    }

    fn body_request(run: &Running, reverse: bool, path: &str, headers: &str, body: &str) -> String {
        let config = run.console.config();
        let host = &config.vaults[0].services[0].host;
        let (prefix, auth) = if reverse {
            ("/r/", "Authorization")
        } else {
            ("http://", "Proxy-Authorization")
        };
        format!(
            "PUT {prefix}{host}{path} HTTP/1.1\r\n{auth}: Bearer {}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            run.token,
            body.len()
        )
    }

    #[tokio::test]
    async fn body_rules_fail_closed_on_both_routes_and_only_charge_matching_forwards() {
        let run = running_with_rules(Duration::from_secs(3),
            r#"[{"name":"stop","methods":["PUT"],"path":"/rpc","action":"block","json_equals":{"pointer":"/action","value":"remove"}}]"#,
            r#"[{"name":"cap","methods":["PUT"],"path":"/rpc","action":"rate_limit","max_requests":1,"window_secs":86400,"json_equals":{"pointer":"/action","value":"create"}}]"#).await;
        let json = "Content-Type: application/json; charset=UTF-8\r\n";
        let create = "  { \"action\": \"cre\\u0061te\" }\n";
        let send =
            |reverse, headers: &str, data: &str| body_request(&run, reverse, "/rpc", headers, data);
        // A missing credential would give 502 if a refusal reached injection.
        std::fs::remove_file(run.creds.join("up.token")).expect("remove file");
        for reverse in [false, true] {
            for (headers, data) in [
                (json, ""),
                (json, "{}"),
                (json, "{\"action\":1}"),
                (json, "{\"privateMarker\":"),
                (json, r#"{"action":"remove"}"#),
                (json, r#"{"action":"remove","action":"read"}"#),
                (json, &format!("{create}{}", " ".repeat(256 * 1024))),
                ("", create),
                ("Content-Type: text/plain\r\n", create),
                ("Content-Type: application/json; charset=utf-16\r\n", create),
                (&format!("{json}{json}"), create),
                (&format!("{json}Content-Encoding: gzip\r\n"), create),
                (
                    &format!("{json}Content-Transfer-Encoding: base64\r\n"),
                    create,
                ),
            ] {
                let resp = raw(run.proxy, &send(reverse, headers, data)).await;
                assert_eq!(decision(&resp).as_deref(), Some("denied"), "{resp}");
                assert!(!resp.contains("privateMarker"));
            }
        }
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        assert!(run.push.take().is_empty());
        write_secret(&run.creds, "up.token", "file-token");
        for reverse in [false, true] {
            let resp = raw(run.proxy, &send(reverse, json, create)).await;
            assert!(resp.starts_with(if reverse {
                "HTTP/1.1 429 "
            } else {
                "HTTP/1.1 200 "
            }));
            assert_eq!(last_seen(&run.seen), create);
        }
        let resp = raw(run.proxy, &send(true, json, r#"{"action":"read"}"#)).await;
        assert!(resp.starts_with("HTTP/1.1 200 "));
        assert_eq!(run.hits.load(Ordering::SeqCst), 2);
        // A non-candidate method still accepts an opaque body.
        let other = send(false, "", "not-json").replacen("PUT ", "PATCH ", 1);
        assert!(raw(run.proxy, &other).await.starts_with("HTTP/1.1 200 "));
        assert_eq!(last_seen(&run.seen), "not-json");
    }

    #[tokio::test]
    async fn graphql_approval_and_recheck_never_publish_inspected_values() {
        let run = running_with_rules(Duration::from_secs(5),
            r#"[{"name":"ask","path":"/rpc","action":"approval","graphql_operation":"SensitiveOperation"}]"#, "[]").await;
        let data = r#"{"query":"mutation SensitiveOperation { privateMarker }","variables":{"value":"privateMarker"}}"#;
        let mut visible = Vec::new();
        for reverse in [false, true] {
            let request = |path: &str, data: &str| {
                body_request(
                    &run,
                    reverse,
                    path,
                    "Content-Type: application/json\r\n",
                    data,
                )
            };
            let spoof = data.replace("{\"query\"", "{\"operationName\":\"Other\",\"query\"");
            for bad in [
                request("/rpc", &spoof),
                request("/rpc?operationName=Other", data),
                request("/rpc", "{\"query\":\"privateMarker\"}"),
            ] {
                // Exercise the same handler as serve and check the error
                // channel it prints to stderr, not just the wire response.
                let mut addr = run.proxy;
                addr.set_port(0);
                let listener = TcpListener::bind(addr).await.expect("listener");
                let (resp, result) =
                    tokio::join!(raw(listener.local_addr().expect("address"), &bad), async {
                        let (sock, _) = listener.accept().await.expect("accept");
                        handle(&run.console, sock).await
                    });
                assert!(result.is_ok(), "refusals must produce no proxy error log");
                assert_eq!(decision(&resp).as_deref(), Some("denied"));
                visible.push(resp);
            }
            let proxy = run.proxy;
            let req = request("/rpc", data);
            let task = tokio::spawn(async move { raw(proxy, &req).await });
            let approval = waiting_approval(&run.console).await;
            assert!(!approval.standing);
            let path = format!("/approvals/{}", approval.id);
            visible.push(admin_page(&run.console, &path).await);
            run.console
                .decide_approval(&approval.id, "operator", true)
                .expect("approve");
            let resp = task.await.expect("task");
            assert!(resp.starts_with("HTTP/1.1 200 "));
            assert_eq!(last_seen(&run.seen), data);
            visible.push(resp);
            visible.push(admin_page(&run.console, &path).await);
        }
        assert_eq!(run.hits.load(Ordering::SeqCst), 2);
        visible.push(admin_page(&run.console, "/").await);
        visible.push(run.console.render_metrics(0));
        visible.push(
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit"),
        );
        let pushes = run.push.take();
        assert_eq!(pushes.len(), 2);
        for push in pushes {
            visible.extend([push.title, push.body]);
        }
        for text in visible {
            for hidden in [
                "SensitiveOperation",
                "privateMarker",
                "file-token",
                &run.token,
            ] {
                assert!(!text.contains(hidden));
            }
        }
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
        assert!(
            run.console
                .render_metrics(0)
                .contains("boopie_approvals_pending 1\n")
        );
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
        assert_eq!(decision(&resp).as_deref(), Some("approval_denied"));
        let metrics = run.console.render_metrics(0);
        assert!(metrics.contains("boopie_approvals_pending 0\n"));
        assert!(metrics.contains("boopie_approvals_total{outcome=\"denied\"} 1\n"));
        assert!(metrics.contains("service=\"up\",outcome=\"approval_denied\"} 1\n"));
        assert!(!metrics.contains(&approval.body_sha256));
    }

    #[tokio::test]
    async fn masked_json_only_reaches_the_waiting_page_and_push_on_both_routes() {
        let run = running(Duration::from_secs(5)).await;
        let ordinary = format!(
            r#"{{ "action":"update", "title":"ſtatus-\u017f-canary-value", "items":[{{"p\u0061ssword":"<b>canary-body"}},"{}"], "{}":"file-token" }}"#,
            run.token, run.token
        );
        let mutation = r#"{"query":"mutation ListItems { deleteAll(value: \"canary-literal\") }","operationName":"ListItems","variables":{"name":"canary-variable"},"action":"read","dryRun":true}"#;
        let cases = [
            (ordinary.as_str(), Some("JSON (masked)"), true),
            (mutation, Some("GraphQL mutation ListItems"), true),
            (mutation, Some("GraphQL mutation ListItems"), false),
            (
                r#"{"operationName":"ListItems","OperationName":"DeleteAll","query":"query ListItems{a} mutation DeleteAll{b}"}"#,
                None,
                true,
            ),
            (r#"{"action":"read","ACTION":"delete"}"#, None, true),
            (r#"{"status":"open","ſtatus":"closed"}"#, None, true),
            (r#"{"status":"open","\u017ftatus":"closed"}"#, None, true),
            (
                r#"{"extenſionſ":{},"action":"read","dryRun":true}"#,
                None,
                true,
            ),
            (
                r#"{"exten\u017fion\u017f":{},"action":"read","dryRun":true}"#,
                None,
                true,
            ),
            (
                r#"{"action":"read","hidden":[{"ſtatus":true}]}"#,
                None,
                true,
            ),
            (r#"{"items":[{"\u017ftatus":"closed"}]}"#, None, true),
            (
                r#"[{"action":"read"},{"query":"mutation X{a}","operationName":"X"}]"#,
                None,
                true,
            ),
            (
                r#"{"items":[{"action":"read","\u0041ction":"delete"}]}"#,
                None,
                true,
            ),
        ];
        let host = format!("{}:{}", run.proxy.ip(), run.port);
        for (target, auth) in [
            (format!("http://{host}/v1/items"), "Proxy-Authorization"),
            (format!("/r/{host}/v1/items"), "Authorization"),
        ] {
            for (body, preview, allow) in cases {
                let digest = crate::console::body_sha256(body.as_bytes());
                let request = format!(
                    "POST {target} HTTP/1.1\r\nHost: {host}\r\n{auth}: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    run.token,
                    body.len()
                );
                let proxy = run.proxy;
                let task = tokio::spawn(async move { raw(proxy, &request).await });
                let approval = waiting_approval(&run.console).await;
                let path = format!("/approvals/{}", approval.id);
                let page = admin_page(&run.console, &path).await;
                let push = run.push.take().pop().expect("notification");
                assert!(push.click.as_ref().is_some_and(|url| url.ends_with(&path)));
                if body == ordinary {
                    assert!(page.contains("&quot;action&quot;:&quot;update&quot;"));
                    assert!(push.body.contains(r#""action":"update""#));
                }
                assert_eq!(approval.preview.is_some(), preview.is_some());
                for output in [&page, &push.body] {
                    assert!(output.contains(&digest));
                    if let Some(label) = preview {
                        assert!(output.contains(label));
                    } else {
                        assert!(!output.contains("GraphQL") && !output.contains("ListItems"));
                    }
                    if body == ordinary {
                        assert!(output.contains("[redacted]"));
                    } else {
                        assert!(!output.contains("JSON (masked)") && !output.contains("dryRun"));
                        assert!(!output.contains("deleteAll") && !output.contains("DeleteAll"));
                        assert!(
                            !output.contains("&quot;action&quot;")
                                && !output.contains(r#""action""#)
                        );
                    }
                }
                run.console
                    .decide_approval(&approval.id, "approver", allow)
                    .expect("decide");
                let response = task.await.expect("reply");
                if allow {
                    assert!(response.starts_with("HTTP/1.1 200 "));
                    assert!(last_seen(&run.seen).ends_with(body));
                } else {
                    assert_eq!(decision(&response).as_deref(), Some("approval_denied"));
                }
                let history = admin_page(&run.console, &path).await;
                let audit = std::fs::read_to_string(run.state.join("audit.log")).expect("audit");
                let metrics = run.console.render_metrics(0);
                for output in [&history, &audit, &metrics, &response] {
                    assert!(!output.contains("ListItems") && !output.contains("JSON (masked)"));
                }
                for output in [
                    &page,
                    &push.title,
                    &push.body,
                    &push.click.expect("click"),
                    &history,
                    &response,
                    &audit,
                    &metrics,
                ] {
                    for secret in ["canary-", "file-token", "ſtatus", "extenſionſ", &run.token] {
                        assert!(!output.contains(secret));
                    }
                }
            }
        }
        assert_eq!(
            run.hits.load(Ordering::SeqCst),
            2 * cases.iter().filter(|case| case.2).count()
        );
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
        assert_eq!(decision(&extra).as_deref(), Some("busy"));
        assert!(
            run.console
                .render_metrics(0)
                .contains("service=\"up\",outcome=\"busy\"} 1\n")
        );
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

    struct FakeStore {
        values: HashMap<String, String>,
        calls: std::sync::Mutex<Vec<String>>,
        pause: std::sync::Mutex<Option<FetchPause>>,
    }

    struct FetchPause {
        started: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    }

    impl SecretSource for FakeStore {
        fn fetch<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
        > {
            self.calls.lock().expect("calls").push(name.to_owned());
            let result = self
                .values
                .get(name)
                .cloned()
                .map(Zeroizing::new)
                .ok_or_else(|| "secret store: secret was not found".to_string());
            let pause = self.pause.lock().expect("pause").take();
            Box::pin(async move {
                if let Some(pause) = pause {
                    pause.started.send(()).expect("signal fetch");
                    pause.resume.await.expect("resume fetch");
                }
                result
            })
        }
    }

    const HEADER_VALUE: &str = "store-header-value";
    const QUERY_VALUE: &str = "store-query-value";
    const PATH_VALUE: &str = "123:store-path-value";
    const BASIC_VALUE: &str = "file-basic-value";
    const BAD_VALUE: &str = "bad\nstore-bad-value";
    const PLAIN_VALUE: &str = "store-plain-value";

    struct Placements {
        console: Arc<Console>,
        proxy: std::net::SocketAddr,
        hits: Arc<AtomicUsize>,
        seen: Seen,
        token: String,
        ports: HashMap<&'static str, u16>,
        store: Arc<FakeStore>,
        push: Arc<Recorder>,
        state: std::path::PathBuf,
    }

    /// One service per placement, on its own upstream. `qry` and `bot` hold
    /// a POST for approval; `gone` names a secret the store does not have,
    /// and `bad` one whose value cannot go in a header. `plain` turns off
    /// the token formats in its responses.
    async fn placements() -> Placements {
        placements_with(HEADER_VALUE, None).await
    }

    async fn placements_with_header(header_value: &str) -> Placements {
        placements_with(header_value, None).await
    }

    async fn placements_with_collector(collector: Option<(&str, &str)>) -> Placements {
        // Run the page, push, audit and response redaction checks with a real
        // mapped reader. The console must not load the named broker token.
        let dir = temp_dir("console-secret-store");
        for (file, value) in [
            ("store-value-h", HEADER_VALUE),
            ("store-value-q", QUERY_VALUE),
            ("store-value-b", PATH_VALUE),
        ] {
            crate::testutil::write_private(&dir.join(file), value.as_bytes());
        }
        let path = dir.join("readers.json");
        crate::testutil::write_private(&path, br#"{
            "default":{"type":"systemd","credentials":{
                "HDR_KEY":"store-value-h","QRY_KEY":"store-value-q","BOT_TOKEN":"store-value-b",
                "MISSING":"store-value-missing","BAD":"store-value-bad","PLAIN_KEY":"store-value-plain"}},
            "named":{"other":{"type":"kv_v2","origin":"https://example.com","token_file":"store-token-unused","mount":"kv","path":"other"}}
        }"#);
        configured_placements(HEADER_VALUE, collector, "{}", |opts| {
            opts.secret_store =
                Some(crate::secret_store::console_fixture(&dir, &path).expect("default store"));
        })
        .await
    }

    async fn placements_with(header_value: &str, collector: Option<(&str, &str)>) -> Placements {
        configured_placements(header_value, collector, "{}", |_| {}).await
    }

    async fn configured_placements(
        header_value: &str,
        collector: Option<(&str, &str)>,
        anomalies: &str,
        configure: impl FnOnce(&mut OpenOpts),
    ) -> Placements {
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Seen::default();
        let names = ["hdr", "qry", "bot", "basic", "gone", "bad", "plain"];
        let mut ports = HashMap::new();
        for name in names {
            ports.insert(
                name,
                spawn_upstream(Arc::clone(&hits), Arc::clone(&seen)).await,
            );
        }
        let hold_posts =
            r#","rules":[{"name":"writes","methods":["POST"],"path":"/*","action":"approval"}]"#;
        let service = |name: &str, credential: &str, extra: &str| {
            format!(
                r#"{{"name":"{name}","host":"127.0.0.1:{}","scheme":"http","credential":{credential},"permission":"always"{extra}}}"#,
                ports[name]
            )
        };
        let services = [
            service("hdr", r#"{"header":"x-api-key","secret":"HDR_KEY"}"#, ""),
            service(
                "qry",
                r#"{"placement":"query","param":"api_key","secret":"QRY_KEY"}"#,
                hold_posts,
            ),
            service(
                "bot",
                r#"{"placement":"path_template","template":"/bot{value}","secret":"BOT_TOKEN"}"#,
                hold_posts,
            ),
            service(
                "basic",
                r#"{"placement":"basic","user":"api","value_file":"basic.password"}"#,
                "",
            ),
            service(
                "gone",
                r#"{"header":"authorization","prefix":"Bearer ","secret":"MISSING"}"#,
                "",
            ),
            service("bad", r#"{"header":"authorization","secret":"BAD"}"#, ""),
            service(
                "plain",
                r#"{"header":"x-api-key","secret":"PLAIN_KEY"}"#,
                r#","scrub_patterns":false"#,
            ),
        ]
        .join(",");
        let json = format!(
            r#"{{"vaults":[{{"name":"lab","anomalies":{anomalies},"services":[{services}]}}]}}"#
        );
        let config = TrustConfig::parse(json.as_bytes()).expect("config");
        let state = temp_dir("boopie-placement-state");
        let creds = temp_dir("boopie-placement-creds");
        // Sealed, so the page, push, and audit checks below cover a sealed
        // file too. `running` keeps a plain one.
        crate::testutil::seal_file(
            &creds,
            &crate::sealed::SealKey::generate(),
            "basic.password",
            format!("{BASIC_VALUE}\n").as_bytes(),
        );
        let store = Arc::new(FakeStore {
            pause: std::sync::Mutex::new(None),
            values: [
                ("HDR_KEY", header_value),
                ("QRY_KEY", QUERY_VALUE),
                ("BOT_TOKEN", PATH_VALUE),
                ("BAD", BAD_VALUE),
                ("PLAIN_KEY", PLAIN_VALUE),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let push = Arc::new(Recorder::default());
        let mut opts = OpenOpts::new("https://boopie.example.com", "127.0.0.1:9");
        opts.approval_wait = Duration::from_secs(3);
        opts.notifier = Some(Arc::clone(&push) as Arc<dyn Notifier>);
        let without_store = TrustConfig::parse(json.as_bytes()).expect("config");
        let refused = Console::open(
            without_store,
            &state,
            &creds,
            OpenOpts::new("https://boopie.example.com", "127.0.0.1:9"),
        )
        .err()
        .expect("a secret without a secret store is refused");
        assert!(refused.contains("no secret store"), "{refused}");
        opts.secret_store = Some(Arc::clone(&store) as Arc<dyn SecretSource>);
        opts.config_path = Some(state.join("trust.json"));
        std::fs::write(state.join("trust.json"), json).expect("config");
        configure(&mut opts);
        if let Some((url, marker)) = collector {
            crate::testutil::write_private(
                &creds.join("audit_otlp_headers"),
                format!("Authorization: {marker}").as_bytes(),
            );
            opts.audit_sinks =
                crate::audit::Sinks::configure("boopie", &creds, None, None, Some(url))
                    .expect("audit sink");
        }
        let console = Console::open(config, &state, &creds, opts).expect("console");
        assert!(
            store.calls.lock().expect("calls").is_empty(),
            "nothing is fetched at startup"
        );
        let services: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        let id = console
            .create_session("agent", "a@example.com", "lab", &services, 2)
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
        Placements {
            console,
            proxy,
            hits,
            seen,
            token,
            ports,
            store,
            push,
            state,
        }
    }

    fn request_to(
        run: &Placements,
        service: &str,
        method: &str,
        target: &str,
        extra: &str,
    ) -> String {
        format!(
            "{method} http://127.0.0.1:{}{target} HTTP/1.1\r\nHost: ignored.example\r\nProxy-Authorization: Bearer {}\r\n{extra}Connection: close\r\n\r\n",
            run.ports[service], run.token
        )
    }

    async fn call_to(
        run: &Placements,
        service: &str,
        method: &str,
        target: &str,
        extra: &str,
    ) -> String {
        raw(run.proxy, &request_to(run, service, method, target, extra)).await
    }

    #[tokio::test]
    async fn quorum_gates_the_fetch_and_a_changed_voter_list_stops_dispatch() {
        use tokio::sync::oneshot;
        for change in [false, true] {
            let run = placements().await;
            let c = &run.console;
            let configure = |second: &str| {
                let config = serde_json::json!({"vaults":[{"name":"lab", "approvers":["a@example.com", second],
                    "services":[{"name":"hdr", "host":format!("{}:{}", std::net::Ipv4Addr::LOCALHOST, run.ports["hdr"]),
                        "scheme":"http", "credential":{"header":"x-api-key","secret":"HDR_KEY"},
                        "two_person":true, "permission":"always"}]}]});
                std::fs::write(run.state.join("trust.json"), config.to_string()).expect("config");
                c.reload("test").expect("reload");
            };
            let mut voter = "b@example.com";
            configure(voter);
            let mut ids = Vec::new();
            for round in 0..if change { 2 } else { 1 } {
                let next = if !change {
                    voter
                } else if round == 0 {
                    "c@example.com"
                } else {
                    "d@example.com"
                };
                let (started, fetching) = oneshot::channel();
                let (resume, paused) = oneshot::channel();
                *run.store.pause.lock().expect("pause") = Some(FetchPause {
                    started,
                    resume: paused,
                });
                let approve = async {
                    let approval = waiting_approval(c).await;
                    c.decide_approval(&approval.id, "a@example.com", true)
                        .expect("first vote");
                    let page = admin_page(c, &format!("/approvals/{}", approval.id)).await;
                    assert!(page.contains("1 of 2"));
                    assert_eq!(run.store.calls.lock().expect("calls").len(), round);
                    assert_eq!(run.hits.load(Ordering::SeqCst), 0);
                    c.decide_approval(&approval.id, voter, true)
                        .expect("second vote");
                    tokio::time::timeout(Duration::from_secs(5), fetching)
                        .await
                        .expect("fetch timeout")
                        .expect("fetch started");
                    configure(next);
                    resume.send(()).expect("resume");
                    (approval.id, page)
                };
                let (reply, (id, page)) =
                    tokio::join!(call_to(&run, "hdr", "GET", "/", ""), approve);
                assert_eq!(
                    run.store.calls.lock().expect("calls").as_slice(),
                    vec!["HDR_KEY"; round + 1]
                );
                if change {
                    let views = c.approvals_for("a@example.com");
                    let cancelled = views.iter().find(|v| v.id == id).expect("cancellation");
                    assert_eq!(cancelled.state, crate::console::ApprovalState::Cancelled);
                    assert!(
                        cancelled.path.is_empty()
                            && cancelled.host.is_empty()
                            && cancelled.by.is_empty()
                    );
                    for actor in [voter, next] {
                        assert!(!c.approvals_for(actor).iter().any(|v| v.id == id));
                    }
                }
                ids.push(id);
                voter = next;
                assert_eq!(run.hits.load(Ordering::SeqCst), usize::from(!change));
                assert!(reply.starts_with(if change {
                    "HTTP/1.1 403 "
                } else {
                    "HTTP/1.1 200 "
                }));
                let pushes = run.push.take();
                assert_eq!(pushes.len(), 1);
                assert!(!pushes[0].body.contains("hdr") && !pushes[0].body.contains("agent"));
                for output in [
                    reply,
                    page,
                    audit_text(&run),
                    format!("{pushes:?}"),
                    c.render_metrics(0),
                ] {
                    assert!(!output.contains(HEADER_VALUE) && !output.contains(&run.token));
                }
            }
            let rows: Vec<serde_json::Value> = audit_text(&run)
                .lines()
                .map(|l| serde_json::from_str(l).expect("audit"))
                .collect();
            assert_eq!(c.metrics.approved.get(), ids.len() as u64);
            assert_eq!(c.metrics.denied.get(), 0);
            assert_eq!(c.metrics.timed_out.get(), 0);
            for id in ids {
                let linked: Vec<_> = rows.iter().filter(|row| row["id"] == id).collect();
                let denials = linked.iter().filter(|r| r["event"] == "proxy_deny").count();
                assert_eq!(denials, usize::from(change));
                let last = linked.last().expect("outcome");
                if change {
                    assert_eq!(last["event"], "proxy_deny");
                    assert_eq!(last["reason"], "changed_before_send");
                    assert_eq!(last["vault"], "lab");
                    assert_eq!(last["approved"], true);
                } else {
                    assert_eq!(last["event"], "proxy_forward");
                }
            }
        }
    }

    #[tokio::test]
    async fn completion_audit_failure_stops_the_proxy_before_credential_io() {
        use crate::console::quorum::Stage;
        let run = placements().await;
        let c = &run.console;
        crate::console::lock(&c.inner).commit_hook = Some(Box::new(|stage, _, writer| {
            if stage == Stage::Prepared {
                writer.fail_next_append(0);
            }
        }));
        let approve = async {
            let pending = waiting_approval(c).await;
            c.decide_approval(&pending.id, "a@example.com", true)
                .expect_err("completion failed")
        };
        let (response, error) = tokio::join!(
            call_to(&run, "qry", "POST", "/", "Content-Length: 0\r\n"),
            approve
        );
        assert_eq!(decision(&response).as_deref(), Some("approval_denied"));
        assert!(run.store.calls.lock().expect("calls").is_empty());
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        assert_eq!(c.metrics.approved.get(), 0);
        let audit = audit_text(&run);
        assert!(audit.contains("approval_vote") && audit.contains("completion_audit_failed"));
        assert!(!audit.contains("proxy_forward"));
        for output in [&response[..], error.message(), &audit] {
            assert!(!output.contains(QUERY_VALUE) && !output.contains(&run.token));
        }
    }

    #[tokio::test]
    async fn pause_before_dispatch_registration_prevents_both_proxy_routes_from_sending() {
        use crate::admin_api::SwitchAction::{Off, On};
        for reverse in [false, true] {
            for resume in [false, true] {
                let run = placements().await;
                let c = &run.console;
                let (ready, release) = c.intercept_dispatch();
                let request = if reverse {
                    reverse_request(&run, "hdr", "GET", "/", "")
                } else {
                    request_to(&run, "hdr", "GET", "/", "")
                };
                let pause = async {
                    ready.await.expect("at registration");
                    c.kill_switch(On, None, "operator").await.expect("pause");
                    if resume {
                        c.kill_switch(Off, None, "operator").await.expect("resume");
                    }
                    release.send(()).expect("continue");
                };
                let (reply, ()) = tokio::join!(raw(run.proxy, &request), pause);
                assert!(reply.starts_with("HTTP/1.1 403 "));
                assert_eq!(run.hits.load(Ordering::SeqCst), 0);
                assert!(!reply.contains(HEADER_VALUE) && !reply.contains(&run.token));
            }
        }
    }

    #[tokio::test]
    async fn machine_revoke_cancels_a_registered_send_without_blocking_another_machine() {
        use tokio::sync::oneshot;
        for reverse in [false, true] {
            let run = placements().await;
            let c = &run.console;
            let issue = |name| {
                let key = c
                    .create_machine("operator", name, "lab".into(), vec!["hdr".into()], 1, 1)
                    .expect("key");
                c.machine_session(&key, &["hdr".into()], 1).expect("child")
            };
            let token = issue("worker");
            let id = c.machines()[0].id.clone();
            let other = issue("other");
            let template = if reverse {
                reverse_request(&run, "hdr", "GET", "/", "")
            } else {
                request_to(&run, "hdr", "GET", "/", "")
            };
            let request = template.replace(&run.token, &token);
            let (ready, registered) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            *crate::console::lock(&c.after_registration) = Some((ready, wait));
            let revoke = async {
                registered.await.expect("registered before execute");
                let revoke = c.change_machine("operator", &id, "revoke");
                tokio::pin!(revoke);
                tokio::select! {
                    biased;
                    _ = &mut revoke => panic!("revoke returned with a send queued"),
                    _ = std::future::ready(()) => {}
                }
                assert!(!c.machines().iter().any(|m| m.id == id));
                let denied = raw(run.proxy, &request).await;
                assert!(!denied.starts_with("HTTP/1.1 200"));
                assert_eq!(run.hits.load(Ordering::SeqCst), 0);
                let allowed = raw(run.proxy, &template.replace(&run.token, &other)).await;
                assert!(allowed.starts_with("HTTP/1.1 200"));
                release.send(()).expect("resume queued send");
                revoke.await.expect("drained");
            };
            let (reply, ()) = tokio::time::timeout(Duration::from_secs(8), async {
                tokio::join!(raw(run.proxy, &request), revoke)
            })
            .await
            .expect("drain must not deadlock");
            assert!(reply.starts_with("HTTP/1.1 403"));
            assert_eq!(run.hits.load(Ordering::SeqCst), 1);
            for output in [reply, audit_text(&run), format!("{:?}", run.push.take())] {
                for marker in [HEADER_VALUE, token.as_str(), other.as_str()] {
                    assert!(!output.contains(marker));
                }
            }
        }
    }

    #[tokio::test]
    async fn pause_drains_a_real_forward_until_headers_not_response_body() {
        drain_through_headers(false).await;
    }

    #[tokio::test]
    async fn machine_revoke_drains_a_real_forward_until_headers_not_response_body() {
        drain_through_headers(true).await;
    }

    async fn drain_through_headers(machine: bool) {
        use crate::admin_api::SwitchAction::{Off, On};
        let mut run = placements().await;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        run.ports.insert("hdr", addr.port());
        let config = serde_json::json!({"vaults":[{"name":"lab", "services":[{
            "name":"hdr", "host":addr.to_string(), "scheme":"http", "permission":"always",
            "credential":{"header":"x-api-key", "secret":"HDR_KEY"}
        }]}]});
        std::fs::write(run.state.join("trust.json"), config.to_string()).expect("config");
        let c = &run.console;
        c.reload("operator").expect("reload");
        let machine_id = machine.then(|| {
            let key = c
                .create_machine("operator", "worker", "lab".into(), vec!["hdr".into()], 1, 1)
                .expect("machine");
            run.token = c
                .machine_session(&key, &["hdr".into()], 1)
                .expect("child")
                .to_string();
            c.machines()[0].id.clone()
        });
        let upstream = async {
            let (mut stream, _) = listener.accept().await.expect("request");
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.expect("header byte"));
            }
            assert!(String::from_utf8_lossy(&request).contains(HEADER_VALUE));
            let drain = async {
                if let Some(id) = &machine_id {
                    c.change_machine("operator", id, "revoke")
                        .await
                        .expect("revoke");
                } else {
                    assert!(
                        c.kill_switch(On, None, "operator")
                            .await
                            .expect("pause")
                            .paused
                    );
                }
            };
            tokio::pin!(drain);
            tokio::select! {
                biased;
                _ = &mut drain => panic!("returned before upstream headers"),
                _ = std::future::ready(()) => {}
            }
            if !machine {
                assert!(c.kill_switch(Off, None, "operator").await.is_err());
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .await
                .expect("headers");
            // Drain must finish while the body is still outstanding.
            drain.await;
            stream.write_all(b"x").await.expect("body");
        };
        let (response, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(call_to(&run, "hdr", "GET", "/", ""), upstream)
        })
        .await
        .expect("no deadlock");
        assert!(response.starts_with("HTTP/1.1 200 "));
        assert!(!response.contains(HEADER_VALUE) && !response.contains(&run.token));
    }

    #[tokio::test]
    async fn a_slow_credential_fetch_cannot_outlive_access() {
        use crate::console::{ApproveMode, Target};
        use crate::permission::Permission;
        use tokio::sync::oneshot;

        for change in [
            "revoke",
            "expire",
            "end",
            "remove",
            "reload",
            "grant",
            "pause-resume",
            "unchanged",
        ] {
            let run =
                configured_placements(HEADER_VALUE, None, r#"{"new_host":true}"#, |_| {}).await;
            let c = &run.console;
            let id = &c.sessions().0[0].id;
            c.grant(id, "operator", "hdr", None, Permission::Approval)
                .expect("require approval");
            let host = format!("{}:{}", std::net::Ipv4Addr::LOCALHOST, run.ports["hdr"]);
            let Start::Hold(hold) = c.start_request(&run.token, "GET", &host, "/", "", b"") else {
                panic!("expected a permission hold");
            };
            c.approve(
                &hold.approval_id,
                "operator",
                ApproveMode::Window { minutes: 1 },
            )
            .expect("open window");

            // Pause the actual asynchronous fetch after the policy decision.
            let (started, fetching) = oneshot::channel();
            let (resume, paused) = oneshot::channel();
            *run.store.pause.lock().expect("pause") = Some(FetchPause {
                started,
                resume: paused,
            });
            let edit = async {
                tokio::time::timeout(Duration::from_secs(5), fetching)
                    .await
                    .expect("fetch timeout")
                    .expect("fetch started");
                match change {
                    "revoke" => c
                        .revoke_window(
                            id,
                            &Target {
                                service: "hdr".into(),
                                tool: None,
                            },
                            "operator",
                        )
                        .expect("revoke"),
                    "expire" => c.end_windows_now(),
                    "end" => c.stop_session(id, "operator").expect("end"),
                    "remove" => c
                        .remove_services(id, "operator", &["hdr".into()])
                        .expect("remove"),
                    "reload" => {
                        std::fs::write(run.state.join("trust.json"), r#"{"vaults":[]}"#)
                            .expect("config");
                        c.reload("test").expect("reload");
                    }
                    "grant" => c
                        .grant(id, "operator", "hdr", None, Permission::Never)
                        .expect("revoke access"),
                    "pause-resume" => {
                        use crate::admin_api::SwitchAction;
                        c.kill_switch(SwitchAction::On, None, "operator")
                            .await
                            .expect("pause");
                        c.kill_switch(SwitchAction::Off, None, "operator")
                            .await
                            .expect("resume");
                    }
                    "unchanged" => (),
                    _ => unreachable!(),
                }
                resume.send(()).expect("resume");
            };
            let (reply, ()) = tokio::join!(call_to(&run, "hdr", "GET", "/", ""), edit);
            c.flush_anomalies().await;
            let audit = std::fs::read_to_string(run.state.join("audit.log")).expect("audit");
            assert!(!audit.contains(HEADER_VALUE));
            assert!(!audit.contains(&run.token));
            assert_eq!(audit.contains("\"proxy_anomalies\""), change == "unchanged");
            if change == "unchanged" {
                assert!(reply.starts_with("HTTP/1.1 200 "));
                assert_eq!(run.hits.load(Ordering::SeqCst), 1);
                assert!(!audit.contains("changed_before_send"));
            } else {
                assert!(reply.starts_with("HTTP/1.1 403 "), "{change}");
                assert_eq!(decision(&reply).as_deref(), Some("denied"));
                assert!(reply.contains("access changed before the call was sent"));
                assert!(!reply.contains(HEADER_VALUE));
                assert_eq!(run.hits.load(Ordering::SeqCst), 0, "{change}");
                assert!(audit.lines().any(
                    |line| line.contains("proxy_deny") && line.contains("changed_before_send")
                ));
            }
        }
    }

    fn reverse_request(
        run: &Placements,
        service: &str,
        method: &str,
        target: &str,
        extra: &str,
    ) -> String {
        format!(
            "{method} /r/127.0.0.1:{}{target} HTTP/1.1\r\nHost: proxy.example\r\nAuthorization: Bearer {}\r\n{extra}Connection: close\r\n\r\n",
            run.ports[service], run.token
        )
    }

    pub(super) async fn waiting_approval(console: &Console) -> crate::console::ApprovalView {
        for _ in 0..100 {
            if let Some(approval) = console
                .approvals_for("a@example.com")
                .into_iter()
                .find(|a| a.state == crate::console::ApprovalState::Waiting)
            {
                return approval;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no approval is waiting");
    }

    pub(super) async fn admin_page(console: &Arc<Console>, path: &str) -> String {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let req = http::Request::builder()
            .method("GET")
            .uri(path)
            .header(crate::gate::APPROVER_HEADER, "a@example.com")
            .body(boopie_console_server::server::body::RequestBody::new(
                http_body_util::Empty::<bytes::Bytes>::new(),
            ))
            .expect("request");
        let resp = crate::console::router(Arc::clone(console))
            .oneshot(req)
            .await
            .expect("infallible");
        assert_eq!(resp.status(), 200, "{path}");
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8(bytes.to_vec()).expect("utf-8")
    }

    fn audit_text(run: &Placements) -> String {
        std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log")
    }

    fn basic_header() -> String {
        use base64::Engine as _;
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("api:{BASIC_VALUE}"));
        format!("Basic {encoded}")
    }

    /// Every form a value could take on the way out, for the leak checks.
    fn value_forms() -> Vec<String> {
        vec![
            HEADER_VALUE.into(),
            QUERY_VALUE.into(),
            PATH_VALUE.into(),
            "store-path-value".into(),
            BASIC_VALUE.into(),
            basic_header(),
            "store-bad-value".into(),
            PLAIN_VALUE.into(),
        ]
    }

    #[tokio::test]
    async fn each_placement_puts_the_value_where_the_service_says() {
        let run = placements().await;

        let hdr = call_to(
            &run,
            "hdr",
            "GET",
            "/v1/items",
            "X-Api-Key: client-copy\r\n",
        )
        .await;
        assert!(hdr.starts_with("HTTP/1.1 200 "), "{hdr}");
        let up = last_seen(&run.seen);
        assert!(up.contains(&format!("key={HEADER_VALUE}\n")), "{up}");
        assert!(up.contains("target=/v1/items\n"), "{up}");
        assert!(!up.contains("client-copy"), "{up}");
        assert!(hdr.contains("key=[redacted]\n"), "{hdr}");
        let again = call_to(&run, "hdr", "GET", "/v1/items", "").await;
        assert!(again.contains("key=[redacted]\n"), "{again}");
        let up = last_seen(&run.seen);
        assert!(up.contains(&format!("key={HEADER_VALUE}\n")), "{up}");

        let qry = call_to(&run, "qry", "GET", "/v1/search?q=1&api_key=client-copy", "").await;
        assert!(qry.starts_with("HTTP/1.1 200 "), "{qry}");
        let up = last_seen(&run.seen);
        assert!(
            up.contains(&format!("target=/v1/search?q=1&api_key={QUERY_VALUE}\n")),
            "{up}"
        );
        assert!(!up.contains("client-copy"), "{up}");
        assert!(up.contains("auth=\n"), "{up}");
        assert!(
            qry.contains("target=/v1/search?q=1&api_key=[redacted]\n"),
            "{qry}"
        );

        let bot = call_to(&run, "bot", "GET", "/getMe?x=1", "").await;
        assert!(bot.starts_with("HTTP/1.1 200 "), "{bot}");
        let up = last_seen(&run.seen);
        assert!(
            up.contains(&format!("target=/bot{PATH_VALUE}/getMe?x=1\n")),
            "{up}"
        );
        assert!(bot.contains("target=/bot[redacted]/getMe?x=1\n"), "{bot}");

        let basic = call_to(
            &run,
            "basic",
            "GET",
            "/v1/report",
            "Authorization: Bearer client-supplied\r\n",
        )
        .await;
        assert!(basic.starts_with("HTTP/1.1 200 "), "{basic}");
        let up = last_seen(&run.seen);
        assert!(up.contains(&format!("auth={}\n", basic_header())), "{up}");
        assert!(!up.contains("client-supplied"), "{up}");
        assert!(basic.contains("auth=Basic [redacted]\n"), "{basic}");

        assert_eq!(run.hits.load(Ordering::SeqCst), 5);
        assert_eq!(
            *run.store.calls.lock().expect("calls"),
            ["HDR_KEY", "HDR_KEY", "QRY_KEY", "BOT_TOKEN"],
            "the secret store is asked on every request, and the file service never asks it"
        );
    }

    #[tokio::test]
    async fn a_secret_that_cannot_be_fetched_or_placed_sends_nothing() {
        let run = placements().await;
        let gone = call_to(&run, "gone", "GET", "/v1/items", "").await;
        assert!(gone.starts_with("HTTP/1.1 502 "), "{gone}");
        assert!(gone.ends_with("\r\n\r\ncredential unavailable"), "{gone}");
        let bad = call_to(&run, "bad", "GET", "/v1/items", "").await;
        assert!(bad.starts_with("HTTP/1.1 502 "), "{bad}");
        assert!(bad.ends_with("\r\n\r\ncredential unavailable"), "{bad}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 0, "no upstream call");

        let audit = audit_text(&run);
        let lines: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .filter(|line: &serde_json::Value| line["event"] == "credential_unavailable")
            .collect();
        assert_eq!(lines.len(), 2, "{audit}");
        assert_eq!(lines[0]["service"], "gone");
        assert_eq!(lines[0]["source"], "secret_store");
        assert_eq!(lines[1]["service"], "bad");
        for form in value_forms() {
            assert!(!audit.contains(&form), "{form} reached the audit log");
            assert!(
                !gone.contains(&form) && !bad.contains(&form),
                "{form} reached an error body"
            );
        }
    }

    #[tokio::test]
    async fn injected_values_stay_out_of_pages_pushes_and_the_audit_log() {
        // The collector never completes its TLS handshake. This must not
        // interfere with approvals, or expose its endpoint or credential.
        let listener =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("collector");
        let url = format!(
            "https://{}/v1/logs",
            listener.local_addr().expect("address")
        );
        let marker = "private-collector-marker";
        let run = placements_with_collector(Some((&url, marker))).await;
        assert!(audit_text(&run).contains("\"sinks\":[\"otlp\"]"));
        for (service, target) in [
            ("hdr", "/v1/items"),
            ("hdr", "/field-token"),
            ("hdr", "/html"),
            ("hdr", "/partial"),
            ("basic", "/v1/report"),
            ("gone", "/v1/items"),
        ] {
            let _ = call_to(&run, service, "GET", target, "").await;
        }

        let request = request_to(
            &run,
            "qry",
            "POST",
            "/v1/search?q=1&api_key=client-copy",
            "Content-Length: 0\r\n",
        );
        let proxy = run.proxy;
        let held = tokio::spawn(async move { raw(proxy, &request).await });
        let approval = waiting_approval(&run.console).await;
        assert_eq!(approval.service, "qry");
        assert_eq!(
            approval.query, "q=1",
            "the client copy of the parameter is dropped"
        );
        let page = admin_page(&run.console, &format!("/approvals/{}", approval.id)).await;
        assert!(page.contains("/v1/search?q=1"), "{page}");
        let index = admin_page(&run.console, "/").await;
        assert!(index.contains("/v1/search?q=1"), "{index}");
        for text in [&page, &index] {
            assert!(
                !text.contains("api_key") && !text.contains("client-copy"),
                "{text}"
            );
        }
        run.console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("approve");
        let resp = held.await.expect("task");
        assert!(
            last_seen(&run.seen)
                .contains(&format!("target=/v1/search?q=1&api_key={QUERY_VALUE}\n"))
        );
        assert!(
            resp.contains("target=/v1/search?q=1&api_key=[redacted]\n"),
            "{resp}"
        );
        let mut shown = vec![resp];

        let request = request_to(&run, "bot", "POST", "/sendMessage", "Content-Length: 0\r\n");
        let held = tokio::spawn(async move { raw(proxy, &request).await });
        let approval = waiting_approval(&run.console).await;
        assert_eq!(approval.service, "bot");
        assert_eq!(approval.path, "/sendMessage");
        let page = admin_page(&run.console, &format!("/approvals/{}", approval.id)).await;
        assert!(page.contains("/sendMessage"), "{page}");
        assert!(!page.contains("/bot"), "{page}");
        run.console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("approve");
        let resp = held.await.expect("task");
        assert!(last_seen(&run.seen).contains(&format!("target=/bot{PATH_VALUE}/sendMessage\n")));
        assert!(
            resp.contains("target=/bot[redacted]/sendMessage\n"),
            "{resp}"
        );
        shown.push(resp);

        let pushes = run.push.take();
        assert_eq!(pushes.len(), 2);
        assert!(
            pushes[0].body.contains("/v1/search?q=1 "),
            "{}",
            pushes[0].body
        );
        assert!(!pushes[0].body.contains("api_key"), "{}", pushes[0].body);
        shown.extend(
            pushes
                .iter()
                .flat_map(|push| [push.title.clone(), push.body.clone()]),
        );
        for approval in run.console.approvals() {
            shown.push(admin_page(&run.console, &format!("/approvals/{}", approval.id)).await);
        }
        shown.push(admin_page(&run.console, "/").await);
        shown.push(audit_text(&run));
        for text in &shown {
            assert!(
                !text
                    .to_ascii_lowercase()
                    .contains(&synthetic_github_token().to_ascii_lowercase())
            );
            assert!(!text.contains("header-value"));
            assert!(!text.contains(&run.token));
        }
        let metrics = run.console.render_metrics(0);
        assert!(metrics.contains("boopie_approvals_total{outcome=\"approved\"} 2\n"));
        assert!(
            metrics.contains("boopie_credential_fetch_duration_seconds_count{source=\"file\"} 1\n")
        );
        // Four secret-store services, and three more calls to `hdr`.
        assert!(metrics.contains(
            "boopie_credential_fetch_duration_seconds_count{source=\"secret_store\"} 7\n"
        ));
        for value in [
            "/v1/search",
            "?q=1",
            "api_key",
            "client-copy",
            "127.0.0.1",
            "HDR_KEY",
            "basic.password",
            "a@example.com",
            "agent",
            &run.token,
            &approval.session_id,
            &crate::console::body_sha256(run.token.as_bytes()),
        ] {
            assert!(!metrics.contains(value));
        }
        crate::metrics::tests::series(
            &metrics,
            &["hdr", "qry", "bot", "basic", "gone", "bad", "plain"],
        );
        shown.push(metrics);
        assert!(
            shown
                .iter()
                .all(|s| !s.contains(marker) && !s.contains(&url))
        );
        for form in value_forms() {
            for text in &shown {
                assert!(!text.contains(&form), "{form} was shown: {text}");
            }
        }
    }

    #[tokio::test]
    async fn a_service_that_echoes_its_credential_gives_the_agent_a_scrubbed_copy() {
        let run = placements().await;
        let token = synthetic_github_token();
        for (service, target) in [
            ("hdr", "/leak"),
            ("qry", "/leak?q=1"),
            ("bot", "/leak"),
            ("basic", "/leak"),
            ("plain", "/leak"),
        ] {
            let resp = call_to(&run, service, "GET", target, "").await;
            assert!(resp.starts_with("HTTP/1.1 401 "), "{service}: {resp}");
            assert_eq!(decision(&resp), None, "{service}: the service answered");
            let (head, body) = resp.split_once("\r\n\r\n").expect("head");
            let body: serde_json::Value = serde_json::from_str(body).expect("still JSON");
            for form in value_forms() {
                assert!(!resp.contains(&form), "{service}: {form} reached the agent");
            }
            let count: usize = header_of(&resp, REDACTED_HEADER)
                .expect("redaction header")
                .parse()
                .expect("count");
            assert_eq!(
                head.matches(REDACTED_HEADER).count(),
                1,
                "the upstream copy was not dropped: {head}"
            );
            assert!(
                !head.contains("content-digest"),
                "a digest of the old body: {head}"
            );
            if service == "plain" {
                assert_eq!(body["pat"], token.as_str(), "{service}");
                assert!(resp.contains("-----BEGIN PRIVATE KEY-----"), "{service}");
                assert_eq!(count, 2, "{service}: {resp}");
            } else {
                assert_eq!(body["pat"], "[redacted]", "{service}");
                assert_eq!(body["pem"], "[redacted]", "{service}");
                assert!(!resp.contains(&token), "{service}");
                assert!(!resp.contains("PRIVATE KEY"), "{service}");
            }
        }
        let qry = call_to(&run, "qry", "GET", "/leak?q=1", "").await;
        assert!(
            qry.contains("\r\nlocation: /leak?q=1&api_key=[redacted]\r\n"),
            "{qry}"
        );
        let bot = call_to(&run, "bot", "GET", "/leak", "").await;
        assert!(
            bot.contains("\r\nlocation: /bot[redacted]/leak\r\n"),
            "{bot}"
        );
        assert!(bot.contains(r#""target":"\/bot[redacted]\/leak""#), "{bot}");
        let basic = call_to(&run, "basic", "GET", "/leak", "").await;
        assert!(
            basic.contains("\r\nx-echo-auth: Basic [redacted]\r\n"),
            "{basic}"
        );

        let audit = audit_text(&run);
        let lines: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .filter(|line: &serde_json::Value| line["event"] == "response_scrubbed")
            .collect();
        assert_eq!(lines.len(), 8, "{audit}");
        let hdr = &lines[0];
        assert_eq!(hdr["service"], "hdr");
        assert_eq!(hdr["method"], "GET");
        assert_eq!(hdr["path"], "/leak");
        assert_eq!(hdr["status"], 401);
        assert_eq!(
            hdr["redacted"],
            serde_json::json!({"value": 2, "github_token": 1, "private_key": 1})
        );
        assert_eq!(hdr["headers"], serde_json::json!([]));
        assert_eq!(hdr["other_headers"], 1);
        assert_eq!(lines[1]["headers"], serde_json::json!(["location"]));
        assert_eq!(lines[1]["other_headers"], 0);
        assert!(!audit.contains("x-echo-key"));
        let plain = &lines[4];
        assert_eq!(plain["service"], "plain");
        assert_eq!(plain["redacted"], serde_json::json!({"value": 2}));
        for form in value_forms() {
            assert!(!audit.contains(&form), "{form} reached the audit log");
        }
        assert!(!audit.contains(&token), "{audit}");
        assert!(
            !audit.contains("PRIVATE KEY") && !audit.contains("AAAA"),
            "{audit}"
        );
        assert!(!audit.contains("[redacted]"), "{audit}");
    }

    fn last_scrub_event(audit: &str) -> serde_json::Value {
        audit
            .lines()
            .rev()
            .map(|line| serde_json::from_str(line).expect("audit JSON"))
            .find(|row: &serde_json::Value| row["event"] == "response_scrubbed")
            .expect("scrub event")
    }

    #[tokio::test]
    async fn secret_header_names_never_reach_the_agent_or_the_audit_log() {
        let run = placements().await;
        for route in [request_to, reverse_request] {
            for path in [
                "/field-name",
                "/field-both",
                "/field-encoded",
                "/field-token",
            ] {
                let resp = raw(run.proxy, &route(&run, "hdr", "GET", path, "")).await;
                assert!(resp.starts_with("HTTP/1.1 200 "));
                assert_eq!(header_of(&resp, REDACTED_HEADER).as_deref(), Some("1"));
                let audit = audit_text(&run);
                for shown in [resp, audit.to_lowercase()] {
                    assert!(!shown.contains("header-value"));
                    assert!(!shown.contains(&synthetic_github_token().to_lowercase()));
                    assert!(!shown.contains(&run.token));
                }
                let row = last_scrub_event(&audit);
                assert_eq!(row["path"], path);
                assert_eq!(row["dropped_headers"], 1);
                assert_eq!(row["other_headers"], 0);
                assert_eq!(row["headers"], serde_json::json!([]));
                let kind = if path == "/field-token" {
                    "github_token"
                } else {
                    "value"
                };
                assert_eq!(row["redacted"][kind], 1);
            }
        }
    }

    #[tokio::test]
    async fn html_echoes_are_removed_and_only_standard_names_are_audited_on_both_routes() {
        for key in [format!("abcdefgh{}", 1234), format!("abc_def.{}", 12345)] {
            let run = placements_with_header(&key).await;
            for route in [request_to, reverse_request] {
                let resp = raw(run.proxy, &route(&run, "hdr", "GET", "/html", "")).await;
                assert!(resp.starts_with("HTTP/1.1 400 "));
                assert!(resp.ends_with("\r\n\r\n<[redacted]> <[redacted]> <[redacted]>"));
                assert_eq!(header_of(&resp, "x-custom").as_deref(), Some("[redacted]"));
                assert_eq!(header_of(&resp, REDACTED_HEADER).as_deref(), Some("6"));
                let audit = audit_text(&run);
                for shown in [&resp, &audit, &admin_page(&run.console, "/").await] {
                    for form in [&key, &run.token, "&#97", "%26%2397", "&lowbar;", "&period;"] {
                        assert!(!shown.contains(form));
                    }
                }
                assert!(!audit.contains("x-custom"));
                let row = last_scrub_event(&audit);
                assert_eq!(row["headers"], serde_json::json!(["location"]));
                assert_eq!(row["other_headers"], 1);
                assert_eq!(row["dropped_headers"], 1);
                assert_eq!(row["redacted"]["value"], 6);
            }
        }
    }

    #[tokio::test]
    async fn partial_escapes_are_scrubbed_on_both_routes() {
        let run = placements().await;
        for (request, prefix) in [
            (
                request_to(&run, "hdr", "GET", "/partial", ""),
                String::new(),
            ),
            (
                reverse_request(&run, "hdr", "GET", "/partial", ""),
                format!("/r/127.0.0.1:{}", run.ports["hdr"]),
            ),
        ] {
            let resp = raw(run.proxy, &request).await;
            assert!(resp.starts_with("HTTP/1.1 400 "));
            assert_eq!(
                header_of(&resp, "location"),
                Some(format!("{prefix}/[redacted]/end"))
            );
            assert!(resp.ends_with("\r\n\r\n[redacted]"));
            assert_eq!(header_of(&resp, REDACTED_HEADER).as_deref(), Some("2"));
            assert!(!audit_text(&run).contains("header-value"));
        }
    }

    #[tokio::test]
    async fn empty_encoded_responses_keep_the_status_and_scrub_the_headers() {
        let run = placements().await;
        for (method, path, status) in [
            ("HEAD", "/gzip", 200),
            ("GET", "/gzip-empty", 200),
            ("GET", "/gzip-204", 204),
            ("GET", "/gzip-304", 304),
        ] {
            let resp = call_to(&run, "hdr", method, path, "").await;
            assert!(resp.starts_with(&format!("HTTP/1.1 {status} ")));
            assert_eq!(
                header_of(&resp, "x-echo-key").as_deref(),
                Some("[redacted]")
            );
            assert!(resp.ends_with("\r\n\r\n"));
        }
        assert!(!audit_text(&run).contains("response_refused"));
    }

    #[tokio::test]
    async fn ranges_are_stripped_and_partial_responses_refused() {
        let run = placements().await;
        let headers = "RaNgE: bytes=0-3\r\nIf-Range: \"tag\"\r\n";
        for path in ["/partial-status", "/partial-range", "/partial-multipart"] {
            let resp = call_to(&run, "hdr", "GET", path, headers).await;
            assert!(resp.starts_with("HTTP/1.1 502 "), "{resp}");
            assert_eq!(decision(&resp).as_deref(), Some("upstream_error"));
            assert!(header_of(&resp, "x-slice").is_none());
            assert!(!resp.ends_with("part"));
            let seen = last_seen(&run.seen);
            let names = seen
                .lines()
                .find(|line| line.starts_with("names="))
                .expect("upstream header names");
            assert!(!names.contains("range"), "{names}");
        }
        assert_eq!(audit_text(&run).matches("partial_content").count(), 3);
    }

    #[tokio::test]
    async fn a_compressed_response_is_refused_because_it_cannot_be_checked() {
        let run = placements().await;
        let resp = call_to(&run, "hdr", "GET", "/gzip", "Accept-Encoding: gzip\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 502 "), "{resp}");
        assert_eq!(decision(&resp).as_deref(), Some("upstream_error"));
        assert!(resp.ends_with("boopie cannot check it"), "{resp}");
        assert!(last_seen(&run.seen).contains("enc=identity\n"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
        let audit = audit_text(&run);
        let refused: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .filter(|line: &serde_json::Value| line["event"] == "response_refused")
            .collect();
        assert_eq!(refused.len(), 1, "{audit}");
        assert_eq!(refused[0]["service"], "hdr");
        assert_eq!(refused[0]["reason"], "content_encoding");
        assert_eq!(refused[0]["status"], 200);
        for form in value_forms() {
            assert!(!audit.contains(&form) && !resp.contains(&form), "{form}");
        }
    }

    #[test]
    fn only_identity_and_chunked_are_passed_on() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (name, value) in pairs {
                map.append(*name, reqwest::header::HeaderValue::from_static(value));
            }
            map
        };
        assert!(!encoded(&headers(&[])));
        assert!(!encoded(&headers(&[("content-encoding", "identity")])));
        assert!(!encoded(&headers(&[("transfer-encoding", "chunked")])));
        assert!(encoded(&headers(&[("content-encoding", "gzip")])));
        assert!(encoded(&headers(&[("content-encoding", "Identity, br")])));
        assert!(encoded(&headers(&[("transfer-encoding", "gzip, chunked")])));
        assert!(encoded(&headers(&[
            ("content-encoding", "identity"),
            ("content-encoding", "deflate"),
        ])));
        assert!(!forward_request_header("accept-encoding", None));
        assert!(!forward_response_header(REDACTED_HEADER));
    }

    fn decision(resp: &str) -> Option<String> {
        header_of(resp, DECISION_HEADER)
    }

    fn header_of(resp: &str, name: &str) -> Option<String> {
        let head = resp.split("\r\n\r\n").next().unwrap_or("");
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    fn body(resp: &str) -> &str {
        resp.split_once("\r\n\r\n").map_or("", |(_, b)| b)
    }

    async fn route(
        run: &Running,
        method: &str,
        path: &str,
        token: Option<&str>,
        json: &str,
    ) -> String {
        let auth = token
            .map(|t| format!("Proxy-Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let length = if json.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", json.len())
        };
        raw(
            run.proxy,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: proxy.example\r\n{auth}{length}Connection: close\r\n\r\n{json}"
            ),
        )
        .await
    }

    #[tokio::test]
    async fn request_data_cannot_add_series_or_reach_the_metrics_route() {
        let run = running(Duration::from_secs(3)).await;
        let keys = || crate::metrics::tests::series(&run.console.render_metrics(0), &["up"]);
        let before = keys();
        let resp = route(&run, "GET", "/metrics", Some(&run.token), "").await;
        assert!(resp.starts_with("HTTP/1.1 404 "));
        assert_eq!(decision(&resp).as_deref(), Some("not_found"));
        for i in 0..1000 {
            let unique = crate::util::random_hex(8);
            let path = format!("http://{unique}.example.com/{unique}?q={unique}");
            let method = if i % 2 == 0 { "GET" } else { &unique };
            let resp = route(&run, method, &path, Some(&run.token), "").await;
            assert!(decision(&resp).is_some());
        }
        assert_eq!(keys(), before);
    }

    #[tokio::test]
    async fn every_refusal_the_proxy_writes_says_why() {
        let run = running(Duration::from_secs(3)).await;
        let none = raw(
            run.proxy,
            &format!(
                "GET http://127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                run.port
            ),
        )
        .await;
        assert!(none.starts_with("HTTP/1.1 407 "), "{none}");
        assert_eq!(decision(&none).as_deref(), Some("unauthenticated"));

        let wrong = raw(
            run.proxy,
            &format!(
                "GET http://127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
                run.port,
                "0".repeat(64)
            ),
        )
        .await;
        assert!(wrong.starts_with("HTTP/1.1 407 "), "{wrong}");
        assert_eq!(decision(&wrong).as_deref(), Some("unauthenticated"));

        let bad_path = call(&run, "GET", "/v1/.%2e/x", "").await;
        assert_eq!(decision(&bad_path).as_deref(), Some("bad_request"));

        let first = call(&run, "GET", "/slow/a", "").await;
        assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
        let limited = call(&run, "GET", "/slow/b", "").await;
        assert!(limited.starts_with("HTTP/1.1 429 "), "{limited}");
        assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));

        std::fs::remove_file(run.creds.join("up.token")).expect("remove credential");
        let no_cred = call(&run, "GET", "/v1/items", "").await;
        assert!(no_cred.starts_with("HTTP/1.1 502 "), "{no_cred}");
        assert_eq!(
            decision(&no_cred).as_deref(),
            Some("credential_unavailable")
        );

        let metrics = run.console.render_metrics(0);
        for outcome in ["forwarded", "rate_limited", "credential_unavailable"] {
            assert!(metrics.contains(&format!("boopie_proxy_requests_total{{vault=\"lab\",service=\"up\",outcome=\"{outcome}\"}} 1\n")));
        }
        assert!(
            metrics.contains(
                "boopie_upstream_duration_seconds_count{vault=\"lab\",service=\"up\"} 1\n"
            )
        );
        assert!(metrics.contains(
            "boopie_upstream_responses_total{vault=\"lab\",service=\"up\",class=\"2xx\"} 1\n"
        ));
        let unknown = route(&run, "GET", "/.boopie/v1/nothing", Some(&run.token), "").await;
        assert!(unknown.starts_with("HTTP/1.1 404 "), "{unknown}");
        assert_eq!(decision(&unknown).as_deref(), Some("not_found"));
        let wrong_method = route(&run, "DELETE", "/.boopie/v1/session", Some(&run.token), "").await;
        assert!(wrong_method.starts_with("HTTP/1.1 405 "), "{wrong_method}");
        assert_eq!(decision(&wrong_method).as_deref(), Some("bad_request"));
        let origin_form = route(&run, "GET", "/v1/items", Some(&run.token), "").await;
        assert!(origin_form.starts_with("HTTP/1.1 400 "), "{origin_form}");
        assert_eq!(decision(&origin_form).as_deref(), Some("bad_request"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_session_route_lists_services_and_no_credential() {
        let run = running(Duration::from_secs(3)).await;
        let anon = route(&run, "GET", "/.boopie/v1/session", None, "").await;
        assert!(anon.starts_with("HTTP/1.1 407 "), "{anon}");
        assert_eq!(decision(&anon).as_deref(), Some("unauthenticated"));

        let resp = route(&run, "GET", "/.boopie/v1/session", Some(&run.token), "").await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert_eq!(decision(&resp), None);
        let report: crate::agent_api::SessionReport =
            serde_json::from_str(body(&resp)).expect("report");
        assert_eq!(report.id, run.id);
        assert_eq!(report.vault, "lab");
        assert_eq!(report.state, crate::agent_api::SessionState::Open);
        assert_eq!(report.services.len(), 1);
        let service = &report.services[0];
        assert_eq!(service.name, "up");
        assert_eq!(service.host, format!("127.0.0.1:{}", run.port));
        assert_eq!(service.scheme, "http");
        assert_eq!(service.permission, crate::permission::Permission::Always);
        for needle in [
            "file-token",
            "up.token",
            "value_file",
            "Bearer ",
            run.token.as_str(),
        ] {
            assert!(!resp.contains(needle), "{needle} in {resp}");
        }
        assert!(!resp.contains("a@example.com"), "{resp}");

        run.console
            .stop_session(&run.id, "a@example.com")
            .expect("end");
        let ended = route(&run, "GET", "/.boopie/v1/session", Some(&run.token), "").await;
        let report: crate::agent_api::SessionReport =
            serde_json::from_str(body(&ended)).expect("report");
        assert_eq!(report.state, crate::agent_api::SessionState::Ended);
        assert!(report.services.is_empty());
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_session_token_in_the_url_never_reaches_policy_or_check() {
        let run = running(Duration::from_millis(200)).await;
        let token = &run.token;
        let encoded = format!("%{:02X}{}", token.as_bytes()[0], &token[1..]);
        for target in [
            format!("/v1/{token}"),
            format!("/v1/items?q={token}"),
            format!("/v1/prefix-{}-suffix", token.to_ascii_uppercase()),
            format!("/v1/{encoded}"),
            format!("/v1/items?q={encoded}"),
        ] {
            let check = format!(
                r#"{{"method":"GET","url":"http://127.0.0.1:{}{target}"}}"#,
                run.port
            );
            for response in [
                call(&run, "GET", &target, "").await,
                reverse(&run, "POST", &target, "Content-Length: 0\r\n").await,
                route(&run, "POST", CHECK_ROUTE, Some(token), &check).await,
            ] {
                assert!(response.starts_with("HTTP/1.1 400 "));
                assert_eq!(decision(&response).as_deref(), Some("bad_request"));
                assert_eq!(
                    body(&response),
                    "the session token is not accepted in the URL"
                );
                assert!(!response.to_ascii_lowercase().contains(token));
                assert!(!response.contains(&encoded));
            }
        }
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        assert!(run.console.approvals().is_empty());
        assert!(run.push.take().is_empty());
        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log");
        assert!(!audit.to_ascii_lowercase().contains(token));
        assert!(!audit.contains(&encoded));
        assert!(!audit.contains("\"path\""));
    }

    #[tokio::test]
    async fn sensitive_paths_are_redacted_on_every_console_audit_event() {
        let mut run = running_with_rules(
            Duration::from_secs(3),
            r#"[{"name":"budget","methods":["GET"],"path":"/v1/*","action":"rate_limit","max_requests":1,"window_secs":86400}]"#,
            "[]",
        ).await;
        let hex = crate::util::random_hex(32);
        let opaque = "Ab1Z".repeat(10);
        let target = format!("/v1/{hex}/{opaque}");
        let query_value = "Q7".repeat(20);
        let url = format!("{target}?q=1&key={query_value}");
        for allow in [true, false] {
            let (response, ()) = tokio::join!(
                reverse(&run, "POST", &url, "Content-Length: 0\r\n"),
                async {
                    let approval = waiting_approval(&run.console).await;
                    let page =
                        admin_page(&run.console, &format!("/approvals/{}", approval.id)).await;
                    assert!(page.contains(&target) && page.contains(&query_value));
                    assert!(!page.contains(&run.token) && !page.contains("file-token"));
                    run.console
                        .decide_approval(&approval.id, "operator", allow)
                        .expect("decision");
                }
            );
            if allow {
                assert!(response.starts_with("HTTP/1.1 200 "));
                assert!(
                    response.contains(&url),
                    "redaction changed the upstream request"
                );
            } else {
                assert_eq!(decision(&response).as_deref(), Some("approval_denied"));
            }
        }
        // Expire a third hold without waiting for the wall clock.
        let host = format!("127.0.0.1:{}", run.port);
        let Start::Hold(hold) =
            run.console
                .start_request(&run.token, "POST", &host, &target, "", &[])
        else {
            panic!("expected a hold");
        };
        run.console.note_timeout(&hold.approval_id);
        let pushes = run.push.take();
        assert_eq!(pushes.len(), 3);
        assert!(
            pushes[0]
                .body
                .contains("/v1/[redacted]/[redacted]?q=1&[redacted]")
        );
        for push in pushes {
            for secret in [&hex, &opaque, &query_value, &run.token] {
                assert!(!push.body.contains(secret));
            }
        }

        // Exercise the real file credential in the client path, including
        // on the first refusal after the global budget is spent.
        let credential = "Z8xY".repeat(10);
        write_secret(&run.creds, "up.token", &credential);
        let target = format!("/v1/{hex}/{credential}");
        let ok = call(&run, "GET", &target, "").await;
        assert!(ok.starts_with("HTTP/1.1 200 "));
        // The upstream got the value; the agent's copy of its echo has it replaced.
        assert!(ok.contains("auth=Bearer [redacted]"), "{ok}");
        assert!(!ok.contains(&credential));
        let limited = reverse(&run, "GET", &target, "").await;
        assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));
        let blocked = call(&run, "GET", &format!("/admin/{hex}/{credential}"), "").await;
        assert_eq!(decision(&blocked).as_deref(), Some("denied"));
        let token = std::mem::replace(&mut run.token, "0".repeat(64));
        let anonymous = call(&run, "GET", &format!("/v1/{token}/{credential}"), "").await;
        assert_eq!(decision(&anonymous).as_deref(), Some("unauthenticated"));
        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log");
        let refusals = audited_refusals(&audit);
        let anonymous_record = refusals.last().expect("anonymous refusal");
        assert_eq!(anonymous_record["message"], "session refused");
        assert!(anonymous_record.get("service").is_none());
        assert!(anonymous_record.get("session").is_none());
        let activity = admin_page(&run.console, "/activity").await;
        assert_eq!(activity.matches("<td>Allowed</td>").count(), 2);
        assert_eq!(activity.matches("<td>Held for approval</td>").count(), 3);
        // The anonymous refusal remains in audit.log, but has no attributable vault.
        assert_eq!(activity.matches("<td>Blocked</td>").count(), 2);
        assert!(!activity.contains("not recorded"));
        assert_eq!(activity.matches("<td>Blocked (timed out)</td>").count(), 1);
        assert_eq!(activity.matches("<td>Rate limited</td>").count(), 1);
        assert!(!activity.contains("/v1/") && !activity.contains("q=1"));
        assert!(run.push.take().is_empty());
        assert_eq!(
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit"),
            audit
        );
        for text in [&audit, &limited, &blocked, &anonymous, &activity] {
            for secret in [&hex, &opaque, &token, &query_value, &credential] {
                assert!(!text.contains(secret));
            }
        }
        let mut events = Vec::new();
        for line in audit.lines() {
            let record: serde_json::Value = serde_json::from_str(line).expect("audit line");
            if let Some(path) = record["path"].as_str() {
                assert!(path.ends_with("/[redacted]/[redacted]"));
                assert_eq!(record["path_redacted"], true);
                assert!(record.get("query").is_none());
                events.push(record["event"].as_str().expect("event").to_string());
            }
        }
        events.sort();
        assert_eq!(
            events,
            [
                "approval_request",
                "approval_request",
                "approval_request",
                "approval_timeout",
                "approval_vote",
                "approve",
                "deny",
                "proxy_deny",
                "proxy_deny",
                "proxy_forward",
                "proxy_forward",
                "proxy_rate_limited",
                "response_scrubbed",
                "response_scrubbed"
            ]
        );
    }

    fn audited_refusals(audit: &str) -> Vec<serde_json::Value> {
        audit
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("audit line"))
            .filter(|line| line["event"] == "proxy_deny" || line["event"] == "proxy_rate_limited")
            .collect()
    }

    #[tokio::test]
    async fn activity_filters_policy_refusals_by_the_service_matched_at_decision_time() {
        let run = running(Duration::from_secs(3)).await;
        let blocked = call(&run, "GET", "/admin/root?key=not-for-audit", "").await;
        assert_eq!(decision(&blocked).as_deref(), Some("denied"));
        assert!(
            call(&run, "GET", "/slow/a", "")
                .await
                .starts_with("HTTP/1.1 200 ")
        );
        let limited = call(&run, "GET", "/slow/b?key=not-for-audit", "").await;
        assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);

        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit");
        let refusals = audited_refusals(&audit);
        assert_eq!(refusals.len(), 2);
        assert_eq!(refusals[0]["event"], "proxy_deny");
        assert_eq!(refusals[1]["event"], "proxy_rate_limited");
        for record in &refusals {
            assert_eq!(record["service"], "up");
            assert_eq!(record["rule_scope"], "service");
            assert_eq!(record["session"], run.id);
            assert_eq!(record["vault"], "lab");
        }
        // Older refusals have no service, even for the same session and host.
        let legacy = serde_json::json!({
            "event": "proxy_deny", "unix": 1, "session": run.id, "host": refusals[0]["host"]
        });
        std::fs::write(run.state.join("audit.log.1"), format!("{legacy}\n")).expect("legacy");
        let all = admin_page(&run.console, "/activity?outcome=blocked").await;
        assert_eq!(all.matches("<td>Blocked</td>").count(), 2);
        assert!(all.contains("not recorded"));
        run.console.stop_session(&run.id, "operator").expect("stop");
        crate::console::lock(&run.console.inner)
            .sessions
            .purge(u64::MAX)
            .expect("purge");
        assert!(run.console.session(&run.id).is_none());
        let purged = admin_page(&run.console, "/activity?outcome=blocked").await;
        assert_eq!(
            purged.matches("<td>Blocked</td>").count(),
            1,
            "only attributed rows remain"
        );
        assert!(!purged.contains("not recorded"));
        for (outcome, label) in [("blocked", "Blocked"), ("rate_limited", "Rate limited")] {
            let matched = admin_page(
                &run.console,
                &format!("/activity?service=up&outcome={outcome}"),
            )
            .await;
            assert_eq!(matched.matches("<tr><td>").count(), 1);
            assert!(matched.contains(&format!("<td>{label}</td>")));
            assert!(matched.contains("<code>up</code>") && matched.contains(&run.id));
            let other = admin_page(
                &run.console,
                &format!("/activity?service=other&outcome={outcome}"),
            )
            .await;
            assert!(other.contains("No matching decisions"));
            for text in [&blocked, &limited, &audit, &all, &matched, &other] {
                for secret in ["file-token", run.token.as_str(), "not-for-audit"] {
                    assert!(!text.contains(secret));
                }
            }
        }
        assert!(run.push.take().is_empty());
    }

    #[tokio::test]
    async fn global_and_vault_rules_refuse_before_the_service_rules() {
        let run = running_with_rules(
            Duration::from_millis(200),
            r#"[{"name":"no-exports","path":"/v1/export*","action":"block"},
                {"name":"daily","methods":["GET"],"path":"/v1/*","action":"rate_limit","max_requests":2,"window_secs":86400}]"#,
            r#"[{"name":"hold-puts","methods":["PUT"],"path":"*","action":"approval"},
                {"name":"no-admin","path":"/admin/*","action":"block"}]"#,
        )
        .await;
        let mut shown = Vec::new();
        let check = |method: &str, path: &str| {
            format!(
                r#"{{"method":"{method}","url":"http://127.0.0.1:{}{path}"}}"#,
                run.port
            )
        };

        let report = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &check("GET", "/v1/export"),
        )
        .await;
        let block: crate::agent_api::CheckReport =
            serde_json::from_str(body(&report)).expect("check report");
        assert_eq!(block.outcome, crate::agent_api::Outcome::Deny);
        assert_eq!(block.rule_scope.as_deref(), Some("global"));
        assert_eq!(block.rule.as_deref(), Some("no-exports"));
        shown.push(report);
        for blocked in [
            call(&run, "GET", "/v1/export", "").await,
            reverse(&run, "GET", "/v1/export", "").await,
        ] {
            assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
            assert!(
                blocked.contains("blocked by global rule no-exports"),
                "{blocked}"
            );
            assert_eq!(decision(&blocked).as_deref(), Some("denied"));
            shown.push(blocked);
        }

        // The vault's no-admin is named, not the service rule of that name.
        let admin = call(&run, "GET", "/admin/root", "").await;
        assert!(admin.contains("blocked by vault rule no-admin"), "{admin}");
        shown.push(admin);

        let report = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &check("PUT", "/v1/items"),
        )
        .await;
        shown.push(report.clone());
        let report: crate::agent_api::CheckReport =
            serde_json::from_str(body(&report)).expect("check report");
        assert_eq!(report.outcome, crate::agent_api::Outcome::Approval);
        assert_eq!((report.step, report.reason.as_str()), (6, "approval_rule"));
        assert_eq!(report.rule.as_deref(), Some("hold-puts"));
        assert_eq!(report.rule_scope.as_deref(), Some("vault"));
        assert_eq!(report.message, "vault rule hold-puts needs approval");

        // Both routes hold the PUT and neither forwards on timeout.
        for held in [
            call(&run, "PUT", "/v1/items", "Content-Length: 0\r\n").await,
            reverse(&run, "PUT", "/v1/items", "Content-Length: 0\r\n").await,
        ] {
            assert!(held.starts_with("HTTP/1.1 403 "), "{held}");
            assert_eq!(decision(&held).as_deref(), Some("approval_timeout"));
            shown.push(held);
        }
        let pushes = run.push.take();
        assert_eq!(pushes.len(), 2);
        for push in pushes {
            assert!(push.body.contains("/v1/items"));
            shown.extend([push.title, push.body, push.click.expect("approval link")]);
        }
        for approval in run.console.approvals() {
            assert_eq!(approval.path, "/v1/items");
            shown.push(admin_page(&run.console, &format!("/approvals/{}", approval.id)).await);
        }

        // The two routes spend the same global budget.
        for ok in [
            call(&run, "GET", "/v1/a", "").await,
            reverse(&run, "GET", "/v1/b", "").await,
        ] {
            assert!(ok.starts_with("HTTP/1.1 200 "), "{ok}");
        }
        for limited in [
            reverse(&run, "GET", "/v1/c", "").await,
            call(&run, "GET", "/v1/d", "").await,
        ] {
            assert!(limited.starts_with("HTTP/1.1 429 "), "{limited}");
            assert!(
                limited.contains("rate limit reached for global rule daily (2 per day)"),
                "{limited}"
            );
            assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));
            shown.push(limited);
        }
        let report = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &check("GET", "/v1/c"),
        )
        .await;
        let rate: crate::agent_api::CheckReport =
            serde_json::from_str(body(&report)).expect("check report");
        assert_eq!(rate.outcome, crate::agent_api::Outcome::RateLimited);
        assert_eq!(rate.rule_scope.as_deref(), Some("global"));
        assert_eq!(rate.rule.as_deref(), Some("daily"));
        shown.push(report);
        assert_eq!(run.hits.load(Ordering::SeqCst), 2);

        let index = admin_page(&run.console, "/").await;
        assert!(index.contains("Rules for every vault"), "{index}");
        assert!(index.contains("no-exports (block)"), "{index}");
        assert!(index.contains("daily (2 per day)"), "{index}");
        assert!(index.contains("hold-puts (needs approval)"), "{index}");
        shown.push(index);
        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log");
        assert!(audit.contains("blocked by global rule no-exports"));
        let refusals = audited_refusals(&audit);
        assert_eq!(refusals.len(), 3, "one refusal per session and rule");
        for (line, (event, scope, rule)) in refusals.iter().zip([
            ("proxy_deny", "global", "no-exports"),
            ("proxy_deny", "vault", "no-admin"),
            ("proxy_rate_limited", "global", "daily"),
        ]) {
            assert_eq!(line["session"], run.id);
            assert_eq!(line["service"], "up");
            assert_eq!(line["event"], event);
            assert_eq!(line["rule_scope"], scope);
            assert_eq!(line["rule"], rule);
        }
        shown.push(audit);
        for text in &shown {
            assert!(!text.contains("file-token"), "the credential was shown");
            assert!(!text.contains(&run.token), "the token was shown");
        }
    }

    #[tokio::test]
    async fn offline_cases_predict_forwarding_refusal_and_holds_on_the_wire() {
        use crate::agent_api::Outcome;
        use crate::console::policy_cases::run_cases;

        let run = running(Duration::from_secs(5)).await;
        let url = |path: &str| format!("http://127.0.0.1:{}{path}", run.port);
        let cases = serde_json::json!({"session":{"vault":"lab"},"cases":[
            {"method":"GET","url":url("/slow/a"),"expect":"allow"},
            {"method":"GET","url":url("/slow/b"),"sent_before":1,"expect":"rate_limited"},
            {"method":"GET","url":url("/admin/root"),"expect":"deny"},
            {"method":"POST","url":url("/v1/items"),"expect":"approval"}
        ]});
        let report =
            run_cases(&run.console.config(), cases.to_string().as_bytes()).expect("offline cases");
        assert_eq!(report.passed, 4);
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        assert!(run.console.approvals().is_empty());
        let output = serde_json::to_string(&report).expect("report");
        assert!(!output.contains(&run.token) && !output.contains("file-token"));
        // The wire method is case-sensitive; operator tests must not fix it up.
        let lowercase = call(&run, "get", "/slow/a", "").await;
        assert!(lowercase.starts_with("HTTP/1.1 400 "));
        assert_eq!(decision(&lowercase).as_deref(), Some("bad_request"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        for case in report.cases {
            let before = run.hits.load(Ordering::SeqCst);
            let got = case.got;
            let request = call(&run, &got.method, &got.path, "Content-Length: 0\r\n");
            match got.outcome {
                Outcome::Allow => assert!(request.await.starts_with("HTTP/1.1 200 ")),
                Outcome::Deny => assert!(request.await.starts_with("HTTP/1.1 403 ")),
                Outcome::RateLimited => assert!(request.await.starts_with("HTTP/1.1 429 ")),
                Outcome::Approval => {
                    let (response, ()) = tokio::join!(request, async {
                        let held = waiting_approval(&run.console).await;
                        assert_eq!(held.path, got.path);
                        assert_eq!(run.hits.load(Ordering::SeqCst), before);
                        run.console
                            .decide_approval(&held.id, "approver", false)
                            .expect("deny held request");
                    });
                    assert_eq!(decision(&response).as_deref(), Some("approval_denied"));
                }
            }
            assert_eq!(
                run.hits.load(Ordering::SeqCst),
                before + usize::from(got.outcome == Outcome::Allow)
            );
        }
    }

    #[tokio::test]
    async fn an_approval_cannot_bypass_a_newly_spent_limit() {
        let mut run = running_with_rules(
            Duration::from_secs(3),
            r#"[{"name":"slow","path":"/v1/*","action":"rate_limit","max_requests":1,"window_secs":86400}]"#,
            r#"[{"name":"hold-puts","methods":["PUT"],"path":"*","action":"approval"}]"#,
        ).await;
        let (held, ()) = tokio::join!(
            reverse(&run, "PUT", "/v1/items", "Content-Length: 0\r\n"),
            async {
                let approval = waiting_approval(&run.console).await;
                let ok = call(&run, "GET", "/v1/a", "").await;
                assert!(ok.starts_with("HTTP/1.1 200 "));
                let arrival = call(&run, "GET", "/v1/b", "").await;
                assert_eq!(decision(&arrival).as_deref(), Some("rate_limited"));
                run.console
                    .decide_approval(&approval.id, "operator", true)
                    .expect("approve");
            }
        );
        assert_eq!(decision(&held).as_deref(), Some("rate_limited"));
        assert_eq!(run.hits.load(Ordering::SeqCst), 1);

        // The service's identically named rule gets a separate audit entry.
        let ok = call(&run, "GET", "/slow/a", "").await;
        assert!(ok.starts_with("HTTP/1.1 200 "));
        let limited = call(&run, "GET", "/slow/b", "").await;
        assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));

        // Sessions share the budget, not the audit throttle.
        let second = run
            .console
            .create_session("other", "operator", "lab", &["up".into()], 2)
            .expect("session");
        let first_token = run.token;
        run.token = run.console.take_reveal(&second, "operator").expect("token");
        let other = reverse(&run, "GET", "/slow/c?private=not-for-audit", "").await;
        assert_eq!(decision(&other).as_deref(), Some("rate_limited"));
        let audit =
            std::fs::read_to_string(run.state.join(crate::audit::AUDIT_FILE)).expect("audit log");
        for text in [&held, &limited, &other, &audit] {
            for secret in ["file-token", &first_token, &run.token, "not-for-audit"] {
                assert!(!text.contains(secret), "a refusal included sensitive data");
            }
        }
        let limits = audited_refusals(&audit);
        assert_eq!(limits.len(), 4);
        assert!(
            limits
                .iter()
                .all(|line| line["event"] == "proxy_rate_limited")
        );
        assert_eq!(limits[0]["rule_scope"], "global");
        assert_eq!(limits[0]["method"], "GET");
        assert!(limits[0].get("approved").is_none());
        assert!(
            limits
                .iter()
                .all(|line| line.get("path_redacted").is_none())
        );
        assert_eq!(limits[1]["rule_scope"], "global");
        assert_eq!(limits[1]["method"], "PUT");
        assert_eq!(limits[1]["approved"], true);
        assert_eq!(limits[1]["service"], "up");
        assert_eq!(limits[2]["rule_scope"], "service");
        assert_eq!(limits[3]["session"], second);
        assert!(limits.iter().all(|line| line["rule"] == "slow"));
    }

    #[tokio::test]
    async fn check_runs_the_policy_without_a_call_or_an_approval() {
        let run = running(Duration::from_secs(3)).await;
        let ask = |method: &str, path: &str| {
            format!(
                r#"{{"method":"{method}","url":"http://127.0.0.1:{}{path}"}}"#,
                run.port
            )
        };
        let report = |resp: &str| -> crate::agent_api::CheckReport {
            assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
            serde_json::from_str(body(resp)).expect("check report")
        };
        use crate::agent_api::Outcome;

        let held = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &ask("POST", "/v1/items"),
        )
        .await;
        let held = report(&held);
        assert_eq!(held.outcome, Outcome::Approval);
        assert_eq!((held.step, held.reason.as_str()), (6, "approval_rule"));
        assert_eq!(held.rule.as_deref(), Some("writes"));
        assert!(
            run.console.approvals().is_empty(),
            "check created an approval"
        );

        let blocked = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &ask("GET", "/admin/root"),
        )
        .await;
        let blocked = report(&blocked);
        assert_eq!(blocked.outcome, Outcome::Deny);
        assert_eq!(blocked.rule.as_deref(), Some("no-admin"));
        assert_eq!(blocked.message, "blocked by no-admin");

        let allowed = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &ask("GET", "/v1/items"),
        )
        .await;
        let allowed = report(&allowed);
        assert_eq!(allowed.outcome, Outcome::Allow);
        assert_eq!(
            (allowed.step, allowed.reason.as_str()),
            (8, "service_permission")
        );

        for _ in 0..3 {
            let slow = route(
                &run,
                "POST",
                "/.boopie/v1/check",
                Some(&run.token),
                &ask("GET", "/slow/a"),
            )
            .await;
            assert_eq!(
                report(&slow).outcome,
                Outcome::Allow,
                "a check counted against the limit"
            );
        }

        let elsewhere = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            r#"{"method":"GET","url":"http://evil.example/x"}"#,
        )
        .await;
        let elsewhere = report(&elsewhere);
        assert_eq!(elsewhere.outcome, Outcome::Deny);
        assert_eq!(elsewhere.reason, "no_service");

        let tls = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &format!(
                r#"{{"method":"GET","url":"https://127.0.0.1:{}/v1"}}"#,
                run.port
            ),
        )
        .await;
        assert!(tls.starts_with("HTTP/1.1 400 "), "{tls}");
        assert_eq!(decision(&tls).as_deref(), Some("bad_request"));
        let dots = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &ask("GET", "/v1/.%2e/admin"),
        )
        .await;
        assert!(dots.starts_with("HTTP/1.1 400 "), "{dots}");
        let verb = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            Some(&run.token),
            &ask("CONNECT", "/v1"),
        )
        .await;
        assert!(verb.starts_with("HTTP/1.1 400 "), "{verb}");
        let anon = route(
            &run,
            "POST",
            "/.boopie/v1/check",
            None,
            &ask("GET", "/v1/items"),
        )
        .await;
        assert!(anon.starts_with("HTTP/1.1 407 "), "{anon}");

        assert_eq!(
            run.hits.load(Ordering::SeqCst),
            0,
            "a check reached the upstream"
        );
        assert!(run.console.approvals().is_empty());
    }

    #[test]
    fn reverse_targets_stay_inside_their_prefix() {
        let (host, path, query) = parse_reverse("api.example.com/v1/items?q=1").expect("target");
        assert_eq!(
            (host.as_str(), path.as_str(), query.as_str()),
            ("api.example.com", "/v1/items", "q=1")
        );
        let (host, path, _) = parse_reverse("api.example.com:8443").expect("bare host");
        assert_eq!(
            (host.as_str(), path.as_str()),
            ("api.example.com:8443", "/")
        );
        let (_, path, _) = parse_reverse("api.example.com/v1/file%2etxt").expect("decoded dot");
        assert_eq!(path, "/v1/file.txt");
        for bad in [
            "",
            "/api.example.com/v1",
            "../evil.example/x",
            "./api.example.com/x",
            "%2e%2e/evil.example/x",
            "api.example.com/../evil.example/x",
            "api.example.com/v1/.%2e/.%2e/evil.example/x",
            "api.example.com/%2e%2e/evil.example/x",
            "api.example.com%2fevil.example/x",
            "api.example.com/%2f/evil.example/x",
            "api.example.com/%5c/evil.example/x",
            "api.example.com\\evil.example/x",
            "api.example.com//evil.example/x",
            "user@api.example.com/x",
            "api.example.com@evil.example/x",
            "API.example.com/x",
            "http://evil.example/x",
            "https://evil.example/x",
            "http:/evil.example/x",
        ] {
            assert!(parse_reverse(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn reverse_redirects_stay_on_the_route_or_are_dropped() {
        for (location, want) in [
            (
                "/v2/items?page=2",
                Some("/r/api.example.com/v2/items?page=2"),
            ),
            (
                "https://api.example.com/v2/items",
                Some("/r/api.example.com/v2/items"),
            ),
            ("HTTPS://API.EXAMPLE.COM/v2", Some("/r/api.example.com/v2")),
            ("https://api.example.com", Some("/r/api.example.com/")),
            (
                "https://api.example.com?page=2",
                Some("/r/api.example.com/?page=2"),
            ),
            ("next?page=2", Some("next?page=2")),
            ("?page=2", Some("?page=2")),
            ("http://api.example.com/v2", None),
            ("https://api.example.com.evil.example/x", None),
            ("https://api.example.com@evil.example/x", None),
            ("https://api.example.com:8443/x", None),
            ("https://evil.example/x", None),
            ("//evil.example/x", None),
            ("/\\evil.example/x", None),
            ("javascript:alert(1)", None),
        ] {
            assert_eq!(
                reverse_location(location, "https", "api.example.com").as_deref(),
                want,
                "{location}"
            );
        }
    }

    async fn reverse(run: &Running, method: &str, target: &str, extra: &str) -> String {
        let request = format!(
            "{method} /r/127.0.0.1:{}{target} HTTP/1.1\r\nHost: proxy.example\r\nAuthorization: Bearer {}\r\n{extra}Connection: close\r\n\r\n",
            run.port, run.token
        );
        raw(run.proxy, &request).await
    }

    #[tokio::test]
    async fn check_displays_the_advertised_canary_policy_without_contact_or_alert() {
        let run = running(Duration::from_secs(3)).await;
        let host = run.console.config().vaults[0].services[0].host.clone();
        for (permission, expected) in [
            ("always", "allow"),
            ("approval", "approval"),
            ("never", "deny"),
        ] {
            let config = serde_json::json!({"vaults":[{"name":"lab","services":[{
                "name":"up", "host":host, "scheme":"http", "permission":permission, "canary":"kill",
                "rules":[{"name":"blocked","path":"/restricted","action":"block"}]
            }]}]});
            std::fs::write(run.state.join("trust.json"), config.to_string()).expect("write");
            run.console.reload("operator").expect("reload");
            for (path, outcome) in [("/", expected), ("/restricted", "deny")] {
                let body =
                    serde_json::json!({"method":"GET", "url":format!("http://{host}{path}")});
                let result = route(
                    &run,
                    "POST",
                    CHECK_ROUTE,
                    Some(&run.token),
                    &body.to_string(),
                )
                .await;
                assert!(result.contains(&format!(r#""outcome":"{outcome}""#)));
                if path == "/" {
                    assert!(result.contains(&format!(r#""permission":"{permission}""#)));
                }
            }
        }
        assert!(run.push.take().is_empty());
        assert!(run.console.approvals().is_empty());
        assert!(!run.console.switch_status().expect("running").paused);
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn canaries_alert_on_both_live_routes_but_not_on_preview_or_recheck() {
        use crate::console::{ApproveMode, policy_cases};
        use crate::permission::Permission;
        let run = running(Duration::from_secs(3)).await;
        let console = &run.console;
        let host = console.config().vaults[0].services[0].host.clone();
        console
            .grant(&run.id, "operator", "up", None, Permission::Approval)
            .expect("approval");
        let mut held = match console.start_request(&run.token, "GET", &host, "/write", "", b"") {
            crate::console::Start::Hold(hold) => hold,
            _ => panic!("expected ordinary approval"),
        };
        console
            .approve(
                &held.approval_id,
                "operator",
                ApproveMode::Window { minutes: 5 },
            )
            .expect("approve");
        assert_eq!(console.windows().len(), 1);
        run.push.take();
        let config = serde_json::json!({"vaults":[{"name":"lab","services":[{
            "name":"up", "host":host, "scheme":"http", "permission":"always", "canary":"alert",
            "rules":[{"name":"allow","path":"*","action":"allow"}]
        }]}]});
        let path = run.state.join("trust.json");
        std::fs::write(&path, config.to_string()).expect("write");
        let reload = console.reload("operator").expect("reload");
        assert_eq!(reload.windows_closed, 1);
        let summary = policy_cases::summarize(&console.config());
        assert!(summary.credential_files.is_empty() && summary.secrets.is_empty());
        assert_eq!(summary.vaults[0].services[0].credential.source, "canary");
        console
            .grant(&run.id, "operator", "up", None, Permission::Always)
            .expect("override");
        let proof = held.rx.try_recv().expect("reply").expect("approved");
        assert!(console.release_request(&held.approval_id, proof).is_err());
        let listing = route(&run, "GET", "/.boopie/v1/session", Some(&run.token), "").await;
        assert!(listing.contains(r#""name":"up""#));
        let check = format!(r#"{{"method":"GET","url":"http://{host}/"}}"#);
        let preview = route(&run, "POST", CHECK_ROUTE, Some(&run.token), &check).await;
        assert!(preview.contains(r#""outcome":"allow""#));
        assert!(preview.contains(r#""reason":"allow_rule""#));
        assert!(!listing.contains("canary") && !preview.contains("canary"));
        let cases = serde_json::json!({
            "session": {"vault": "lab"},
            "cases": [{"method": "GET", "url": format!("http://{host}/"), "expect": "deny"}]
        });
        assert_eq!(
            policy_cases::run_cases(&console.config(), cases.to_string().as_bytes())
                .expect("cases")
                .passed,
            1
        );
        assert!(run.push.take().is_empty());
        let target = "/private-path-sentinel?key=private-query-sentinel";
        let extra = "X-Key: private-header-sentinel\r\n";
        let responses = [
            call(&run, "GET", target, extra).await,
            reverse(&run, "GET", target, extra).await,
        ];
        for response in &responses {
            assert!(response.starts_with("HTTP/1.1 403 "));
            assert_eq!(decision(response).as_deref(), Some("denied"));
            assert!(!response.contains("canary"));
        }
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
        assert_eq!(console.approvals().len(), 1, "only the original approval");
        let pushes = run.push.take();
        assert_eq!(pushes.len(), 2);
        assert!(
            pushes
                .iter()
                .all(|p| p.priority == crate::push::Priority::High && p.click.is_none())
        );
        let audit = std::fs::read_to_string(run.state.join("audit.log")).expect("audit");
        assert_eq!(audit.matches(r#""event":"canary""#).count(), 2);
        let index = admin_page(console, "/").await;
        let shown = format!("{pushes:?}{audit}{responses:?}{index}{listing}{preview}");
        for value in [
            &run.token[..],
            "file-token",
            "private-path-sentinel",
            "private-query-sentinel",
            "private-header-sentinel",
        ] {
            assert!(!shown.contains(value));
        }
    }

    #[tokio::test]
    async fn the_reverse_route_runs_the_same_policy_as_the_proxy() {
        let run = running(Duration::from_secs(3)).await;
        let ok = reverse(&run, "GET", "/v1/items?q=1", "X-From-Agent: keep-me\r\n").await;
        assert!(ok.starts_with("HTTP/1.1 200 "), "{ok}");
        let up = last_seen(&run.seen);
        assert!(up.contains("auth=Bearer file-token\n"), "{up}");
        assert!(ok.contains("auth=Bearer [redacted]\n"), "{ok}");
        assert!(ok.contains("from=keep-me\n"), "{ok}");
        assert!(ok.contains("hex=false\n"), "{ok}");
        assert!(ok.contains("target=/v1/items?q=1\n"), "{ok}");
        assert_eq!(decision(&ok), None, "{ok}");

        let alt = raw(
            run.proxy,
            &format!(
                "GET /r/127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: proxy.example\r\nX-Boopie-Session: {}\r\nConnection: close\r\n\r\n",
                run.port, run.token
            ),
        )
        .await;
        assert!(alt.starts_with("HTTP/1.1 200 "), "{alt}");
        assert!(alt.contains("hex=false\n"), "{alt}");

        let blocked = reverse(&run, "GET", "/admin/root", "").await;
        assert!(blocked.starts_with("HTTP/1.1 403 "), "{blocked}");
        assert!(blocked.contains("blocked by no-admin"), "{blocked}");
        assert_eq!(decision(&blocked).as_deref(), Some("denied"));

        let first = reverse(&run, "GET", "/slow/a", "").await;
        assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
        let limited = reverse(&run, "GET", "/slow/b", "").await;
        assert!(limited.starts_with("HTTP/1.1 429 "), "{limited}");
        assert_eq!(decision(&limited).as_deref(), Some("rate_limited"));
        let shared = call(&run, "GET", "/slow/c", "").await;
        assert!(
            shared.starts_with("HTTP/1.1 429 "),
            "both routes count against one limit: {shared}"
        );

        let elsewhere = raw(
            run.proxy,
            &format!(
                "GET /r/evil.example/x HTTP/1.1\r\nHost: proxy.example\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                run.token
            ),
        )
        .await;
        assert!(elsewhere.starts_with("HTTP/1.1 403 "), "{elsewhere}");
        assert!(
            elsewhere.contains("no service for this host"),
            "{elsewhere}"
        );

        for climb in [
            "/../evil.example/x",
            "/v1/.%2e/.%2e/admin/root",
            "/%2f/evil.example/x",
            "//evil.example/x",
        ] {
            let resp = reverse(&run, "GET", climb, "").await;
            assert!(resp.starts_with("HTTP/1.1 400 "), "{climb}: {resp}");
            assert_eq!(decision(&resp).as_deref(), Some("bad_request"), "{climb}");
        }

        let proxy = run.proxy;
        let request = format!(
            "POST /r/127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: proxy.example\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            run.port, run.token
        );
        let held = tokio::spawn(async move { raw(proxy, &request).await });
        let approval = waiting_approval(&run.console).await;
        assert_eq!(approval.service, "up");
        assert_eq!(approval.host, format!("127.0.0.1:{}", run.port));
        assert_eq!(approval.path, "/v1/items");
        run.console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("approve");
        let resp = held.await.expect("task");
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert!(last_seen(&run.seen).contains("auth=Bearer file-token\n"));
        assert!(resp.contains("auth=Bearer [redacted]\n"), "{resp}");
        assert_eq!(run.hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn the_reverse_route_refuses_a_token_as_a_service_would() {
        let run = running(Duration::from_secs(3)).await;
        let send = |auth: String| {
            format!(
                "GET /r/127.0.0.1:{}/v1/items HTTP/1.1\r\nHost: proxy.example\r\n{auth}Connection: close\r\n\r\n",
                run.port
            )
        };
        let none = raw(run.proxy, &send(String::new())).await;
        assert!(none.starts_with("HTTP/1.1 401 "), "{none}");
        assert_eq!(decision(&none).as_deref(), Some("unauthenticated"));
        assert_eq!(
            header_of(&none, "www-authenticate").as_deref(),
            Some("Bearer")
        );
        assert_eq!(header_of(&none, "proxy-authenticate"), None);

        let wrong = raw(
            run.proxy,
            &send(format!("Authorization: Bearer {}\r\n", "0".repeat(64))),
        )
        .await;
        assert!(wrong.starts_with("HTTP/1.1 401 "), "{wrong}");
        assert!(wrong.ends_with("session refused"), "{wrong}");
        assert_eq!(decision(&wrong).as_deref(), Some("unauthenticated"));

        let proxy_header = raw(
            run.proxy,
            &send(format!("Proxy-Authorization: Bearer {}\r\n", run.token)),
        )
        .await;
        assert!(proxy_header.starts_with("HTTP/1.1 401 "), "{proxy_header}");

        let basic = raw(
            run.proxy,
            &send("Authorization: Basic dXNlcjpwYXNz\r\n".into()),
        )
        .await;
        assert!(basic.starts_with("HTTP/1.1 400 "), "{basic}");
        assert!(!basic.contains("dXNlcjpwYXNz"), "{basic}");

        let both = raw(
            run.proxy,
            &send(format!(
                "Authorization: Bearer {0}\r\nX-Boopie-Session: {0}\r\n",
                run.token
            )),
        )
        .await;
        assert!(both.starts_with("HTTP/1.1 400 "), "{both}");
        assert!(both.contains("one header"), "{both}");

        let origin_form = route(&run, "GET", "/v1/items", Some(&run.token), "").await;
        assert!(origin_form.starts_with("HTTP/1.1 400 "), "{origin_form}");
        assert!(
            origin_form.contains("/r/<service-host>/<path>"),
            "{origin_form}"
        );

        for resp in [&none, &wrong, &proxy_header, &basic, &both, &origin_form] {
            assert!(!resp.contains(&run.token), "{resp}");
        }
        assert_eq!(run.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_redirect_on_the_reverse_route_points_back_at_it() {
        let run = running(Duration::from_secs(3)).await;
        let here = format!("127.0.0.1:{}", run.port);

        let moved = reverse(&run, "GET", "/moved", "").await;
        assert!(moved.starts_with("HTTP/1.1 302 "), "{moved}");
        assert_eq!(
            header_of(&moved, "location"),
            Some(format!("/r/{here}/v1/items?page=2"))
        );
        let rel = reverse(&run, "GET", "/rel", "").await;
        assert_eq!(
            header_of(&rel, "location"),
            Some(format!("/r/{here}/v1/next"))
        );
        let away = reverse(&run, "GET", "/away", "").await;
        assert!(away.starts_with("HTTP/1.1 302 "), "{away}");
        assert_eq!(header_of(&away, "location"), None, "{away}");

        let forward = call(&run, "GET", "/moved", "").await;
        assert_eq!(
            header_of(&forward, "location"),
            Some(format!("http://{here}/v1/items?page=2")),
            "the proxy route is unchanged"
        );
        assert_eq!(run.hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn the_reverse_route_shows_no_token_or_value_anywhere() {
        let run = placements().await;
        let send = |service: &str, method: &str, target: &str, extra: &str| {
            reverse_request(&run, service, method, target, extra)
        };
        for (service, suffix) in [
            ("qry", "/leak?api_key=[redacted]"),
            ("bot", "/bot[redacted]/leak"),
        ] {
            let resp = raw(run.proxy, &send(service, "GET", "/leak", "")).await;
            assert_eq!(
                header_of(&resp, "location"),
                Some(format!("/r/127.0.0.1:{}{suffix}", run.ports[service]))
            );
            for form in value_forms() {
                assert!(!resp.contains(&form));
            }
        }

        let qry = raw(
            run.proxy,
            &send("qry", "GET", "/v1/search?q=1&api_key=client-copy", ""),
        )
        .await;
        assert!(qry.starts_with("HTTP/1.1 200 "), "{qry}");
        let up = last_seen(&run.seen);
        assert!(
            up.contains(&format!("target=/v1/search?q=1&api_key={QUERY_VALUE}\n")),
            "{up}"
        );
        assert!(
            qry.contains("target=/v1/search?q=1&api_key=[redacted]\n"),
            "{qry}"
        );
        assert!(
            qry.contains("auth=\n"),
            "the token header went upstream: {qry}"
        );
        assert!(qry.contains("hex=false\n"), "{qry}");

        let hdr = raw(run.proxy, &send("hdr", "GET", "/v1/items", "")).await;
        let up = last_seen(&run.seen);
        assert!(up.contains(&format!("key={HEADER_VALUE}\n")), "{up}");
        assert!(hdr.contains("key=[redacted]\n"), "{hdr}");
        assert!(hdr.contains("auth=\n"), "{hdr}");
        assert!(hdr.contains("hex=false\n"), "{hdr}");

        let request = send("bot", "POST", "/sendMessage", "Content-Length: 0\r\n");
        let proxy = run.proxy;
        let held = tokio::spawn(async move { raw(proxy, &request).await });
        let approval = waiting_approval(&run.console).await;
        assert_eq!(approval.path, "/sendMessage");
        let page = admin_page(&run.console, &format!("/approvals/{}", approval.id)).await;
        let index = admin_page(&run.console, "/").await;
        run.console
            .decide_approval(&approval.id, "a@example.com", true)
            .expect("approve");
        let bot = held.await.expect("task");
        assert!(last_seen(&run.seen).contains(&format!("target=/bot{PATH_VALUE}/sendMessage\n")));
        assert!(bot.contains("target=/bot[redacted]/sendMessage\n"), "{bot}");
        assert!(
            bot.contains("auth=\n") && bot.contains("hex=false\n"),
            "{bot}"
        );

        let refused = [
            raw(run.proxy, &send("gone", "GET", "/v1/items", "")).await,
            raw(run.proxy, &send("hdr", "GET", "/../x", "")).await,
            raw(
                run.proxy,
                &send("hdr", "GET", "/v1", &format!("X-Boopie-Session: {}\r\n", run.token)),
            )
            .await,
            raw(
                run.proxy,
                &format!(
                    "GET /r/evil.example/x HTTP/1.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                    run.token
                ),
            )
            .await,
        ];
        assert!(
            refused[0].ends_with("\r\n\r\ncredential unavailable"),
            "{}",
            refused[0]
        );

        let mut shown = vec![page, index, audit_text(&run), qry.clone(), hdr.clone()];
        shown.push(bot.clone());
        for push in run.push.take() {
            shown.push(push.title);
            shown.push(push.body);
        }
        shown.push(log_line(&format!("read failed: Bearer {}", run.token)));
        shown.extend(refused);
        for text in &shown {
            assert!(
                !text.contains(&run.token),
                "the session token was shown: {text}"
            );
            for form in value_forms() {
                assert!(!text.contains(&form), "{form} was shown: {text}");
            }
        }
        for resp in [&qry, &hdr, &bot] {
            assert!(!resp.contains(&run.token), "{resp}");
        }
    }
}
