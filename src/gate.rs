//! Request gate shared by the phone page and the management console.
//!
//! Every route but `/healthz` needs one `X-Approver-Email`. Only GET, HEAD
//! and POST are served. Every POST needs the exact page `Origin` and
//! `Sec-Fetch-Site: same-origin`. The body is capped at 16 KiB and the read
//! at 30 seconds. Every response gets the framing and caching headers.

use std::convert::Infallible;
use std::time::Duration;

use aac_broker_server::server::body::{BoxBody, RequestBody, empty, from_bytes};
use aac_broker_server::server::error::BoxError;
use aac_broker_server::server::extension::ModeledErrorExtension;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use tower::ServiceExt;
use tower::util::BoxCloneService;

pub const APPROVER_HEADER: &str = "x-approver-email";
const MAX_EMAIL: usize = 254;
pub(crate) const MAX_BODY: usize = 16 * 1024;
pub(crate) const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const HTML_CT: &str = "text/html; charset=utf-8";
pub(crate) const TEXT_CT: &str = "text/plain; charset=utf-8";

#[derive(Clone)]
pub struct Approver {
    pub email: String,
    pub form_content_type: bool,
}

pub async fn dispatch<B>(
    origin: &str,
    inner: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
    req: Request<B>,
) -> Response<BoxBody>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    dispatch_with_passkeys(origin, None, inner, req).await
}

pub(crate) async fn dispatch_with_passkeys<B>(
    origin: &str,
    keys: Option<&crate::passkey::Passkeys>,
    inner: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
    req: Request<B>,
) -> Response<BoxBody>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let method = req.method().clone();
    let is_head = method == Method::HEAD;
    let path = req.uri().path().to_owned();

    if content_length_over_limit(req.headers()) || req.body().size_hint().lower() > MAX_BODY as u64
    {
        return finalize_early(
            refuse_response(StatusCode::PAYLOAD_TOO_LARGE, "Request too large."),
            is_head,
        );
    }

    let (mut parts, body) = req.into_parts();
    if path == "/healthz" {
        if method != Method::GET && method != Method::HEAD {
            return finalize_early(
                refuse_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
                is_head,
            );
        }
    } else {
        let Some(email) = approver_email(&parts.headers) else {
            return finalize_early(
                refuse_response(
                    StatusCode::FORBIDDEN,
                    "No approver: open this page through the login gate.",
                ),
                is_head,
            );
        };
        // This GET redeems a one-use consent. Never promote a HEAD probe to it.
        if is_head && path.starts_with("/oauth/") && path.ends_with("/callback") {
            return finalize_early(
                refuse_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
                true,
            );
        }
        if method == Method::POST {
            let origin_ok = parts
                .headers
                .get(header::ORIGIN)
                .is_some_and(|o| o.as_bytes() == origin.as_bytes());
            if !origin_ok || parts.headers.get_all(header::ORIGIN).iter().count() != 1 {
                return finalize_early(
                    refuse_response(StatusCode::FORBIDDEN, "Cross-origin request refused."),
                    is_head,
                );
            }
            let site_ok = parts
                .headers
                .get("sec-fetch-site")
                .is_some_and(|v| v.as_bytes() == b"same-origin");
            if !site_ok || parts.headers.get_all("sec-fetch-site").iter().count() != 1 {
                return finalize_early(
                    refuse_response(StatusCode::FORBIDDEN, "Cross-site request refused."),
                    is_head,
                );
            }
        } else if method != Method::GET && method != Method::HEAD {
            return finalize_early(
                refuse_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
                is_head,
            );
        }
        let form_content_type = is_form_content_type(&parts.headers);
        parts.extensions.insert(Approver {
            email,
            form_content_type,
        });
    }

    let req_body = if method == Method::POST {
        match tokio::time::timeout(BODY_READ_TIMEOUT, collect_limited(body, MAX_BODY)).await {
            Ok(Ok(bytes)) => RequestBody::new(Full::new(bytes)),
            Ok(Err(LimitError::TooLarge)) => {
                return finalize_early(
                    refuse_response(StatusCode::PAYLOAD_TOO_LARGE, "Request too large."),
                    is_head,
                );
            }
            Ok(Err(LimitError::Body)) => {
                return finalize_early(
                    refuse_response(StatusCode::BAD_REQUEST, "Bad request."),
                    is_head,
                );
            }
            Err(_) => {
                return finalize_early(
                    refuse_response(StatusCode::REQUEST_TIMEOUT, "Request timeout."),
                    is_head,
                );
            }
        }
    } else {
        RequestBody::new(body)
    };

    // Smithy binds one method per operation. HEAD is served as GET and the
    // body is dropped on the way out.
    if is_head {
        parts.method = Method::GET;
    }

    let req = Request::from_parts(parts, req_body);
    let resp = if path == "/passkeys"
        && let Some(keys) = keys
    {
        let (parts, body) = req.into_parts();
        let post = if method == Method::POST {
            // Already collected and limited above.
            Some(
                body.collect()
                    .await
                    .map(|b| b.to_bytes())
                    .unwrap_or_default(),
            )
        } else {
            None
        };
        match parts
            .extensions
            .get::<Approver>()
            .and_then(|user| keys.enrollment(user, post.as_deref()))
        {
            Some(html) => Response::new(from_bytes(Bytes::from(html))),
            None => refuse_response(StatusCode::FORBIDDEN, "Passkey registration refused."),
        }
    } else {
        match inner.oneshot(req).await {
            Ok(response) => response,
            Err(inf) => match inf {},
        }
    };

    let resp = normalize_response(resp, &path, &method, is_head).await;
    security_headers(resp)
}

fn content_length_over_limit(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| s.trim().parse::<usize>().ok())
        .any(|n| n > MAX_BODY)
}

enum LimitError {
    TooLarge,
    Body,
}

async fn collect_limited<B>(body: B, limit: usize) -> Result<Bytes, LimitError>
where
    B: HttpBody<Data = Bytes>,
{
    let lower = body.size_hint().lower();
    if lower > limit as u64 {
        return Err(LimitError::TooLarge);
    }
    let mut body = std::pin::pin!(body);
    let mut out = BytesMut::with_capacity(usize::try_from(lower).unwrap_or(0).min(limit));
    while let Some(frame) = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
        let frame = frame.map_err(|_| LimitError::Body)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.remaining()) > limit {
                return Err(LimitError::TooLarge);
            }
            out.put(data);
        }
    }
    Ok(out.freeze())
}

fn finalize_early(mut resp: Response<BoxBody>, is_head: bool) -> Response<BoxBody> {
    if is_head {
        *resp.body_mut() = empty();
    }
    security_headers(resp)
}

async fn normalize_response(
    resp: Response<BoxBody>,
    path: &str,
    method: &Method,
    is_head: bool,
) -> Response<BoxBody> {
    let (mut parts, body) = resp.into_parts();
    parts.headers.remove("x-amzn-errortype");

    let bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => Bytes::new(),
    };

    let status = parts.status;
    let final_bytes =
        if path == "/healthz" && status == StatusCode::OK && (method == Method::GET || is_head) {
            parts
                .headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(TEXT_CT));
            bytes
        } else if bytes.starts_with(b"<!doctype html") {
            parts
                .headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(HTML_CT));
            bytes
        } else if status.is_client_error() || status.is_server_error() {
            // Modeled errors from our handlers carry ModeledErrorExtension and a
            // `{"message": "..."}` JSON body (aws-smithy-http-server 0.70 drops
            // `@httpPayload` on REST modeled errors). Protocol/routing errors do
            // not carry ModeledErrorExtension and always get a fixed sentence.
            let modeled_msg = if parts.extensions.get::<ModeledErrorExtension>().is_some() {
                #[derive(Deserialize)]
                struct ErrorBody {
                    message: String,
                }
                serde_json::from_slice::<ErrorBody>(&bytes)
                    .ok()
                    .map(|e| e.message)
            } else {
                None
            };
            let msg = modeled_msg.as_deref().unwrap_or(match status {
                StatusCode::BAD_REQUEST => "Bad request.",
                StatusCode::NOT_FOUND => "Not found.",
                StatusCode::METHOD_NOT_ALLOWED => "Method not allowed.",
                StatusCode::REQUEST_TIMEOUT => "Request timeout.",
                StatusCode::PAYLOAD_TOO_LARGE => "Request too large.",
                _ => "Refused.",
            });
            parts
                .headers
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(HTML_CT));
            Bytes::from(refuse_html(msg))
        } else {
            bytes
        };

    if let Ok(len) = HeaderValue::from_str(&final_bytes.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len);
    }

    if !is_head
        && status == StatusCode::OK
        && memchr::memmem::find(&final_bytes, crate::passkey::SCRIPT.as_bytes()).is_some()
    {
        parts.extensions.insert(PasskeyPage);
    }
    let out_body = if is_head {
        empty()
    } else {
        from_bytes(final_bytes)
    };
    Response::from_parts(parts, out_body)
}

#[derive(Clone)]
struct PasskeyPage;

fn security_headers(mut resp: Response<BoxBody>) -> Response<BoxBody> {
    const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
    let policy = if resp.extensions_mut().remove::<PasskeyPage>().is_some() {
        use base64::Engine;
        use sha2::Digest;
        let hash = base64::engine::general_purpose::STANDARD
            .encode(sha2::Sha256::digest(crate::passkey::SCRIPT));
        HeaderValue::from_str(&format!("{CSP}; script-src 'sha256-{hash}'"))
            .expect("static CSP and base64 digest")
    } else {
        HeaderValue::from_static(CSP)
    };
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, policy);
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        // Not "no-referrer": under that policy browsers send `Origin: null` on the
        // page's own form POSTs, which the exact-Origin check then refuses
        // (found 2026-12-13, the first real tap). "same-origin" still sends nothing
        // to other sites.
        HeaderValue::from_static("same-origin"),
    );
    resp
}

// TODO: introduce a login-gate trait for native OIDC. The proxy recipes in
// deploy/login-gates/ all supply the same single, unambiguous identity.
fn approver_email(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(APPROVER_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let s = value.to_str().ok()?.trim();
    // An intermediary can fold repeated fields into one comma-separated value.
    if s.is_empty() || s.len() > MAX_EMAIL || s.contains(',') || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_owned())
}

/// Stable key for a protected decision. Gate headers are already trimmed;
/// reject ambiguous tokens and reserve the local admin socket's namespace.
pub(crate) fn voter_key(identity: &str) -> Option<String> {
    let key = identity.to_ascii_lowercase();
    (!key.is_empty()
        && key.len() <= MAX_EMAIL
        && !key.starts_with("uid:")
        && key.bytes().all(|b| b.is_ascii_graphic() && b != b','))
    .then_some(key)
}

fn is_form_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(s) = ct.to_str() else {
        return false;
    };
    let essence = s.split(';').next().unwrap_or("").trim();
    essence.eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

fn refuse_html(msg: &str) -> String {
    page("Refused", &format!("<p>{}</p>", esc(msg)))
}

fn refuse_response(status: StatusCode, msg: &str) -> Response<BoxBody> {
    let body = Bytes::from(refuse_html(msg));
    let mut resp = Response::new(from_bytes(body.clone()));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(HTML_CT));
    if let Ok(len) = HeaderValue::from_str(&body.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len);
    }
    resp
}

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:46rem;margin:1rem auto;padding:0 1rem;line-height:1.4}\
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3rem;border-bottom:1px solid #ddd;vertical-align:top}\
code{word-break:break-all;font-size:.85em}button{font-size:1rem;padding:.5rem .8rem;margin:.2rem 0}\
.warn{color:#a40000}.ok{color:#006400}.muted{color:#666}form{display:inline}";

pub fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
<style>{STYLE}</style></head><body>{body}</body></html>",
        esc(title)
    )
}

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}
