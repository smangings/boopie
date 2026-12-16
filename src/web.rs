//! The approval page, served over the unix socket the reverse proxy connects to.
//!
//! Every route but `/healthz` needs a non-empty `X-Approver-Email` (the reverse
//! proxy injects it from its login session and strips client copies). Only GET,
//! HEAD and POST are served; every POST needs the exact page `Origin`,
//! `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to what it
//! acts on. Every response carries the framing and caching headers.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aac_broker_server::server::body::{BoxBody, RequestBody, empty, from_bytes};
use aac_broker_server::server::error::BoxError;
use aac_broker_server::server::extension::ModeledErrorExtension;
use aac_broker_server::server::request::extension::Extension;
use aac_broker_server::types::Blob;
use aac_broker_server::{ApprovalService, ApprovalServiceConfig, error, input, output};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use tower::util::BoxCloneService;
use tower::{Service, ServiceExt};

use crate::broker::{Broker, Decision, Overview, RequestView, Status};
use crate::util::{hhmm_utc, parse_fp, rfc3339};

pub const APPROVER_HEADER: &str = "x-approver-email";
const MAX_EMAIL: usize = 254;
const MAX_BODY: usize = 16 * 1024;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const HTML_CT: &str = "text/html; charset=utf-8";
const TEXT_CT: &str = "text/plain; charset=utf-8";

#[derive(Clone)]
struct Approver {
    email: String,
    form_content_type: bool,
}

#[derive(Clone)]
pub struct WebService {
    broker: Arc<Broker>,
    inner: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
}

pub fn router(broker: Arc<Broker>) -> WebService {
    let b_index = Arc::clone(&broker);
    let b_req = Arc::clone(&broker);
    let b_approve = Arc::clone(&broker);
    let b_deny = Arc::clone(&broker);
    let b_revoke = Arc::clone(&broker);
    let b_deny_add = Arc::clone(&broker);
    let b_deny_rem = Arc::clone(&broker);
    let b_deny_psk = Arc::clone(&broker);
    let b_health = Arc::clone(&broker);

    let service = ApprovalService::builder(ApprovalServiceConfig::builder().build())
        .get_index(move |input, ext| index(Arc::clone(&b_index), input, ext))
        .get_request(move |input, ext| request_page(Arc::clone(&b_req), input, ext))
        .approve_request(move |input, ext| approve(Arc::clone(&b_approve), input, ext))
        .deny_request(move |input, ext| deny(Arc::clone(&b_deny), input, ext))
        .revoke_window(move |input, ext| revoke_window(Arc::clone(&b_revoke), input, ext))
        .deny_list_add(move |input, ext| deny_list_add(Arc::clone(&b_deny_add), input, ext))
        .deny_list_remove(move |input, ext| deny_list_remove(Arc::clone(&b_deny_rem), input, ext))
        .deny_list_remove_psk(move |input, ext| {
            deny_list_remove_psk(Arc::clone(&b_deny_psk), input, ext)
        })
        .get_health(move |input| healthz(Arc::clone(&b_health), input))
        .build()
        .expect("all ApprovalService operations registered");

    WebService {
        broker,
        inner: BoxCloneService::new(service),
    }
}

impl<B> Service<Request<B>> for WebService
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<BoxBody>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let broker = Arc::clone(&self.broker);
        let inner = self.inner.clone();
        Box::pin(async move { Ok(handle_request(broker, inner, req).await) })
    }
}

async fn handle_request<B>(
    broker: Arc<Broker>,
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

    // 3. Body limit (16 KiB) outside the guard. Check Content-Length and size_hint
    // before reading anything.
    if content_length_over_limit(req.headers()) || req.body().size_hint().lower() > MAX_BODY as u64
    {
        return finalize_early(
            refuse_response(StatusCode::PAYLOAD_TOO_LARGE, "Request too large."),
            is_head,
        );
    }

    // 4. Guard: approver email, method, Origin, Sec-Fetch-Site.
    let (mut parts, body) = req.into_parts();
    if path == "/healthz" {
        if method != Method::GET && method != Method::HEAD {
            return finalize_early(
                refuse_response(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed."),
                is_head,
            );
        }
    } else {
        let Some(email) = approver(&parts.headers) else {
            return finalize_early(
                refuse_response(
                    StatusCode::FORBIDDEN,
                    "No approver: open this page through the login gate.",
                ),
                is_head,
            );
        };
        if method == Method::POST {
            let origin_ok = parts
                .headers
                .get(header::ORIGIN)
                .is_some_and(|o| o.as_bytes() == broker.settings().origin.as_bytes());
            if !origin_ok {
                return finalize_early(
                    refuse_response(StatusCode::FORBIDDEN, "Cross-origin request refused."),
                    is_head,
                );
            }
            let site_ok = parts
                .headers
                .get("sec-fetch-site")
                .is_some_and(|v| v.as_bytes() == b"same-origin");
            if !site_ok {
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

    // Enforce the 16 KiB limit and read deadline on chunked / streaming POST
    // bodies before handing them to the service.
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

    // 5. HEAD shim: Smithy binds one method per operation; rewrite HEAD -> GET
    // and drop the body on the way back out.
    if is_head {
        parts.method = Method::GET;
    }

    // 6. ApprovalService.
    let req = Request::from_parts(parts, req_body);
    let resp = match inner.oneshot(req).await {
        Ok(r) => r,
        Err(inf) => match inf {},
    };

    // 2. Response normalizer + 1. Security headers.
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

    let out_body = if is_head {
        empty()
    } else {
        from_bytes(final_bytes)
    };
    Response::from_parts(parts, out_body)
}

fn security_headers(mut resp: Response<BoxBody>) -> Response<BoxBody> {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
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

fn approver(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(APPROVER_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let s = value.to_str().ok()?.trim();
    if s.is_empty() || s.len() > MAX_EMAIL || s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_owned())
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

fn see_other_html(location: &str) -> Blob {
    Blob::new(page(
        "Redirect",
        &format!(
            "<p>Redirecting to <a href=\"{loc}\">{loc}</a>.</p>",
            loc = esc(location)
        ),
    ))
}

fn err_forbidden(msg: &str) -> error::Forbidden {
    error::Forbidden {
        message: msg.to_owned(),
    }
}

fn err_not_found(msg: &str) -> error::NotFound {
    error::NotFound {
        message: msg.to_owned(),
    }
}

fn err_bad_request(msg: &str) -> error::BadRequest {
    error::BadRequest {
        message: msg.to_owned(),
    }
}

fn err_internal(msg: &str) -> error::InternalError {
    error::InternalError {
        message: msg.to_owned(),
    }
}

fn parse_form<T: serde::de::DeserializeOwned>(
    approver: &Approver,
    blob: &Blob,
) -> Result<T, error::BadRequest> {
    if !approver.form_content_type {
        return Err(err_bad_request("Bad request."));
    }
    serde_urlencoded::from_bytes(blob.as_ref()).map_err(|_| err_bad_request("Bad request."))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn req_binding(id: &str) -> String {
    format!("request:{id}")
}

// ---- handlers ----

async fn healthz(broker: Arc<Broker>, _input: input::GetHealthInput) -> output::GetHealthOutput {
    let body = if broker.relay_up() {
        "relay connected: yes\n"
    } else {
        "relay connected: no\n"
    };
    output::GetHealthOutput {
        body: Blob::new(body),
    }
}

async fn index(
    broker: Arc<Broker>,
    _input: input::GetIndexInput,
    Extension(approver): Extension<Approver>,
) -> output::GetIndexOutput {
    let ov = broker.overview();
    output::GetIndexOutput {
        body: Blob::new(render_index(&broker, &ov, &approver.email)),
    }
}

async fn request_page(
    broker: Arc<Broker>,
    input: input::GetRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::GetRequestOutput, error::GetRequestError> {
    let view = if valid_id(&input.id) {
        broker.request_view(&input.id)
    } else {
        None
    };
    let Some(view) = view else {
        return Err(err_not_found(
            "Unknown request. Finished requests leave this page after an hour.",
        )
        .into());
    };
    Ok(output::GetRequestOutput {
        body: Blob::new(render_request(&broker, &view, &approver.email)),
    })
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    mode: String,
    #[serde(default)]
    minutes: String,
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn approve(
    broker: Arc<Broker>,
    input: input::ApproveRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::ApproveRequestOutput, error::ApproveRequestError> {
    let form: ApproveForm = parse_form(&approver, &input.form)?;
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown request.").into());
    }
    let max = broker.settings().max_window_minutes;
    let minutes = match form.mode.as_str() {
        "once" => None,
        "window" => match form.minutes.trim().parse::<u32>() {
            Ok(m) if (1..=max).contains(&m) => Some(m),
            _ => {
                return Err(err_bad_request(&format!("Minutes must be 1 to {max}.")).into());
            }
        },
        _ => return Err(err_bad_request("Unknown approval mode.").into()),
    };
    if !broker.take_csrf(&form.csrf, &req_binding(&input.id), &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    match broker.approve(&input.id, &approver.email, minutes) {
        Decision::Done | Decision::Expired | Decision::AlreadyDecided => {
            let location = format!("/r/{}", input.id);
            let body = see_other_html(&location);
            Ok(output::ApproveRequestOutput { location, body })
        }
        Decision::NotFound => Err(err_not_found("Unknown request.").into()),
        Decision::Failed => {
            Err(err_internal("Could not record the decision; nothing was released.").into())
        }
    }
}

async fn deny(
    broker: Arc<Broker>,
    input: input::DenyRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyRequestOutput, error::DenyRequestError> {
    let form: CsrfForm = parse_form(&approver, &input.form)?;
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown request.").into());
    }
    if !broker.take_csrf(&form.csrf, &req_binding(&input.id), &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    match broker.deny(&input.id, &approver.email) {
        Decision::Done | Decision::Expired | Decision::AlreadyDecided => {
            let location = format!("/r/{}", input.id);
            let body = see_other_html(&location);
            Ok(output::DenyRequestOutput { location, body })
        }
        Decision::NotFound => Err(err_not_found("Unknown request.").into()),
        Decision::Failed => {
            Err(err_internal("Could not record the decision; nothing was released.").into())
        }
    }
}

#[derive(Deserialize)]
struct WindowForm {
    csrf: String,
    fp: String,
    item: String,
}

async fn revoke_window(
    broker: Arc<Broker>,
    input: input::RevokeWindowInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::RevokeWindowOutput, error::RevokeWindowError> {
    let form: WindowForm = parse_form(&approver, &input.form)?;
    let Some(fp) = parse_fp(&form.fp) else {
        return Err(err_bad_request("Bad fingerprint.").into());
    };
    let binding = format!("window:{}:{}", crate::util::fp_hex(&fp), form.item);
    if !broker.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    broker.revoke_window(&fp, &form.item, &approver.email);
    Ok(output::RevokeWindowOutput {
        location: "/".into(),
        body: see_other_html("/"),
    })
}

#[derive(Deserialize)]
struct FpForm {
    csrf: String,
    fp: String,
}

enum DenyListChangeError {
    BadRequest(error::BadRequest),
    Forbidden(error::Forbidden),
    Internal(error::InternalError),
}

fn deny_list_change(
    broker: &Broker,
    approver: &Approver,
    blob: &Blob,
    add: bool,
) -> Result<(), DenyListChangeError> {
    let form: FpForm = parse_form(approver, blob).map_err(DenyListChangeError::BadRequest)?;
    let Some(fp) = parse_fp(&form.fp) else {
        return Err(DenyListChangeError::BadRequest(err_bad_request(
            "Bad fingerprint.",
        )));
    };
    let hex = crate::util::fp_hex(&fp);
    let binding = if add {
        format!("deny:{hex}")
    } else {
        format!("allow:{hex}")
    };
    if !broker.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(DenyListChangeError::Forbidden(err_forbidden(
            "This form has expired or was already used. Reload the page.",
        )));
    }
    let result = if add {
        broker.deny_list_add(&fp, &approver.email)
    } else {
        broker.deny_list_remove(&fp, &approver.email)
    };
    result
        .map(|_| ())
        .map_err(|_| DenyListChangeError::Internal(err_internal("Could not save the deny-list.")))
}

async fn deny_list_add(
    broker: Arc<Broker>,
    input: input::DenyListAddInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyListAddOutput, error::DenyListAddError> {
    match deny_list_change(&broker, &approver, &input.form, true) {
        Ok(()) => Ok(output::DenyListAddOutput {
            location: "/".into(),
            body: see_other_html("/"),
        }),
        Err(DenyListChangeError::BadRequest(e)) => Err(e.into()),
        Err(DenyListChangeError::Forbidden(e)) => Err(e.into()),
        Err(DenyListChangeError::Internal(e)) => Err(e.into()),
    }
}

async fn deny_list_remove(
    broker: Arc<Broker>,
    input: input::DenyListRemoveInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyListRemoveOutput, error::DenyListRemoveError> {
    match deny_list_change(&broker, &approver, &input.form, false) {
        Ok(()) => Ok(output::DenyListRemoveOutput {
            location: "/".into(),
            body: see_other_html("/"),
        }),
        Err(DenyListChangeError::BadRequest(e)) => Err(e.into()),
        Err(DenyListChangeError::Forbidden(e)) => Err(e.into()),
        Err(DenyListChangeError::Internal(e)) => Err(e.into()),
    }
}

#[derive(Deserialize)]
struct PskForm {
    csrf: String,
    psk: String,
}

async fn deny_list_remove_psk(
    broker: Arc<Broker>,
    input: input::DenyListRemovePskInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyListRemovePskOutput, error::DenyListRemovePskError> {
    let form: PskForm = parse_form(&approver, &input.form)?;
    if !crate::secrets::valid_name(&form.psk) {
        return Err(err_bad_request("Bad PSK name.").into());
    }
    if !broker.take_csrf(
        &form.csrf,
        &format!("allow-psk:{}", form.psk),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    match broker.deny_list_remove_psk(&form.psk, &approver.email) {
        Ok(_) => Ok(output::DenyListRemovePskOutput {
            location: "/".into(),
            body: see_other_html("/"),
        }),
        Err(_) => Err(err_internal("Could not save the deny-list.").into()),
    }
}

// ---- HTML ----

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

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:46rem;margin:1rem auto;padding:0 1rem;line-height:1.4}\
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3rem;border-bottom:1px solid #ddd;vertical-align:top}\
code{word-break:break-all;font-size:.85em}button{font-size:1rem;padding:.5rem .8rem;margin:.2rem 0}\
.warn{color:#a40000}.ok{color:#006400}.muted{color:#666}form{display:inline}";

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
<style>{STYLE}</style></head><body>{body}</body></html>",
        esc(title)
    )
}

fn csrf_input(broker: &Broker, binding: &str, email: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        broker.issue_csrf(binding, email)
    )
}

fn status_text(v: &RequestView) -> String {
    match &v.status {
        Status::Waiting => format!("Waiting, {} s left", v.secs_left),
        Status::Approved { by, minutes: None } => format!("Approved once by {by}"),
        Status::Approved {
            by,
            minutes: Some(m),
        } => format!("Approved by {by}, window {m} min"),
        Status::AutoReleased { until_unix } => {
            format!("Released under a window until {}", hhmm_utc(*until_unix))
        }
        Status::Denied { by, why } => format!("Denied by {by}: {why}"),
        Status::Expired => "Expired: nothing was released".into(),
    }
}

fn relay_line(up: bool) -> &'static str {
    if up {
        "<p class=\"ok\">Relay: connected</p>"
    } else {
        "<p class=\"warn\">Relay: not connected. Requests can't reach the broker.</p>"
    }
}

fn render_request(broker: &Broker, v: &RequestView, email: &str) -> String {
    let mut b = String::new();
    let _ = write!(b, "<h1>Request from {}</h1>", esc(&v.requester));
    b.push_str(relay_line(broker.relay_up()));
    let _ = write!(
        b,
        "<table><tr><th>Requester</th><td>{}</td></tr>\
<tr><th>Fingerprint</th><td><code>{}</code></td></tr>\
<tr><th>Item</th><td>{}</td></tr>\
<tr><th>Reason</th><td>{} <span class=\"muted\">(the requester's words, unverified)</span></td></tr>\
<tr><th>Received</th><td>{}</td></tr>\
<tr><th>Status</th><td><strong>{}</strong></td></tr></table>",
        esc(&v.requester),
        esc(&v.fp_hex),
        esc(&v.item_label),
        esc(&v.reason),
        esc(&rfc3339(v.received_unix)),
        esc(&status_text(v)),
    );
    if v.status == Status::Waiting {
        let binding = req_binding(&v.id);
        let max = broker.settings().max_window_minutes;
        let _ = write!(
            b,
            "<p><form method=\"post\" action=\"/r/{id}/approve\">{csrf}\
<button name=\"mode\" value=\"once\">Approve once</button><br>\
<label>or for <input type=\"number\" name=\"minutes\" min=\"1\" max=\"{max}\" value=\"10\" style=\"width:4.5rem\"> minutes</label> \
<button name=\"mode\" value=\"window\">Approve for N minutes</button></form></p>\
<p><form method=\"post\" action=\"/r/{id}/deny\">{csrf2}<button>Deny</button></form></p>\
<p class=\"muted\">Expires at {exp} ({left} s). Reload to see a later answer.</p>",
            id = esc(&v.id),
            csrf = csrf_input(broker, &binding, email),
            csrf2 = csrf_input(broker, &binding, email),
            exp = esc(&rfc3339(v.expires_unix)),
            left = v.secs_left,
        );
    }
    let _ = write!(
        b,
        "<p><a href=\"/\">All requests</a> · signed in as {}</p>",
        esc(email)
    );
    page("aac approval", &b)
}

fn render_index(broker: &Broker, ov: &Overview, email: &str) -> String {
    let mut b = String::from("<h1>aac approvals</h1>");
    b.push_str(relay_line(ov.relay_up));
    let _ = write!(
        b,
        "<p class=\"muted\">Broker fingerprint <code>{}</code></p>",
        esc(&ov.own_fp)
    );

    b.push_str("<h2>Requests</h2>");
    if ov.requests.is_empty() {
        b.push_str("<p class=\"muted\">None in the last hour.</p>");
    } else {
        b.push_str("<table><tr><th>When</th><th>Requester</th><th>Reason</th><th>Status</th></tr>");
        for r in &ov.requests {
            let _ = write!(
                b,
                "<tr><td><a href=\"/r/{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&r.id),
                esc(&hhmm_utc(r.received_unix)),
                esc(&r.requester),
                esc(&r.reason),
                esc(&status_text(r)),
            );
        }
        b.push_str("</table>");
    }

    b.push_str("<h2>Approval windows</h2>");
    if ov.windows.is_empty() {
        b.push_str("<p class=\"muted\">None open.</p>");
    } else {
        b.push_str("<table><tr><th>Requester</th><th>Item</th><th>Until</th><th></th></tr>");
        for w in &ov.windows {
            let binding = format!("window:{}:{}", w.fp_hex, w.item_id);
            let _ = write!(
                b,
                "<tr><td>{} <code>{}</code></td><td>{}</td><td>{} (by {})</td><td>\
<form method=\"post\" action=\"/windows/revoke\">{}<input type=\"hidden\" name=\"fp\" value=\"{}\">\
<input type=\"hidden\" name=\"item\" value=\"{}\"><button>Close</button></form></td></tr>",
                esc(&w.requester),
                esc(&w.fp_hex[..16]),
                esc(&w.item_label),
                esc(&hhmm_utc(w.until_unix)),
                esc(&w.by),
                csrf_input(broker, &binding, email),
                esc(&w.fp_hex),
                esc(&w.item_id),
            );
        }
        b.push_str("</table>");
    }

    b.push_str("<h2>Pairings</h2>");
    if ov.pairings.is_empty() {
        b.push_str("<p class=\"muted\">No requester has paired yet.</p>");
    } else {
        b.push_str("<table><tr><th>PSK name</th><th>Fingerprint</th><th>Seen</th><th></th></tr>");
        for p in &ov.pairings {
            let (action, label, binding) = if p.deny_listed {
                (
                    "/deny-list/remove",
                    "Allow again",
                    format!("allow:{}", p.fp_hex),
                )
            } else {
                (
                    "/deny-list/add",
                    "Deny-list (and its PSK)",
                    format!("deny:{}", p.fp_hex),
                )
            };
            let _ = write!(
                b,
                "<tr><td>{}{}</td><td><code>{}</code></td><td>first {}<br>last {}</td><td>\
<form method=\"post\" action=\"{action}\">{}<input type=\"hidden\" name=\"fp\" value=\"{}\">\
<button>{label}</button></form></td></tr>",
                esc(&p.name),
                if p.deny_listed {
                    " <span class=\"warn\">(deny-listed)</span>"
                } else {
                    ""
                },
                esc(&p.fp_hex),
                esc(&rfc3339(p.first_seen)),
                esc(&rfc3339(p.last_seen)),
                csrf_input(broker, &binding, email),
                esc(&p.fp_hex),
            );
        }
        b.push_str("</table>");
    }
    let others: Vec<_> = ov
        .deny_list
        .iter()
        .filter(|d| !ov.pairings.iter().any(|p| p.fp_hex == d.fp))
        .collect();
    for d in others {
        let _ = write!(
            b,
            "<p>Deny-listed, never paired: <code>{}</code> <form method=\"post\" action=\"/deny-list/remove\">{}\
<input type=\"hidden\" name=\"fp\" value=\"{}\"><button>Allow again</button></form></p>",
            esc(&d.fp),
            csrf_input(broker, &format!("allow:{}", d.fp), email),
            esc(&d.fp),
        );
    }
    if !ov.deny_psks.is_empty() {
        b.push_str(
            "<h2>Deny-listed PSK names</h2><p class=\"muted\">Requests under these PSKs are \
denied from any fingerprint. Rotating the PSK is the real revoke.</p>\
<table><tr><th>PSK name</th><th>Since</th><th></th></tr>",
        );
        for d in &ov.deny_psks {
            let _ = write!(
                b,
                "<tr><td>{}</td><td>{} (by {})</td><td><form method=\"post\" action=\"/deny-list/remove-psk\">{}\
<input type=\"hidden\" name=\"psk\" value=\"{}\"><button>Allow again</button></form></td></tr>",
                esc(&d.name),
                esc(&rfc3339(d.added)),
                esc(&d.by),
                csrf_input(broker, &format!("allow-psk:{}", d.name), email),
                esc(&d.name),
            );
        }
        b.push_str("</table>");
    }
    let _ = write!(
        b,
        "<p class=\"muted\">PSKs issued: {}. Pairings come only from the pairing script.</p>",
        esc(&ov.psk_names.join(", "))
    );
    let _ = write!(b, "<p class=\"muted\">Signed in as {}</p>", esc(email));
    page("aac approvals", &b)
}

#[cfg(test)]
mod tests;
