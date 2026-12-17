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

use aac_broker_server::server::body::{BoxBody, RequestBody, from_bytes};
use aac_broker_server::server::error::BoxError;
use aac_broker_server::server::request::extension::Extension;
use aac_broker_server::types::Blob;
use aac_broker_server::{ApprovalService, ApprovalServiceConfig, error, input, output};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body::Body as HttpBody;
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::json;
use tower::Service;
use tower::util::BoxCloneService;

use crate::broker::{Broker, Decision, Overview, RequestView, Status};
use crate::gate::{self, Approver, esc, page};
use crate::identities::{self, IdentityGrant};
use crate::util::{hhmm_utc, parse_fp, rfc3339, unix_now};

pub use crate::gate::APPROVER_HEADER;
#[cfg(test)]
pub(crate) use crate::gate::{BODY_READ_TIMEOUT, HTML_CT, MAX_BODY, TEXT_CT};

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

    let routed = GrantRouter {
        broker: Arc::clone(&broker),
        next: BoxCloneService::new(service),
    };
    WebService {
        broker,
        inner: BoxCloneService::new(routed),
    }
}

#[derive(Clone)]
struct GrantRouter {
    broker: Arc<Broker>,
    next: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
}

impl Service<Request<RequestBody>> for GrantRouter {
    type Response = Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<BoxBody>, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.next.poll_ready(cx)
    }

    fn call(&mut self, req: Request<RequestBody>) -> Self::Future {
        let path = req.uri().path();
        if path.starts_with("/identities") {
            let broker = Arc::clone(&self.broker);
            Box::pin(async move { Ok(handle_identity(broker, req).await) })
        } else if grant_action(path).is_some() {
            let broker = Arc::clone(&self.broker);
            Box::pin(async move { Ok(handle_grant(broker, req).await) })
        } else {
            let mut next = self.next.clone();
            Box::pin(async move { next.call(req).await })
        }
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
        let origin = self.broker.settings().origin.clone();
        let inner = self.inner.clone();
        Box::pin(async move { Ok(gate::dispatch(&origin, inner, req).await) })
    }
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
    if let Some(svc) = broker.secret_service() {
        let open = svc.list_pending();
        if !open.is_empty() {
            b.push_str(
                "<h2>Secret grants</h2><table><tr><th>Identity</th><th>Names</th><th></th></tr>",
            );
            for grant in open {
                let _ = write!(
                    b,
                    "<tr><td>{}</td><td>{}</td><td><a href=\"/g/{id}\">Open</a></td></tr>",
                    esc(&grant.identity),
                    esc(&grant.names.join(", ")),
                    id = esc(&grant.id),
                );
            }
            b.push_str("</table>");
        }
    }
    if let Some(svc) = broker.secret_service() {
        b.push_str("<h2>Identities</h2>");
        match svc.list_identities() {
            Ok(list) if list.is_empty() => {
                b.push_str("<p class=\"muted\">No identities yet.</p>");
            }
            Ok(list) => {
                b.push_str(
                    "<table><tr><th>Name</th><th>Created</th><th>Expires</th><th>State</th><th>Grants</th><th></th></tr>",
                );
                for id in list {
                    let grants = id
                        .grants
                        .iter()
                        .map(|g| format!("{} ({})", g.secret, g.permission.label()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let expires = id
                        .expires_unix
                        .map(rfc3339)
                        .unwrap_or_else(|| "—".into());
                    let state = if id.revoked { "revoked" } else { "active" };
                    let _ = write!(
                        b,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{state}</td><td>{}</td><td>{}{}</td></tr>",
                        esc(&id.name),
                        rfc3339(id.created_unix),
                        esc(&expires),
                        esc(&grants),
                        identity_post_form(
                            broker,
                            email,
                            "/identities/revoke",
                            &format!("identity-revoke:{}", id.name),
                            &id.name,
                            "Revoke",
                        ),
                        identity_post_form(
                            broker,
                            email,
                            "/identities/rotate",
                            &format!("identity-rotate:{}", id.name),
                            &id.name,
                            "Rotate",
                        ),
                    );
                }
                b.push_str("</table>");
            }
            Err(_) => b.push_str("<p class=\"muted\">The identity list is unavailable.</p>"),
        }
        let _ = write!(
            b,
            "<h3>Mint an identity</h3>\
<form method=\"post\" action=\"/identities/mint\">{csrf}\
<p><label>Name <input name=\"name\" autocomplete=\"off\"></label></p>\
<p><label>Secret <input name=\"secret\" autocomplete=\"off\"></label></p>\
<p><label>Permission <select name=\"permission\">\
<option value=\"approval\">Needs approval</option>\
<option value=\"always\">Always allow</option>\
<option value=\"never\">Never</option>\
</select></label></p>\
<p><label>Expires in days (optional) <input name=\"days\" inputmode=\"numeric\" autocomplete=\"off\"></label></p>\
<p><button>Mint</button></p></form>",
            csrf = csrf_input(broker, "identity-mint", email),
        );
    }
    let _ = write!(b, "<p class=\"muted\">Signed in as {}</p>", esc(email));
    page("aac approvals", &b)
}

#[derive(Clone, Copy)]
enum GrantAction {
    View,
    Approve,
    Deny,
}

fn grant_action(path: &str) -> Option<(&str, GrantAction)> {
    let rest = path.strip_prefix("/g/")?;
    if let Some(id) = rest.strip_suffix("/approve") {
        return Some((id, GrantAction::Approve));
    }
    if let Some(id) = rest.strip_suffix("/deny") {
        return Some((id, GrantAction::Deny));
    }
    if !rest.is_empty() && !rest.contains('/') {
        return Some((rest, GrantAction::View));
    }
    None
}

fn grant_binding(id: &str) -> String {
    format!("grant:{id}")
}

async fn handle_grant(broker: Arc<Broker>, req: Request<RequestBody>) -> Response<BoxBody> {
    let Some((id, action)) = grant_action(req.uri().path()) else {
        return html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Not found.</p>"),
        );
    };
    let id = id.to_owned();
    let method = req.method().clone();
    let approver = req.extensions().get::<Approver>().cloned();
    let Some(approver) = approver else {
        return html(
            StatusCode::FORBIDDEN,
            page("Forbidden", "<p>No approver.</p>"),
        );
    };
    let bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return html(
                StatusCode::BAD_REQUEST,
                page("Bad request", "<p>Bad request.</p>"),
            );
        }
    };
    if !valid_id(&id) {
        return html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Unknown grant.</p>"),
        );
    }
    let Some(svc) = broker.secret_service() else {
        return html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Unknown grant.</p>"),
        );
    };
    match action {
        GrantAction::View => {
            if method != Method::GET {
                return html(
                    StatusCode::METHOD_NOT_ALLOWED,
                    page("Method", "<p>Method not allowed.</p>"),
                );
            }
            match svc.view(&id) {
                Some(view) => html(
                    StatusCode::OK,
                    render_grant(&broker, &view, &approver.email),
                ),
                None => html(
                    StatusCode::NOT_FOUND,
                    page("Not found", "<p>Unknown grant.</p>"),
                ),
            }
        }
        GrantAction::Approve | GrantAction::Deny => {
            if method != Method::POST {
                return html(
                    StatusCode::METHOD_NOT_ALLOWED,
                    page("Method", "<p>Method not allowed.</p>"),
                );
            }
            if !approver.form_content_type {
                return html(
                    StatusCode::BAD_REQUEST,
                    page("Bad request", "<p>Bad request.</p>"),
                );
            }
            let Ok(form) = serde_urlencoded::from_bytes::<CsrfForm>(&bytes) else {
                return html(
                    StatusCode::BAD_REQUEST,
                    page("Bad request", "<p>Bad request.</p>"),
                );
            };
            if !broker.take_csrf(&form.csrf, &grant_binding(&id), &approver.email) {
                return html(
                    StatusCode::FORBIDDEN,
                    page(
                        "Forbidden",
                        "<p>This form has expired or was already used. Reload the page.</p>",
                    ),
                );
            }
            let decision = if matches!(action, GrantAction::Approve) {
                svc.approve(&id, &approver.email)
            } else {
                svc.deny(&id, &approver.email)
            };
            match decision {
                crate::broker::Decision::NotFound => html(
                    StatusCode::NOT_FOUND,
                    page("Not found", "<p>Unknown grant.</p>"),
                ),
                crate::broker::Decision::Failed => html(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    page(
                        "Error",
                        "<p>Could not record the decision; nothing was released.</p>",
                    ),
                ),
                _ => redirect(&format!("/g/{id}")),
            }
        }
    }
}

fn render_grant(broker: &Broker, view: &crate::secret_grant::GrantView, email: &str) -> String {
    let mut b = String::new();
    let _ = write!(b, "<h1>Secret grant for {}</h1>", esc(&view.identity));
    let _ = write!(
        b,
        "<table><tr><th>Identity</th><td>{}</td></tr>\
<tr><th>Secrets</th><td>{}</td></tr>\
<tr><th>Command</th><td><code>{}</code></td></tr>\
<tr><th>Digest</th><td><code>{}</code></td></tr>\
<tr><th>Status</th><td><strong>{}</strong></td></tr></table>",
        esc(&view.identity),
        esc(&view.names.join(", ")),
        esc(&view.command_line),
        esc(&view.command_sha256),
        esc(&view.status),
    );
    if view.status == "pending" {
        let binding = grant_binding(&view.id);
        let _ = write!(
            b,
            "<p><form method=\"post\" action=\"/g/{id}/approve\">{csrf}<button>Approve once</button></form></p>\
<p><form method=\"post\" action=\"/g/{id}/deny\">{csrf2}<button>Deny</button></form></p>\
<p class=\"muted\">{left} s left. One approval covers only these names and this command.</p>",
            id = esc(&view.id),
            csrf = csrf_input(broker, &binding, email),
            csrf2 = csrf_input(broker, &binding, email),
            left = view.secs_left,
        );
    }
    let _ = write!(
        b,
        "<p><a href=\"/\">All requests</a> · signed in as {}</p>",
        esc(email)
    );
    page("Secret grant", &b)
}

fn identity_post_form(
    broker: &Broker,
    email: &str,
    action: &str,
    binding: &str,
    name: &str,
    label: &str,
) -> String {
    format!(
        "<form method=\"post\" action=\"{action}\">{csrf}<input type=\"hidden\" name=\"name\" value=\"{}\"><button>{label}</button></form>",
        esc(name),
        csrf = csrf_input(broker, binding, email),
        action = esc(action),
        label = esc(label),
    )
}

#[derive(Deserialize)]
struct MintForm {
    csrf: String,
    name: String,
    secret: String,
    permission: String,
    #[serde(default)]
    days: String,
}

#[derive(Deserialize)]
struct NameForm {
    csrf: String,
    name: String,
}

async fn handle_identity(broker: Arc<Broker>, req: Request<RequestBody>) -> Response<BoxBody> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let approver = req.extensions().get::<Approver>().cloned();
    let Some(approver) = approver else {
        return html(
            StatusCode::FORBIDDEN,
            page("Forbidden", "<p>No approver.</p>"),
        );
    };
    let bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return html(
                StatusCode::BAD_REQUEST,
                page("Bad request", "<p>Bad request.</p>"),
            );
        }
    };
    if let Some(id) = path.strip_prefix("/identities/token/") {
        return reveal_token(&broker, &method, &approver, id);
    }
    let Some(svc) = broker.secret_service() else {
        return html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Not found.</p>"),
        );
    };
    if method != Method::POST {
        return html(
            StatusCode::METHOD_NOT_ALLOWED,
            page("Method", "<p>Method not allowed.</p>"),
        );
    }
    if !approver.form_content_type {
        return html(
            StatusCode::BAD_REQUEST,
            page("Bad request", "<p>Bad request.</p>"),
        );
    }
    match path.as_str() {
        "/identities/mint" => mint_identity(&broker, &svc, &approver, &bytes),
        "/identities/revoke" => change_identity(&broker, &svc, &approver, &bytes, false),
        "/identities/rotate" => change_identity(&broker, &svc, &approver, &bytes, true),
        _ => html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Not found.</p>"),
        ),
    }
}

fn reveal_token(
    broker: &Broker,
    method: &Method,
    approver: &Approver,
    id: &str,
) -> Response<BoxBody> {
    if method != Method::GET && method != Method::HEAD {
        return html(
            StatusCode::METHOD_NOT_ALLOWED,
            page("Method", "<p>Method not allowed.</p>"),
        );
    }
    if !valid_id(id) {
        return html(
            StatusCode::NOT_FOUND,
            page("Not found", "<p>Not found.</p>"),
        );
    }
    match broker.take_identity_token(id, &approver.email) {
        Some(token) => html(StatusCode::OK, render_reveal(&token)),
        None => html(
            StatusCode::NOT_FOUND,
            page(
                "Identity token",
                "<h1>Identity token</h1><p>This token is not available.</p><p><a href=\"/\">All requests</a></p>",
            ),
        ),
    }
}

fn render_reveal(token: &str) -> String {
    page(
        "Identity token",
        &format!(
            "<h1>Identity token</h1>\
<p>This is the only time this token is shown. Store it somewhere you control.</p>\
<p><code>{}</code></p>\
<p><a href=\"/\">All requests</a></p>",
            esc(token)
        ),
    )
}

fn mint_identity(
    broker: &Broker,
    svc: &crate::secret_grant::SecretService,
    approver: &Approver,
    bytes: &[u8],
) -> Response<BoxBody> {
    let Ok(form) = serde_urlencoded::from_bytes::<MintForm>(bytes) else {
        return html(
            StatusCode::BAD_REQUEST,
            page("Bad request", "<p>Bad request.</p>"),
        );
    };
    if !broker.take_csrf(&form.csrf, "identity-mint", &approver.email) {
        return csrf_rejected();
    }
    if !identities::valid_env_name(form.secret.trim()) {
        return html(
            StatusCode::BAD_REQUEST,
            page(
                "Bad request",
                "<p>The secret name is not an environment variable name.</p>",
            ),
        );
    }
    let Ok(permission) = identities::parse_permission(form.permission.trim()) else {
        return html(
            StatusCode::BAD_REQUEST,
            page("Bad request", "<p>Unknown permission.</p>"),
        );
    };
    let expires = if form.days.trim().is_empty() {
        None
    } else {
        let Ok(days) = form.days.trim().parse::<u64>() else {
            return html(
                StatusCode::BAD_REQUEST,
                page("Bad request", "<p>Days must be a number.</p>"),
            );
        };
        match identities::expiry_from_days(unix_now(), days) {
            Ok(expires) => Some(expires),
            Err(_) => {
                return html(
                    StatusCode::BAD_REQUEST,
                    page("Bad request", "<p>Expiry must be 1 to 3650 days.</p>"),
                );
            }
        }
    };
    let secret_name = form.secret.trim().to_owned();
    let minted = match svc.mint(
        form.name.trim(),
        vec![IdentityGrant {
            secret: secret_name.clone(),
            permission,
        }],
        expires,
        broker.fingerprint_hex(),
    ) {
        Ok(minted) => minted,
        Err(err) => {
            return html(
                StatusCode::BAD_REQUEST,
                page("Identity", &format!("<p>{}</p>", esc(&err))),
            );
        }
    };
    if broker
        .audit(
            "identity_mint",
            json!({
                "name": form.name.trim(),
                "by": approver.email,
                "expiry": expires,
                "grants": [secret_name],
            }),
        )
        .is_err()
    {
        let _ = svc.revoke_identity(form.name.trim());
        return html(
            StatusCode::INTERNAL_SERVER_ERROR,
            page(
                "Identity",
                "<p>Could not record the audit. The identity was revoked.</p>",
            ),
        );
    }
    let id = broker.keep_identity_token(&approver.email, minted.token);
    redirect(&format!("/identities/token/{id}"))
}

fn change_identity(
    broker: &Broker,
    svc: &crate::secret_grant::SecretService,
    approver: &Approver,
    bytes: &[u8],
    rotate: bool,
) -> Response<BoxBody> {
    let Ok(form) = serde_urlencoded::from_bytes::<NameForm>(bytes) else {
        return html(
            StatusCode::BAD_REQUEST,
            page("Bad request", "<p>Bad request.</p>"),
        );
    };
    let binding = if rotate {
        format!("identity-rotate:{}", form.name)
    } else {
        format!("identity-revoke:{}", form.name)
    };
    if !broker.take_csrf(&form.csrf, &binding, &approver.email) {
        return csrf_rejected();
    }
    if rotate {
        let minted = match svc.rotate(form.name.trim(), broker.fingerprint_hex()) {
            Ok(minted) => minted,
            Err(err) => {
                return html(
                    StatusCode::BAD_REQUEST,
                    page("Identity", &format!("<p>{}</p>", esc(&err))),
                );
            }
        };
        if broker
            .audit(
                "identity_rotate",
                json!({"name": form.name.trim(), "by": approver.email}),
            )
            .is_err()
        {
            let _ = svc.revoke_identity(form.name.trim());
            return html(
                StatusCode::INTERNAL_SERVER_ERROR,
                page(
                    "Identity",
                    "<p>Could not record the audit. The identity was revoked.</p>",
                ),
            );
        }
        let id = broker.keep_identity_token(&approver.email, minted.token);
        return redirect(&format!("/identities/token/{id}"));
    }
    if let Err(err) = svc.revoke_identity(form.name.trim()) {
        return html(
            StatusCode::BAD_REQUEST,
            page("Identity", &format!("<p>{}</p>", esc(&err))),
        );
    }
    if broker
        .audit(
            "identity_revoke",
            json!({"name": form.name.trim(), "by": approver.email}),
        )
        .is_err()
    {
        return html(
            StatusCode::INTERNAL_SERVER_ERROR,
            page(
                "Identity",
                "<p>The identity was revoked, but the audit could not be written.</p>",
            ),
        );
    }
    redirect("/")
}

fn csrf_rejected() -> Response<BoxBody> {
    html(
        StatusCode::FORBIDDEN,
        page(
            "Forbidden",
            "<p>This form has expired or was already used. Reload the page.</p>",
        ),
    )
}

fn html(status: StatusCode, body: String) -> Response<BoxBody> {
    match Response::builder()
        .status(status)
        .body(from_bytes(Bytes::from(body)))
    {
        Ok(resp) => resp,
        Err(_) => Response::new(from_bytes(Bytes::from_static(b"Refused."))),
    }
}

fn redirect(loc: &str) -> Response<BoxBody> {
    let body = format!(
        "<p>Redirecting to <a href=\"{loc}\">{loc}</a>.</p>",
        loc = esc(loc)
    );
    let mut resp = html(StatusCode::SEE_OTHER, page("Redirect", &body));
    if let Ok(value) = HeaderValue::from_str(loc) {
        resp.headers_mut().insert(header::LOCATION, value);
    }
    resp
}

#[cfg(test)]
mod tests;
