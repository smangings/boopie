//! The approval page, served over the unix socket the reverse proxy connects to.
//!
//! Every route but `/healthz` needs a non-empty `X-Approver-Email` (the reverse
//! proxy injects it from its login session and strips client copies). Only GET,
//! HEAD and POST are served; every POST needs the exact page `Origin`,
//! `Sec-Fetch-Site: same-origin` and a single-use CSRF token bound to what it
//! acts on. Every response carries the framing and caching headers.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Form, Router};
use serde::Deserialize;

use crate::broker::{Broker, Decision, Overview, RequestView, Status};
use crate::util::{hhmm_utc, parse_fp, rfc3339};

pub const APPROVER_HEADER: &str = "x-approver-email";
const MAX_EMAIL: usize = 254;
const MAX_BODY: usize = 16 * 1024;

#[derive(Clone)]
struct Approver(String);

pub fn router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/r/{id}", get(request_page))
        .route("/r/{id}/approve", post(approve))
        .route("/r/{id}/deny", post(deny))
        .route("/windows/revoke", post(revoke_window))
        .route("/deny-list/add", post(deny_list_add))
        .route("/deny-list/remove", post(deny_list_remove))
        .route("/deny-list/remove-psk", post(deny_list_remove_psk))
        .route("/healthz", get(healthz))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(Arc::clone(&broker), guard))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(security_headers))
        .with_state(broker)
}

async fn security_headers(mut resp: Response) -> Response {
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

fn refuse(status: StatusCode, msg: &str) -> Response {
    (status, page("Refused", &format!("<p>{}</p>", esc(msg)))).into_response()
}

async fn guard(State(broker): State<Arc<Broker>>, mut req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if req.uri().path() == "/healthz" {
        return if method == Method::GET || method == Method::HEAD {
            next.run(req).await
        } else {
            refuse(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.")
        };
    }
    let Some(email) = approver(req.headers()) else {
        return refuse(
            StatusCode::FORBIDDEN,
            "No approver: open this page through the login gate.",
        );
    };
    if method == Method::POST {
        let h = req.headers();
        let origin_ok = h
            .get(header::ORIGIN)
            .is_some_and(|o| o.as_bytes() == broker.settings().origin.as_bytes());
        if !origin_ok {
            return refuse(StatusCode::FORBIDDEN, "Cross-origin request refused.");
        }
        let site_ok = h
            .get("sec-fetch-site")
            .is_some_and(|v| v.as_bytes() == b"same-origin");
        if !site_ok {
            return refuse(StatusCode::FORBIDDEN, "Cross-site request refused.");
        }
    } else if method != Method::GET && method != Method::HEAD {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.");
    }
    req.extensions_mut().insert(Approver(email));
    next.run(req).await
}

async fn healthz(State(broker): State<Arc<Broker>>) -> Response {
    let body = if broker.relay_up() {
        "relay connected: yes\n"
    } else {
        "relay connected: no\n"
    };
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

async fn not_found() -> Response {
    refuse(StatusCode::NOT_FOUND, "Not found.")
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn req_binding(id: &str) -> String {
    format!("request:{id}")
}

// ---- handlers ----

async fn index(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
) -> Response {
    let ov = broker.overview();
    Html(render_index(&broker, &ov, &email)).into_response()
}

async fn request_page(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
) -> Response {
    let view = if valid_id(&id) {
        broker.request_view(&id)
    } else {
        None
    };
    let Some(view) = view else {
        return refuse(
            StatusCode::NOT_FOUND,
            "Unknown request. Finished requests leave this page after an hour.",
        );
    };
    Html(render_request(&broker, &view, &email)).into_response()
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
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<ApproveForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown request.");
    }
    let max = broker.settings().max_window_minutes;
    let minutes = match form.mode.as_str() {
        "once" => None,
        "window" => match form.minutes.trim().parse::<u32>() {
            Ok(m) if (1..=max).contains(&m) => Some(m),
            _ => {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    &format!("Minutes must be 1 to {max}."),
                );
            }
        },
        _ => return refuse(StatusCode::BAD_REQUEST, "Unknown approval mode."),
    };
    if !broker.take_csrf(&form.csrf, &req_binding(&id), &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    decided(&id, broker.approve(&id, &email, minutes))
}

async fn deny(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown request.");
    }
    if !broker.take_csrf(&form.csrf, &req_binding(&id), &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    decided(&id, broker.deny(&id, &email))
}

/// After a valid tap the request page shows the outcome, expired included.
fn decided(id: &str, d: Decision) -> Response {
    match d {
        Decision::Done | Decision::Expired | Decision::AlreadyDecided => {
            Redirect::to(&format!("/r/{id}")).into_response()
        }
        Decision::NotFound => refuse(StatusCode::NOT_FOUND, "Unknown request."),
        Decision::Failed => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not record the decision; nothing was released.",
        ),
    }
}

#[derive(Deserialize)]
struct WindowForm {
    csrf: String,
    fp: String,
    item: String,
}

async fn revoke_window(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Form(form): Form<WindowForm>,
) -> Response {
    let Some(fp) = parse_fp(&form.fp) else {
        return refuse(StatusCode::BAD_REQUEST, "Bad fingerprint.");
    };
    let binding = format!("window:{}:{}", crate::util::fp_hex(&fp), form.item);
    if !broker.take_csrf(&form.csrf, &binding, &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    broker.revoke_window(&fp, &form.item, &email);
    Redirect::to("/").into_response()
}

#[derive(Deserialize)]
struct FpForm {
    csrf: String,
    fp: String,
}

async fn deny_list_add(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Form(form): Form<FpForm>,
) -> Response {
    deny_list_change(&broker, &email, &form, true)
}

async fn deny_list_remove(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Form(form): Form<FpForm>,
) -> Response {
    deny_list_change(&broker, &email, &form, false)
}

fn deny_list_change(broker: &Broker, email: &str, form: &FpForm, add: bool) -> Response {
    let Some(fp) = parse_fp(&form.fp) else {
        return refuse(StatusCode::BAD_REQUEST, "Bad fingerprint.");
    };
    let hex = crate::util::fp_hex(&fp);
    let binding = if add {
        format!("deny:{hex}")
    } else {
        format!("allow:{hex}")
    };
    if !broker.take_csrf(&form.csrf, &binding, email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    let result = if add {
        broker.deny_list_add(&fp, email)
    } else {
        broker.deny_list_remove(&fp, email)
    };
    match result {
        Ok(_) => Redirect::to("/").into_response(),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the deny-list.",
        ),
    }
}

#[derive(Deserialize)]
struct PskForm {
    csrf: String,
    psk: String,
}

async fn deny_list_remove_psk(
    State(broker): State<Arc<Broker>>,
    Extension(Approver(email)): Extension<Approver>,
    Form(form): Form<PskForm>,
) -> Response {
    if !crate::secrets::valid_name(&form.psk) {
        return refuse(StatusCode::BAD_REQUEST, "Bad PSK name.");
    }
    if !broker.take_csrf(&form.csrf, &format!("allow-psk:{}", form.psk), &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    match broker.deny_list_remove_psk(&form.psk, &email) {
        Ok(_) => Redirect::to("/").into_response(),
        Err(_) => refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the deny-list.",
        ),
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

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
<style>{STYLE}</style></head><body>{body}</body></html>",
        esc(title)
    ))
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

fn render_request(broker: &Broker, v: &RequestView, email: &str) -> Html<String> {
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

fn render_index(broker: &Broker, ov: &Overview, email: &str) -> Html<String> {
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
