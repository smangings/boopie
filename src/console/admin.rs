//! Admin pages for vaults, agent sessions, and proxy approvals.
//!
//! Same gate as the broker page: the reverse proxy injects `X-Approver-Email`,
//! and every POST needs the exact origin, `Sec-Fetch-Site: same-origin`, and a
//! single-use CSRF token. There is no script.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Form, Router};
use serde::Deserialize;

use super::config::Permission;
use super::sessions::valid_id;
use super::{ApprovalState, ApprovalView, Console, OpError, ServiceView, SessionView, VaultView};
use crate::secrets::valid_name;
use crate::util::{clean_text, rfc3339};
use crate::web::APPROVER_HEADER;

const MAX_EMAIL: usize = 254;
const MAX_BODY: usize = 16 * 1024;

#[derive(Clone)]
struct Approver(String);

pub fn router(console: Arc<Console>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/sessions", get(sessions_page).post(create_session))
        .route("/sessions/new", get(new_session))
        .route("/sessions/{id}", get(session_page))
        .route("/sessions/{id}/token", get(token_page))
        .route("/sessions/{id}/grant", post(grant))
        .route("/sessions/{id}/revoke", post(revoke))
        .route("/sessions/{id}/services", post(save_services))
        .route("/sessions/{id}/expiry", post(save_expiry))
        .route("/sessions/{id}/end", post(end_session))
        .route("/approvals/{id}", get(approval_page))
        .route("/approvals/{id}/approve", post(approve))
        .route("/approvals/{id}/deny", post(deny))
        .route("/healthz", get(healthz))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(Arc::clone(&console), guard))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(security_headers))
        .with_state(console)
}

async fn security_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // "same-origin", not "no-referrer": the latter makes browsers send
    // `Origin: null` on this page's own form posts, which the origin check
    // then refuses.
    headers.insert(
        header::REFERRER_POLICY,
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
    let text = value.to_str().ok()?.trim();
    if text.is_empty() || text.len() > MAX_EMAIL || text.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(text.to_owned())
}

fn refuse(status: StatusCode, msg: &str) -> Response {
    (status, page("Refused", &format!("<p>{}</p>", esc(msg)))).into_response()
}

async fn guard(State(console): State<Arc<Console>>, mut req: Request, next: Next) -> Response {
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
        let headers = req.headers();
        let origin_ok = headers
            .get(header::ORIGIN)
            .is_some_and(|origin| origin.as_bytes() == console.origin().as_bytes());
        if !origin_ok {
            return refuse(StatusCode::FORBIDDEN, "Cross-origin request refused.");
        }
        let site_ok = headers
            .get("sec-fetch-site")
            .is_some_and(|value| value.as_bytes() == b"same-origin");
        if !site_ok {
            return refuse(StatusCode::FORBIDDEN, "Cross-site request refused.");
        }
    } else if method != Method::GET && method != Method::HEAD {
        return refuse(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.");
    }
    req.extensions_mut().insert(Approver(email));
    next.run(req).await
}

async fn healthz(State(console): State<Arc<Console>>) -> Response {
    let body = if console.proxy_up() {
        "proxy: yes\n"
    } else {
        "proxy: no\n"
    };
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

async fn not_found() -> Response {
    refuse(StatusCode::NOT_FOUND, "Not found.")
}

async fn index(State(console): State<Arc<Console>>) -> Response {
    Html(render_index(&console)).into_response()
}

async fn sessions_page(State(console): State<Arc<Console>>) -> Response {
    Html(render_sessions(&console)).into_response()
}

async fn new_session(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
) -> Response {
    Html(render_new(&console, &email)).into_response()
}

async fn session_page(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
) -> Response {
    let Some(view) = valid_id(&id).then(|| console.session(&id)).flatten() else {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    };
    Html(render_session(&console, &view, &email)).into_response()
}

async fn token_page(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
) -> Response {
    if !valid_id(&id) || console.session(&id).is_none() {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    let token = console.take_reveal(&id, &email);
    Html(render_token(&console, &id, token.as_deref())).into_response()
}

async fn create_session(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    body: String,
) -> Response {
    // Repeated checkbox keys are a string when one is checked and a list when
    // several are. Read the pairs so both shapes work.
    let pairs = form_pairs(&body);
    if !console.take_csrf(field(&pairs, "csrf"), "session-new", &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    let label = clean_text(field(&pairs, "label"), 80);
    let hours = match parse_hours(field(&pairs, "hours")) {
        Ok(hours) => hours,
        Err(msg) => return refuse(StatusCode::BAD_REQUEST, &msg),
    };
    let services = fields(&pairs, "service");
    let (vault, services) = match chosen_services(&services) {
        Ok(chosen) => chosen,
        Err(msg) => return refuse(StatusCode::BAD_REQUEST, &msg),
    };
    match console.create_session(&label, &email, &vault, &services, hours) {
        Ok(id) => Redirect::to(&format!("/sessions/{id}/token")).into_response(),
        Err(err) => fail(err),
    }
}

#[derive(Deserialize)]
struct GrantForm {
    csrf: String,
    target: String,
    permission: String,
}

async fn grant(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<GrantForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    let Some((service, tool)) = split_target(&form.target) else {
        return refuse(StatusCode::BAD_REQUEST, "Unknown service.");
    };
    let Some(permission) = parse_permission(&form.permission) else {
        return refuse(StatusCode::BAD_REQUEST, "Unknown permission.");
    };
    let binding = format!("session:{id}:grant");
    if !console.take_csrf(&form.csrf, &binding, &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    after(&id, console.grant(&id, &email, &service, tool, permission))
}

#[derive(Deserialize)]
struct RevokeForm {
    csrf: String,
    service: String,
    #[serde(default)]
    tool: String,
}

async fn revoke(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<RevokeForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    let tool = if form.tool.is_empty() {
        None
    } else {
        Some(form.tool.as_str())
    };
    let binding = format!("session:{id}:revoke:{}:{}", form.service, form.tool);
    if !console.take_csrf(&form.csrf, &binding, &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    after(&id, console.revoke_grant(&id, &email, &form.service, tool))
}

async fn save_services(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    let pairs = form_pairs(&body);
    if !console.take_csrf(
        field(&pairs, "csrf"),
        &format!("session:{id}:services"),
        &email,
    ) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    after(
        &id,
        console.set_services(&id, &email, &fields(&pairs, "service")),
    )
}

#[derive(Deserialize)]
struct HoursForm {
    csrf: String,
    hours: String,
}

async fn save_expiry(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<HoursForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    if !console.take_csrf(&form.csrf, &format!("session:{id}:expiry"), &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    let hours = match parse_hours(&form.hours) {
        Ok(hours) => hours,
        Err(msg) => return refuse(StatusCode::BAD_REQUEST, &msg),
    };
    after(&id, console.set_hours(&id, &email, hours))
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn end_session(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !valid_id(&id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown session.");
    }
    if !console.take_csrf(&form.csrf, &format!("session:{id}:end"), &email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    after(&id, console.stop_session(&id, &email))
}

async fn approval_page(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
) -> Response {
    let Some(view) = valid_id(&id).then(|| console.approval(&id)).flatten() else {
        return refuse(StatusCode::NOT_FOUND, "Unknown approval.");
    };
    Html(render_approval(&console, &view, &email)).into_response()
}

async fn approve(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    decide(&console, &email, &id, &form.csrf, true)
}

async fn deny(
    State(console): State<Arc<Console>>,
    Extension(Approver(email)): Extension<Approver>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    decide(&console, &email, &id, &form.csrf, false)
}

fn decide(console: &Console, email: &str, id: &str, csrf: &str, allow: bool) -> Response {
    if !valid_id(id) {
        return refuse(StatusCode::NOT_FOUND, "Unknown approval.");
    }
    if !console.take_csrf(csrf, &format!("approval:{id}"), email) {
        return refuse(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    match console.decide_approval(id, email, allow) {
        Ok(()) => Redirect::to(&format!("/approvals/{id}")).into_response(),
        Err(err) => fail(err),
    }
}

fn after(id: &str, result: Result<(), OpError>) -> Response {
    match result {
        Ok(()) => Redirect::to(&format!("/sessions/{id}")).into_response(),
        Err(err) => fail(err),
    }
}

fn fail(err: OpError) -> Response {
    let status = if err.is_invalid() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    refuse(status, err.message())
}

fn form_pairs(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            (url_decode(key), url_decode(value))
        })
        .collect()
}

fn field<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
        .unwrap_or("")
}

fn fields(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
        .collect()
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &bytes[i + 1..i + 3];
                match std::str::from_utf8(hex)
                    .ok()
                    .and_then(|text| u8::from_str_radix(text, 16).ok())
                {
                    Some(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    None => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_hours(raw: &str) -> Result<u64, String> {
    let hours: u64 = raw
        .trim()
        .parse()
        .map_err(|_| "hours must be 1 to 2160".to_string())?;
    if !(1..=2160).contains(&hours) {
        return Err("hours must be 1 to 2160".into());
    }
    Ok(hours)
}

fn parse_permission(raw: &str) -> Option<Permission> {
    match raw {
        "always" => Some(Permission::Always),
        "approval" => Some(Permission::Approval),
        "never" => Some(Permission::Never),
        _ => None,
    }
}

fn chosen_services(values: &[String]) -> Result<(String, Vec<String>), String> {
    let mut vault = None;
    let mut names = Vec::new();
    for value in values {
        let Some((vault_name, service)) = value.split_once('/') else {
            return Err("unknown service".into());
        };
        if !valid_name(vault_name) || !valid_name(service) {
            return Err("unknown service".into());
        }
        match &vault {
            None => vault = Some(vault_name.to_string()),
            Some(have) if have != vault_name => {
                return Err("one session belongs to one vault".into());
            }
            Some(_) => {}
        }
        if !names.iter().any(|name: &String| name == service) {
            names.push(service.to_string());
        }
    }
    vault
        .map(|vault| (vault, names))
        .ok_or_else(|| "pick at least one service".to_string())
}

fn split_target(target: &str) -> Option<(String, Option<String>)> {
    if let Some((service, tool)) = target.split_once('/') {
        if valid_name(service) && valid_name(tool) {
            return Some((service.to_string(), Some(tool.to_string())));
        }
        return None;
    }
    valid_name(target).then(|| (target.to_string(), None))
}

// ---- HTML ----

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:46rem;margin:1rem auto;padding:0 1rem;line-height:1.4}\
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3rem;border-bottom:1px solid #ddd;vertical-align:top}\
code{word-break:break-all;font-size:.85em}button,input,select{font-size:1rem;padding:.4rem .6rem;margin:.2rem 0}\
.warn{color:#a40000}.ok{color:#006400}.muted{color:#666}form{margin:.4rem 0}label{display:block;margin:.2rem 0}";

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
<style>{STYLE}</style></head><body><p><a href=\"/\">Overview</a> · <a href=\"/sessions\">Agent sessions</a></p>{body}</body></html>",
        esc(title)
    ))
}

fn csrf_input(console: &Console, binding: &str, email: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(&console.issue_csrf(binding, email))
    )
}

fn render_index(console: &Console) -> String {
    let proxy = if console.proxy_up() { "yes" } else { "no" };
    let mut body = format!(
        "<h1>boopie</h1><p>Proxy <code>{}</code> · listening: {proxy}</p>",
        esc(console.proxy_label())
    );
    body.push_str("<h2>Vaults</h2>");
    let vaults = console.vaults();
    if vaults.is_empty() {
        body.push_str("<p class=\"muted\">No vaults in the trust config.</p>");
    }
    for vault in &vaults {
        render_vault(&mut body, vault);
    }
    body.push_str("<h2>Waiting approvals</h2>");
    let waiting: Vec<_> = console
        .approvals()
        .into_iter()
        .filter(|approval| approval.state == ApprovalState::Waiting)
        .collect();
    if waiting.is_empty() {
        body.push_str("<p class=\"muted\">None.</p>");
    } else {
        body.push_str("<ul>");
        for approval in &waiting {
            let _ = write!(
                body,
                "<li><a href=\"/approvals/{}\">{} {}{}</a> · {} · {}</li>",
                esc(&approval.id),
                esc(&approval.method),
                esc(&approval.host),
                esc(&approval.path),
                esc(&approval.session_label),
                esc(&approval.service)
            );
        }
        body.push_str("</ul>");
    }
    let _ = write!(
        body,
        "<p><a href=\"/sessions/new\">New agent session</a></p>"
    );
    page("boopie", &body).0
}

fn render_vault(body: &mut String, vault: &VaultView) {
    let _ = write!(body, "<h3>{}</h3>", esc(&vault.name));
    if vault.services.is_empty() {
        body.push_str("<p class=\"muted\">No services.</p>");
        return;
    }
    body.push_str("<table><tr><th>Service</th><th>Upstream</th><th>Permission</th><th>Tools and rules</th></tr>");
    for service in &vault.services {
        render_service_row(body, service);
    }
    body.push_str("</table>");
}

fn render_service_row(body: &mut String, service: &ServiceView) {
    let mut extra = String::new();
    for tool in &service.tools {
        let _ = write!(
            extra,
            "<div>{}: {}</div>",
            esc(&tool.name),
            esc(tool.permission.label())
        );
    }
    for rule in &service.rules {
        let _ = write!(extra, "<div class=\"muted\">{}</div>", esc(rule));
    }
    let _ = write!(
        body,
        "<tr><td>{}</td><td><code>{}://{}</code></td><td>{}</td><td>{}</td></tr>",
        esc(&service.name),
        esc(&service.scheme),
        esc(&service.host),
        esc(service.permission.label()),
        extra
    );
}

fn render_sessions(console: &Console) -> String {
    let (open, closed) = console.sessions();
    let mut body = String::from(
        "<h1>Agent sessions</h1><p><a href=\"/sessions/new\">New agent session</a></p>",
    );
    body.push_str("<h2>Current</h2>");
    session_table(&mut body, &open, true);
    body.push_str("<h2>Ended</h2>");
    session_table(&mut body, &closed, false);
    page("Agent sessions", &body).0
}

fn session_table(body: &mut String, sessions: &[SessionView], open: bool) {
    if sessions.is_empty() {
        body.push_str(if open {
            "<p class=\"muted\">No open sessions.</p>"
        } else {
            "<p class=\"muted\">None.</p>"
        });
        return;
    }
    body.push_str("<table><tr><th>Label</th><th>Started by</th><th>Vault</th><th>Services</th><th>Ends</th></tr>");
    for session in sessions {
        let services = session.services.join(", ");
        let _ = write!(
            body,
            "<tr><td><a href=\"/sessions/{}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&session.id),
            esc(&session.label),
            esc(&session.started_by),
            esc(&session.vault),
            esc(&services),
            esc(&rfc3339(session.ends_unix))
        );
    }
    body.push_str("</table>");
}

fn render_new(console: &Console, email: &str) -> String {
    let mut body =
        String::from("<h1>New agent session</h1><form method=\"post\" action=\"/sessions\">");
    body.push_str(&csrf_input(console, "session-new", email));
    body.push_str("<label>Label <input name=\"label\" required maxlength=\"80\"></label>");
    body.push_str(
        "<label>Hours until it ends <input name=\"hours\" value=\"24\" required></label>",
    );
    body.push_str("<fieldset><legend>Services</legend><p class=\"muted\">One session, one vault. A session lists services; it does not pick a looser rule than the vault's blocks.</p>");
    for vault in console.vaults() {
        let _ = write!(body, "<p><strong>{}</strong></p>", esc(&vault.name));
        for service in vault.services {
            let _ = write!(
                body,
                "<label><input type=\"checkbox\" name=\"service\" value=\"{}/{}\"> {} <span class=\"muted\">({})</span></label>",
                esc(&vault.name),
                esc(&service.name),
                esc(&service.name),
                esc(service.permission.label())
            );
        }
    }
    body.push_str("</fieldset><button type=\"submit\">Create session</button></form>");
    page("New agent session", &body).0
}

fn render_session(console: &Console, view: &SessionView, email: &str) -> String {
    let mut body = String::new();
    let _ = write!(
        body,
        "<h1>{}</h1><p>{} · started by {} · vault {} · {}</p>",
        esc(&view.label),
        esc(&session_state(view)),
        esc(&view.started_by),
        esc(&view.vault),
        esc(&rfc3339(view.ends_unix))
    );
    if view.stopped {
        body.push_str("<p class=\"warn\">This session has ended. Its token no longer works.</p>");
        return page("Session", &body).0;
    }
    let Some(vault) = console
        .vaults()
        .into_iter()
        .find(|vault| vault.name == view.vault)
    else {
        body.push_str("<p class=\"warn\">This session's vault is no longer in the config.</p>");
        return page("Session", &body).0;
    };
    body.push_str("<h2>Services</h2><form method=\"post\" action=\"");
    let _ = write!(body, "/sessions/{}/services\">", esc(&view.id));
    body.push_str(&csrf_input(
        console,
        &format!("session:{}:services", view.id),
        email,
    ));
    for service in &vault.services {
        let checked = if view.services.iter().any(|name| name == &service.name) {
            " checked"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<label><input type=\"checkbox\" name=\"service\" value=\"{}\"{checked}> {}</label>",
            esc(&service.name),
            esc(&service.name)
        );
    }
    body.push_str("<button type=\"submit\">Save services</button></form>");

    body.push_str("<h2>Grants</h2><p class=\"muted\">A grant changes this session's permission for a service or tool. A block rule still wins, and an approval rule still asks.</p>");
    if view.grants.is_empty() {
        body.push_str("<p class=\"muted\">No session grants. The service permissions apply.</p>");
    }
    for grant in &view.grants {
        let tool = grant.tool.clone().unwrap_or_default();
        let who = match &grant.tool {
            Some(name) => format!("{} / {name}", grant.service),
            None => format!("{} (whole service)", grant.service),
        };
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/sessions/{}/revoke\">{}<input type=\"hidden\" name=\"service\" value=\"{}\"><input type=\"hidden\" name=\"tool\" value=\"{}\">{} <button type=\"submit\">Revoke</button></form>",
            esc(&view.id),
            csrf_input(
                console,
                &format!("session:{}:revoke:{}:{tool}", view.id, grant.service),
                email
            ),
            esc(&grant.service),
            esc(&tool),
            esc(&format!("{who}: {}", grant.permission.label()))
        );
    }
    body.push_str("<form method=\"post\" action=\"");
    let _ = write!(body, "/sessions/{}/grant\">", esc(&view.id));
    body.push_str(&csrf_input(
        console,
        &format!("session:{}:grant", view.id),
        email,
    ));
    body.push_str("<label>Grant <select name=\"target\">");
    for service in &vault.services {
        let _ = write!(
            body,
            "<option value=\"{}\">{} (whole service)</option>",
            esc(&service.name),
            esc(&service.name)
        );
        for tool in &service.tools {
            let _ = write!(
                body,
                "<option value=\"{}/{}\">{} / {}</option>",
                esc(&service.name),
                esc(&tool.name),
                esc(&service.name),
                esc(&tool.name)
            );
        }
    }
    body.push_str("</select></label><label>Permission <select name=\"permission\"><option value=\"always\">Always allow</option><option value=\"approval\">Needs approval</option><option value=\"never\">Never</option></select></label><button type=\"submit\">Grant</button></form>");

    body.push_str("<h2>End time</h2><form method=\"post\" action=\"");
    let _ = write!(body, "/sessions/{}/expiry\">", esc(&view.id));
    body.push_str(&csrf_input(
        console,
        &format!("session:{}:expiry", view.id),
        email,
    ));
    body.push_str("<label>Hours from now <input name=\"hours\" value=\"24\"></label><button type=\"submit\">Move end time</button></form>");
    body.push_str("<form method=\"post\" action=\"");
    let _ = write!(body, "/sessions/{}/end\">", esc(&view.id));
    body.push_str(&csrf_input(
        console,
        &format!("session:{}:end", view.id),
        email,
    ));
    body.push_str("<button type=\"submit\">End session</button></form>");
    page("Session", &body).0
}

fn session_state(view: &SessionView) -> String {
    if view.stopped {
        "ended".into()
    } else if view.open {
        "open".into()
    } else {
        "expired".into()
    }
}

fn render_token(console: &Console, id: &str, token: Option<&str>) -> String {
    let mut body = String::from("<h1>Session token</h1>");
    match token {
        Some(token) => {
            body.push_str("<p class=\"warn\">This token is shown once. Store it where the agent runs. It is not a credential for an upstream service.</p>");
            let _ = write!(body, "<p><code>{}</code></p>", esc(token));
            body.push_str("<p>Send it as <code>Proxy-Authorization: Bearer</code> on an absolute <code>http://&lt;service host&gt;/...</code> request to the proxy. boopie connects with the service's scheme and attaches the credential itself.</p>");
            let _ = write!(
                body,
                "<pre>curl -x http://{} --proxy-header \"Proxy-Authorization: Bearer {}\" http://SERVICE/path</pre>",
                esc(console.proxy_label()),
                esc(token)
            );
        }
        None => {
            body.push_str("<p>This token was already shown, or it expired. End the session and create another.</p>");
        }
    }
    let _ = write!(
        body,
        "<p><a href=\"/sessions/{}\">Back to the session</a></p>",
        esc(id)
    );
    page("Session token", &body).0
}

fn render_approval(console: &Console, view: &ApprovalView, email: &str) -> String {
    let mut body = String::new();
    let _ = write!(
        body,
        "<h1>Approval</h1><p>{} wants <code>{} {}{}</code> via {}.</p><p><a href=\"/sessions/{}\">Session</a></p>",
        esc(&view.session_label),
        esc(&view.method),
        esc(&view.host),
        esc(&view.path),
        esc(&view.service),
        esc(&view.session_id)
    );
    match view.state {
        ApprovalState::Waiting => {
            let _ = write!(
                body,
                "<p>About {}s left. If nobody answers, the request is not sent.</p>",
                view.secs_left
            );
            let csrf = csrf_input(console, &format!("approval:{}", view.id), email);
            let _ = write!(
                body,
                "<form method=\"post\" action=\"/approvals/{}/approve\">{csrf}<button type=\"submit\">Approve</button></form>\
<form method=\"post\" action=\"/approvals/{}/deny\">{csrf}<button type=\"submit\">Deny</button></form>",
                esc(&view.id),
                esc(&view.id)
            );
        }
        ApprovalState::Approved => {
            let _ = write!(body, "<p class=\"ok\">Approved by {}.</p>", esc(&view.by));
        }
        ApprovalState::Denied => {
            let _ = write!(body, "<p class=\"warn\">Denied by {}.</p>", esc(&view.by));
        }
        ApprovalState::TimedOut => {
            body.push_str("<p class=\"warn\">Timed out. The request was not sent.</p>");
        }
    }
    page("Approval", &body).0
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    use super::*;
    use crate::console::OpenOpts;
    use crate::console::TrustConfig;
    use crate::testutil::temp_dir;

    const ORIGIN: &str = "https://boopie.example.com";
    const EMAIL: &str = "a@example.com";

    struct Fixture {
        console: Arc<Console>,
        state: std::path::PathBuf,
    }

    fn fixture(json: &str) -> Fixture {
        let state = temp_dir("boopie-admin-state");
        let creds = temp_dir("boopie-admin-creds");
        write_secret(&creds, "up.token");
        let config = TrustConfig::parse(json.as_bytes()).expect("config");
        let console = Console::open(config, &state, &creds, OpenOpts::new(ORIGIN, "127.0.0.1:9"))
            .expect("console");
        Fixture { console, state }
    }

    fn sample() -> Fixture {
        fixture(
            r#"{"vaults":[{"name":"agents","services":[{"name":"example-api","host":"api.example.com","scheme":"https","credential":{"header":"authorization","prefix":"Bearer ","value_file":"up.token"},"permission":"approval","tools":[{"name":"read","methods":["GET"],"path":"/v1/*","permission":"always"}]}]}]}"#,
        )
    }

    fn write_secret(dir: &std::path::Path, name: &str) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dir.join(name))
            .expect("secret");
        writeln!(file, "file-token").expect("write");
    }

    async fn send(console: &Arc<Console>, req: Request<Body>) -> axum::response::Response {
        router(Arc::clone(console))
            .oneshot(req)
            .await
            .expect("infallible")
    }

    fn get(path: &str, email: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(email) = email {
            builder = builder.header(APPROVER_HEADER, email);
        }
        builder.body(Body::empty()).expect("request")
    }

    fn post(path: &str, email: bool, origin: bool, body: &str) -> Request<Body> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if email {
            builder = builder.header(APPROVER_HEADER, EMAIL);
        }
        if origin {
            builder = builder
                .header(header::ORIGIN, ORIGIN)
                .header("sec-fetch-site", "same-origin");
        }
        builder.body(Body::from(body.to_owned())).expect("request")
    }

    async fn text(resp: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body");
        String::from_utf8(bytes.to_vec()).expect("utf-8")
    }

    fn csrf_for(html: &str, action: &str) -> String {
        let start = html.find(&format!("action=\"{action}\"")).expect("form");
        let rest = &html[start..];
        let marker = "name=\"csrf\" value=\"";
        let at = rest.find(marker).expect("csrf") + marker.len();
        rest[at..at + rest[at..].find('"').expect("end")].to_owned()
    }

    #[tokio::test]
    async fn healthz_is_open_and_other_routes_need_the_approver() {
        let fix = sample();
        let health = send(&fix.console, get("/healthz", None)).await;
        assert_eq!(health.status(), StatusCode::OK);
        assert!(text(health).await.contains("proxy:"));
        let page = send(&fix.console, get("/", None)).await;
        assert_eq!(page.status(), StatusCode::FORBIDDEN);
        let headers = send(&fix.console, get("/", Some(EMAIL))).await;
        assert_eq!(
            headers
                .headers()
                .get(header::X_FRAME_OPTIONS)
                .map(|v| v.as_bytes()),
            Some(&b"DENY"[..])
        );
        assert_eq!(
            headers
                .headers()
                .get(header::REFERRER_POLICY)
                .map(|v| v.as_bytes()),
            Some(&b"same-origin"[..])
        );
    }

    #[tokio::test]
    async fn creating_a_session_shows_the_token_once_and_does_not_store_it() {
        let fix = sample();
        let form = send(&fix.console, get("/sessions/new", Some(EMAIL))).await;
        assert_eq!(form.status(), StatusCode::OK);
        let html = text(form).await;
        let csrf = csrf_for(&html, "/sessions");
        let body = format!("csrf={csrf}&label=a<b&hours=24&service=agents/example-api");
        let created = send(&fix.console, post("/sessions", true, true, &body)).await;
        assert_eq!(created.status(), StatusCode::SEE_OTHER);
        let loc = created
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location")
            .to_owned();
        assert!(loc.starts_with("/sessions/"), "{loc}");
        let shown = send(&fix.console, get(&loc, Some(EMAIL))).await;
        let shown_body = text(shown).await;
        let token = shown_body
            .split("<code>")
            .nth(1)
            .and_then(|rest| rest.split("</code>").next())
            .expect("token")
            .to_owned();
        assert_eq!(token.len(), 64);
        let again = text(send(&fix.console, get(&loc, Some(EMAIL))).await).await;
        assert!(!again.contains(&token));
        let list = text(send(&fix.console, get("/sessions", Some(EMAIL))).await).await;
        assert!(list.contains("a&lt;b"), "{list}");
        assert!(!list.contains(&token));
        let stored = std::fs::read_to_string(fix.state.join("sessions.json")).expect("file");
        assert!(!stored.contains(&token), "plaintext token was stored");
        let audit = std::fs::read_to_string(fix.state.join("audit.log")).unwrap_or_default();
        assert!(!audit.contains(&token), "plaintext token was audited");
    }

    #[tokio::test]
    async fn a_grant_shows_up_on_the_session_and_a_second_vault_is_refused() {
        let fix = sample();
        let html = text(send(&fix.console, get("/sessions/new", Some(EMAIL))).await).await;
        let csrf = csrf_for(&html, "/sessions");
        let body = format!("csrf={csrf}&label=agent&hours=4&service=agents/example-api");
        let created = send(&fix.console, post("/sessions", true, true, &body)).await;
        let loc = created
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location")
            .to_owned();
        let id = loc
            .trim_start_matches("/sessions/")
            .trim_end_matches("/token");
        let page =
            text(send(&fix.console, get(&format!("/sessions/{id}"), Some(EMAIL))).await).await;
        assert!(!page.contains("/revoke"));
        let csrf = csrf_for(&page, &format!("/sessions/{id}/grant"));
        let grant = format!("csrf={csrf}&target=example-api/read&permission=always");
        let saved = send(
            &fix.console,
            post(&format!("/sessions/{id}/grant"), true, true, &grant),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::SEE_OTHER);
        let page =
            text(send(&fix.console, get(&format!("/sessions/{id}"), Some(EMAIL))).await).await;
        assert!(page.contains("/revoke"), "{page}");
        assert!(page.contains("Always allow"), "{page}");

        let bare = send(
            &fix.console,
            post(
                "/sessions",
                true,
                false,
                "csrf=no&label=x&hours=1&service=agents/example-api",
            ),
        )
        .await;
        assert_eq!(bare.status(), StatusCode::FORBIDDEN);

        let two = fixture(
            r#"{"vaults":[
                {"name":"one","services":[{"name":"s","host":"one.example","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"always"}]},
                {"name":"two","services":[{"name":"s","host":"two.example","scheme":"https","credential":{"header":"authorization","value_file":"up.token"},"permission":"always"}]}
            ]}"#,
        );
        let html = text(send(&two.console, get("/sessions/new", Some(EMAIL))).await).await;
        let csrf = csrf_for(&html, "/sessions");
        let body = format!("csrf={csrf}&label=both&hours=1&service=one/s&service=two/s");
        let refused = send(&two.console, post("/sessions", true, true, &body)).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let msg = text(refused).await;
        assert!(msg.contains("one session belongs to one vault"), "{msg}");
    }
}
