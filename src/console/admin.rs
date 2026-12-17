//! Admin pages for vaults, agent sessions, and approvals: proxied calls,
//! SSH logins, and git signatures.
//!
//! The HTTP service is generated from `model/console.smithy`. Requests pass
//! through the same gate as the phone page: approver header, exact `Origin`,
//! `Sec-Fetch-Site`, the 16 KiB body limit, the 30 s read timeout, and the
//! security headers. State changes still need a single-use CSRF token. There
//! is no script.

use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use boopie_console_server::server::body::{BoxBody, RequestBody};
use boopie_console_server::server::error::BoxError;
use boopie_console_server::server::request::extension::Extension;
use boopie_console_server::types::Blob;
use boopie_console_server::{ConsoleService, ConsoleServiceConfig, error, input, output};
use bytes::Bytes;
use http::{Request, Response};
use http_body::Body as HttpBody;
use serde::Deserialize;
use tower::Service;
use tower::util::BoxCloneService;

use super::sessions::valid_id;
use super::{
    ApprovalState, ApprovalView, Console, OpError, Picked, ServiceView, SessionView, SshTarget,
    Subject, VaultView,
};
use crate::gate::{self, Approver, esc};
use crate::permission::Permission;
use crate::secrets::valid_name;
use crate::util::{clean_text, rfc3339};

#[derive(Clone)]
pub struct ConsoleHttp {
    console: Arc<Console>,
    inner: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
}

pub fn router(console: Arc<Console>) -> ConsoleHttp {
    let overview = Arc::clone(&console);
    let sessions = Arc::clone(&console);
    let create = Arc::clone(&console);
    let new_page = Arc::clone(&console);
    let session = Arc::clone(&console);
    let token = Arc::clone(&console);
    let grant_op = Arc::clone(&console);
    let revoke_op = Arc::clone(&console);
    let services = Arc::clone(&console);
    let expiry = Arc::clone(&console);
    let end = Arc::clone(&console);
    let approval = Arc::clone(&console);
    let allow = Arc::clone(&console);
    let deny_op = Arc::clone(&console);
    let health = Arc::clone(&console);

    let service = ConsoleService::builder(ConsoleServiceConfig::builder().build())
        .get_overview(move |input, ext| overview_page(Arc::clone(&overview), input, ext))
        .list_sessions(move |input, ext| sessions_page(Arc::clone(&sessions), input, ext))
        .create_session(move |input, ext| create_session(Arc::clone(&create), input, ext))
        .new_session(move |input, ext| new_session(Arc::clone(&new_page), input, ext))
        .get_session(move |input, ext| session_page(Arc::clone(&session), input, ext))
        .get_session_token(move |input, ext| token_page(Arc::clone(&token), input, ext))
        .grant_session(move |input, ext| grant(Arc::clone(&grant_op), input, ext))
        .revoke_session_grant(move |input, ext| revoke(Arc::clone(&revoke_op), input, ext))
        .set_session_services(move |input, ext| save_services(Arc::clone(&services), input, ext))
        .set_session_expiry(move |input, ext| save_expiry(Arc::clone(&expiry), input, ext))
        .end_session(move |input, ext| end_session(Arc::clone(&end), input, ext))
        .get_approval(move |input, ext| approval_page(Arc::clone(&approval), input, ext))
        .approve_proxy_request(move |input, ext| approve(Arc::clone(&allow), input, ext))
        .deny_proxy_request(move |input, ext| deny(Arc::clone(&deny_op), input, ext))
        .get_proxy_health(move |input| healthz(Arc::clone(&health), input))
        .build()
        .expect("all ConsoleService operations registered");

    ConsoleHttp {
        console,
        inner: BoxCloneService::new(service),
    }
}

impl<B> Service<Request<B>> for ConsoleHttp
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
        let origin = self.console.origin().to_owned();
        let inner = self.inner.clone();
        Box::pin(async move { Ok(gate::dispatch(&origin, inner, req).await) })
    }
}

fn redirect(location: &str) -> (String, Blob) {
    let body = page(
        "Redirect",
        &format!(
            "<p>Redirecting to <a href=\"{loc}\">{loc}</a>.</p>",
            loc = esc(location)
        ),
    );
    (location.to_owned(), Blob::new(body))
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

fn fail<E>(err: OpError) -> E
where
    E: From<error::BadRequest> + From<error::InternalError>,
{
    if err.is_invalid() {
        err_bad_request(err.message()).into()
    } else {
        err_internal(err.message()).into()
    }
}

fn form_text(approver: &Approver, blob: &Blob) -> Result<String, error::BadRequest> {
    if !approver.form_content_type {
        return Err(err_bad_request("Bad request."));
    }
    String::from_utf8(blob.as_ref().to_vec()).map_err(|_| err_bad_request("Bad request."))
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

async fn healthz(
    console: Arc<Console>,
    _input: input::GetProxyHealthInput,
) -> output::GetProxyHealthOutput {
    let body = if console.proxy_up() {
        "proxy: yes\n"
    } else {
        "proxy: no\n"
    };
    output::GetProxyHealthOutput {
        body: Blob::new(body),
    }
}

async fn overview_page(
    console: Arc<Console>,
    _input: input::GetOverviewInput,
    Extension(_approver): Extension<Approver>,
) -> output::GetOverviewOutput {
    output::GetOverviewOutput {
        body: Blob::new(render_index(&console)),
    }
}

async fn sessions_page(
    console: Arc<Console>,
    _input: input::ListSessionsInput,
    Extension(_approver): Extension<Approver>,
) -> output::ListSessionsOutput {
    output::ListSessionsOutput {
        body: Blob::new(render_sessions(&console)),
    }
}

async fn new_session(
    console: Arc<Console>,
    _input: input::NewSessionInput,
    Extension(approver): Extension<Approver>,
) -> output::NewSessionOutput {
    output::NewSessionOutput {
        body: Blob::new(render_new(&console, &approver.email)),
    }
}

async fn session_page(
    console: Arc<Console>,
    input: input::GetSessionInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::GetSessionOutput, error::GetSessionError> {
    let Some(view) = valid_id(&input.id)
        .then(|| console.session(&input.id))
        .flatten()
    else {
        return Err(err_not_found("Unknown session.").into());
    };
    Ok(output::GetSessionOutput {
        body: Blob::new(render_session(&console, &view, &approver.email)),
    })
}

async fn token_page(
    console: Arc<Console>,
    input: input::GetSessionTokenInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::GetSessionTokenOutput, error::GetSessionTokenError> {
    if !valid_id(&input.id) || console.session(&input.id).is_none() {
        return Err(err_not_found("Unknown session.").into());
    }
    let token = console.take_reveal(&input.id, &approver.email);
    Ok(output::GetSessionTokenOutput {
        body: Blob::new(render_token(&console, &input.id, token.as_deref())),
    })
}

async fn create_session(
    console: Arc<Console>,
    input: input::CreateSessionInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::CreateSessionOutput, error::CreateSessionError> {
    let text = form_text(&approver, &input.form)?;
    let pairs = form_pairs(&text);
    if !console.take_csrf(field(&pairs, "csrf"), "session-new", &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let label = clean_text(field(&pairs, "label"), 80);
    let hours = match parse_hours(field(&pairs, "hours")) {
        Ok(hours) => hours,
        Err(msg) => return Err(err_bad_request(&msg).into()),
    };
    let (vault, picked) = match chosen(&fields(&pairs, "service"), &fields(&pairs, "ssh_key")) {
        Ok(chosen) => chosen,
        Err(msg) => return Err(err_bad_request(&msg).into()),
    };
    match console.create_session_with(&label, &approver.email, &vault, &picked, hours) {
        Ok(id) => {
            let (location, body) = redirect(&format!("/sessions/{id}/token"));
            Ok(output::CreateSessionOutput { location, body })
        }
        Err(err) => Err(fail(err)),
    }
}

#[derive(Deserialize)]
struct GrantForm {
    csrf: String,
    target: String,
    permission: String,
}

async fn grant(
    console: Arc<Console>,
    input: input::GrantSessionInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::GrantSessionOutput, error::GrantSessionError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let form: GrantForm = parse_form(&approver, &input.form)?;
    let Some((service, tool)) = split_target(&form.target) else {
        return Err(err_bad_request("Unknown service.").into());
    };
    let Some(permission) = parse_permission(&form.permission) else {
        return Err(err_bad_request("Unknown permission.").into());
    };
    let binding = format!("session:{}:grant", input.id);
    if !console.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let (location, body) = after::<error::GrantSessionError>(
        &input.id,
        console.grant(&input.id, &approver.email, &service, tool, permission),
    )?;
    Ok(output::GrantSessionOutput { location, body })
}

#[derive(Deserialize)]
struct RevokeForm {
    csrf: String,
    service: String,
    #[serde(default)]
    tool: String,
}

async fn revoke(
    console: Arc<Console>,
    input: input::RevokeSessionGrantInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::RevokeSessionGrantOutput, error::RevokeSessionGrantError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let form: RevokeForm = parse_form(&approver, &input.form)?;
    let tool = if form.tool.is_empty() {
        None
    } else {
        Some(form.tool.as_str())
    };
    let binding = format!("session:{}:revoke:{}:{}", input.id, form.service, form.tool);
    if !console.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let (location, body) = after::<error::RevokeSessionGrantError>(
        &input.id,
        console.revoke_grant(&input.id, &approver.email, &form.service, tool),
    )?;
    Ok(output::RevokeSessionGrantOutput { location, body })
}

async fn save_services(
    console: Arc<Console>,
    input: input::SetSessionServicesInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::SetSessionServicesOutput, error::SetSessionServicesError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let text = form_text(&approver, &input.form)?;
    let pairs = form_pairs(&text);
    if !console.take_csrf(
        field(&pairs, "csrf"),
        &format!("session:{}:services", input.id),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let (location, body) = after::<error::SetSessionServicesError>(
        &input.id,
        console.set_services(
            &input.id,
            &approver.email,
            &Picked {
                services: fields(&pairs, "service"),
                ssh_keys: fields(&pairs, "ssh_key"),
            },
        ),
    )?;
    Ok(output::SetSessionServicesOutput { location, body })
}

#[derive(Deserialize)]
struct HoursForm {
    csrf: String,
    hours: String,
}

async fn save_expiry(
    console: Arc<Console>,
    input: input::SetSessionExpiryInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::SetSessionExpiryOutput, error::SetSessionExpiryError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let form: HoursForm = parse_form(&approver, &input.form)?;
    if !console.take_csrf(
        &form.csrf,
        &format!("session:{}:expiry", input.id),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let hours = match parse_hours(&form.hours) {
        Ok(hours) => hours,
        Err(msg) => return Err(err_bad_request(&msg).into()),
    };
    let (location, body) = after::<error::SetSessionExpiryError>(
        &input.id,
        console.set_hours(&input.id, &approver.email, hours),
    )?;
    Ok(output::SetSessionExpiryOutput { location, body })
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn end_session(
    console: Arc<Console>,
    input: input::EndSessionInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::EndSessionOutput, error::EndSessionError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let form: CsrfForm = parse_form(&approver, &input.form)?;
    if !console.take_csrf(
        &form.csrf,
        &format!("session:{}:end", input.id),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let (location, body) = after::<error::EndSessionError>(
        &input.id,
        console.stop_session(&input.id, &approver.email),
    )?;
    Ok(output::EndSessionOutput { location, body })
}

async fn approval_page(
    console: Arc<Console>,
    input: input::GetApprovalInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::GetApprovalOutput, error::GetApprovalError> {
    let Some(view) = valid_id(&input.id)
        .then(|| console.approval(&input.id))
        .flatten()
    else {
        return Err(err_not_found("Unknown approval.").into());
    };
    Ok(output::GetApprovalOutput {
        body: Blob::new(render_approval(&console, &view, &approver.email)),
    })
}

async fn approve(
    console: Arc<Console>,
    input: input::ApproveProxyRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::ApproveProxyRequestOutput, error::ApproveProxyRequestError> {
    decide(
        &console,
        &approver.email,
        &input.id,
        &input.form,
        &approver,
        true,
    )
}

async fn deny(
    console: Arc<Console>,
    input: input::DenyProxyRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyProxyRequestOutput, error::DenyProxyRequestError> {
    let (location, body) = decide_fields::<error::DenyProxyRequestError>(
        &console,
        &approver.email,
        &input.id,
        &input.form,
        &approver,
        false,
    )?;
    Ok(output::DenyProxyRequestOutput { location, body })
}

fn decide(
    console: &Console,
    email: &str,
    id: &str,
    form: &Blob,
    approver: &Approver,
    allow: bool,
) -> Result<output::ApproveProxyRequestOutput, error::ApproveProxyRequestError> {
    let (location, body) = decide_fields::<error::ApproveProxyRequestError>(
        console, email, id, form, approver, allow,
    )?;
    Ok(output::ApproveProxyRequestOutput { location, body })
}

fn decide_fields<E>(
    console: &Console,
    email: &str,
    id: &str,
    form: &Blob,
    approver: &Approver,
    allow: bool,
) -> Result<(String, Blob), E>
where
    E: From<error::BadRequest>
        + From<error::Forbidden>
        + From<error::NotFound>
        + From<error::InternalError>,
{
    if !valid_id(id) {
        return Err(err_not_found("Unknown approval.").into());
    }
    let parsed: CsrfForm = parse_form(approver, form)?;
    if !console.take_csrf(&parsed.csrf, &format!("approval:{id}"), email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    match console.decide_approval(id, email, allow) {
        Ok(()) => Ok(redirect(&format!("/approvals/{id}"))),
        Err(err) => Err(fail(err)),
    }
}

fn after<E>(id: &str, result: Result<(), OpError>) -> Result<(String, Blob), E>
where
    E: From<error::BadRequest> + From<error::InternalError>,
{
    match result {
        Ok(()) => Ok(redirect(&format!("/sessions/{id}"))),
        Err(err) => Err(fail(err)),
    }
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

/// `vault/name` values for services and SSH keys, all from one vault.
fn chosen(services: &[String], keys: &[String]) -> Result<(String, Picked), String> {
    let mut vault: Option<String> = None;
    let mut picked = Picked::default();
    let all = services
        .iter()
        .map(|v| (v, false))
        .chain(keys.iter().map(|v| (v, true)));
    for (value, is_key) in all {
        let Some((vault_name, name)) = value.split_once('/') else {
            return Err("unknown service or SSH key".into());
        };
        if !valid_name(vault_name) || !valid_name(name) {
            return Err("unknown service or SSH key".into());
        }
        match &vault {
            None => vault = Some(vault_name.to_string()),
            Some(have) if have != vault_name => {
                return Err("one session belongs to one vault".into());
            }
            Some(_) => {}
        }
        let list = if is_key {
            &mut picked.ssh_keys
        } else {
            &mut picked.services
        };
        if !list.iter().any(|have| have == name) {
            list.push(name.to_string());
        }
    }
    vault
        .map(|vault| (vault, picked))
        .ok_or_else(|| "pick at least one service or SSH key".to_string())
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

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:46rem;margin:1rem auto;padding:0 1rem;line-height:1.4}\
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.3rem;border-bottom:1px solid #ddd;vertical-align:top}\
code{word-break:break-all;font-size:.85em}button,input,select{font-size:1rem;padding:.4rem .6rem;margin:.2rem 0}\
.warn{color:#a40000}.ok{color:#006400}.muted{color:#666}form{margin:.4rem 0}label{display:block;margin:.2rem 0}";

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title>\
<style>{STYLE}</style></head><body><p><a href=\"/\">Overview</a> · <a href=\"/sessions\">Agent sessions</a></p>{body}</body></html>",
        esc(title)
    )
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
            let (what, via) = match &approval.subject {
                Subject::Http(call) => (
                    format!(
                        "{} {}",
                        call.method,
                        request_target(&call.host, &call.path, &call.query)
                    ),
                    format!(" · {}", call.service),
                ),
                subject @ Subject::Ssh(_) => (subject.summary(), String::new()),
            };
            let _ = write!(
                body,
                "<li><a href=\"/approvals/{}\">{}</a> · {}{}</li>",
                esc(&approval.id),
                esc(&what),
                esc(&approval.session_label),
                esc(&via)
            );
        }
        body.push_str("</ul>");
    }
    let _ = write!(
        body,
        "<p><a href=\"/session/new\">New agent session</a></p>"
    );
    page("boopie", &body)
}

fn render_vault(body: &mut String, vault: &VaultView) {
    let _ = write!(body, "<h3>{}</h3>", esc(&vault.name));
    if vault.services.is_empty() {
        body.push_str("<p class=\"muted\">No services.</p>");
    } else {
        body.push_str("<table><tr><th>Service</th><th>Upstream</th><th>Permission</th><th>Tools and rules</th></tr>");
        for service in &vault.services {
            render_service_row(body, service);
        }
        body.push_str("</table>");
    }
    if vault.ssh_keys.is_empty() {
        return;
    }
    body.push_str("<table><tr><th>SSH key</th><th>Hosts</th><th>Repos</th></tr>");
    for key in &vault.ssh_keys {
        let list = |items: &[String]| {
            if items.is_empty() {
                "<span class=\"muted\">none</span>".to_string()
            } else {
                items
                    .iter()
                    .map(|item| format!("<div>{}</div>", esc(item)))
                    .collect()
            }
        };
        let _ = write!(
            body,
            "<tr><td>{}<div><code>{}</code></div></td><td>{}</td><td>{}</td></tr>",
            esc(&key.name),
            esc(&key.fingerprint),
            list(&key.hosts),
            list(&key.repos)
        );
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
        "<h1>Agent sessions</h1><p><a href=\"/session/new\">New agent session</a></p>",
    );
    body.push_str("<h2>Current</h2>");
    session_table(&mut body, &open, true);
    body.push_str("<h2>Ended</h2>");
    session_table(&mut body, &closed, false);
    page("Agent sessions", &body)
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
        let mut services = session.services.join(", ");
        if !session.ssh_keys.is_empty() {
            if !services.is_empty() {
                services.push_str(" · ");
            }
            services.push_str("SSH: ");
            services.push_str(&session.ssh_keys.join(", "));
        }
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
    body.push_str("<fieldset><legend>Services and SSH keys</legend><p class=\"muted\">One session, one vault. A session lists services and SSH keys; it does not pick a looser rule than the vault's blocks.</p>");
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
        for key in vault.ssh_keys {
            let _ = write!(
                body,
                "<label><input type=\"checkbox\" name=\"ssh_key\" value=\"{}/{}\"> {} <span class=\"muted\">(SSH key)</span></label>",
                esc(&vault.name),
                esc(&key.name),
                esc(&key.name)
            );
        }
    }
    body.push_str("</fieldset><button type=\"submit\">Create session</button></form>");
    page("New agent session", &body)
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
        return page("Session", &body);
    }
    let Some(vault) = console
        .vaults()
        .into_iter()
        .find(|vault| vault.name == view.vault)
    else {
        body.push_str("<p class=\"warn\">This session's vault is no longer in the config.</p>");
        return page("Session", &body);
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
    for key in &vault.ssh_keys {
        let checked = if view.ssh_keys.iter().any(|name| name == &key.name) {
            " checked"
        } else {
            ""
        };
        let _ = write!(
            body,
            "<label><input type=\"checkbox\" name=\"ssh_key\" value=\"{}\"{checked}> {} <span class=\"muted\">(SSH key)</span></label>",
            esc(&key.name),
            esc(&key.name)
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
    page("Session", &body)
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
            body.push_str("<p>A tool that ignores proxy settings can call the proxy as if it were the service instead, with the token as <code>Authorization: Bearer</code>.</p>");
            let _ = write!(
                body,
                "<pre>curl -H \"Authorization: Bearer {}\" http://{}/r/SERVICE/path</pre>",
                esc(token),
                esc(console.proxy_label())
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
    page("Session token", &body)
}

fn request_target(host: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{host}{path}")
    } else {
        format!("{host}{path}?{query}")
    }
}

fn render_approval(console: &Console, view: &ApprovalView, email: &str) -> String {
    let mut body = String::from("<h1>Approval</h1>");
    let label = esc(&view.session_label);
    let unsent = match &view.subject {
        Subject::Http(call) => {
            let _ = write!(
                body,
                "<p>{label} wants <code>{} {}</code> via {}.</p>\
<p>Body {} bytes, SHA-256 <code>{}</code>.</p>",
                esc(&call.method),
                esc(&request_target(&call.host, &call.path, &call.query)),
                esc(&call.service),
                call.body_len,
                esc(&call.body_sha256),
            );
            "the request is not sent"
        }
        Subject::Ssh(ask) => {
            match &ask.target {
                SshTarget::Login {
                    host,
                    host_fingerprint,
                    user,
                    ..
                } => {
                    let _ = write!(
                        body,
                        "<p>{label} wants to <strong>sign in to {}</strong>{} as <code>{}</code> \
with SSH key <strong>{}</strong>.</p><p>Host key <code>{}</code>, checked against the trust file.</p>",
                        esc(host),
                        esc(&ask.target.via_suffix()),
                        esc(user),
                        esc(&ask.key),
                        esc(host_fingerprint),
                    );
                }
                SshTarget::Git {
                    repo,
                    object,
                    title,
                    author,
                } => {
                    let _ = write!(
                        body,
                        "<p>{label} wants a <strong>git {} signature for {}</strong> \
with SSH key <strong>{}</strong>.</p><p>{}: <q>{}</q> by {}.</p>\
<p class=\"muted\">The repository is the requester's word. The {} text above is part of what is signed.</p>",
                        esc(object),
                        esc(repo),
                        esc(&ask.key),
                        esc(object),
                        esc(title),
                        esc(author),
                        esc(object),
                    );
                }
            }
            let _ = write!(
                body,
                "<p>Key <code>{}</code>.</p>",
                esc(&ask.key_fingerprint)
            );
            "nothing is signed"
        }
    };
    let _ = write!(
        body,
        "<p><a href=\"/sessions/{}\">Session</a></p>",
        esc(&view.session_id)
    );
    match view.state {
        ApprovalState::Waiting => {
            let _ = write!(
                body,
                "<p>About {}s left. If nobody answers, {unsent}.</p>",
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
            let _ = write!(
                body,
                "<p class=\"warn\">Timed out, so {}.</p>",
                unsent
                    .replace("is not", "was not")
                    .replace("is signed", "was signed")
            );
        }
    }
    page("Approval", &body)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::Arc;

    use boopie_console_server::server::body::{BoxBody, RequestBody};
    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt, Empty, Full};
    use tower::ServiceExt;

    use super::*;
    use crate::console::OpenOpts;
    use crate::console::TrustConfig;
    use crate::gate::APPROVER_HEADER;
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

    fn empty_body() -> RequestBody {
        RequestBody::new(Empty::<Bytes>::new())
    }

    fn string_body(body: &str) -> RequestBody {
        RequestBody::new(Full::new(Bytes::from(body.to_owned())))
    }

    async fn send(console: &Arc<Console>, req: Request<RequestBody>) -> Response<BoxBody> {
        router(Arc::clone(console))
            .oneshot(req)
            .await
            .expect("infallible")
    }

    fn get(path: &str, email: Option<&str>) -> Request<RequestBody> {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(email) = email {
            builder = builder.header(APPROVER_HEADER, email);
        }
        builder.body(empty_body()).expect("request")
    }

    fn post(path: &str, email: bool, origin: bool, body: &str) -> Request<RequestBody> {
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
        builder.body(string_body(body)).expect("request")
    }

    async fn text(resp: Response<BoxBody>) -> String {
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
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
        let form = send(&fix.console, get("/session/new", Some(EMAIL))).await;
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
        let html = text(send(&fix.console, get("/session/new", Some(EMAIL))).await).await;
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
        let html = text(send(&two.console, get("/session/new", Some(EMAIL))).await).await;
        let csrf = csrf_for(&html, "/sessions");
        let body = format!("csrf={csrf}&label=both&hours=1&service=one/s&service=two/s");
        let refused = send(&two.console, post("/sessions", true, true, &body)).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        let msg = text(refused).await;
        assert!(msg.contains("one session belongs to one vault"), "{msg}");
    }

    #[tokio::test]
    async fn a_session_can_hold_only_ssh_keys_and_no_page_shows_the_private_key() {
        let key = crate::ssh::PrivateKey::from_seed(&[21; 32]);
        let key_text = key.to_openssh("");
        let json = format!(
            r#"{{"vaults":[{{"name":"ops","ssh_keys":[{{"name":"deploy","value_file":"deploy.key","public_key":"{}","hosts":[{{"name":"build","host_key":"{}","permission":"approval"}}],"repos":[{{"repo":"example.com/team/*","permission":"always"}}]}}]}}]}}"#,
            key.public().line(""),
            crate::ssh::PrivateKey::from_seed(&[22; 32])
                .public()
                .line("")
        );
        let state = temp_dir("boopie-admin-state");
        let creds = temp_dir("boopie-admin-creds");
        crate::testutil::write_private(&creds.join("deploy.key"), key_text.as_bytes());
        let config = TrustConfig::parse(json.as_bytes()).expect("config");
        let console = Console::open(config, &state, &creds, OpenOpts::new(ORIGIN, "127.0.0.1:9"))
            .expect("console");
        let fix = Fixture { console, state };

        let overview = text(send(&fix.console, get("/", Some(EMAIL))).await).await;
        assert!(overview.contains(&key.public().fingerprint()), "{overview}");
        assert!(overview.contains("example.com/team/*"), "{overview}");
        let html = text(send(&fix.console, get("/session/new", Some(EMAIL))).await).await;
        assert!(
            html.contains("name=\"ssh_key\" value=\"ops/deploy\""),
            "{html}"
        );
        let csrf = csrf_for(&html, "/sessions");
        let empty = format!("csrf={csrf}&label=agent&hours=4");
        let refused = send(&fix.console, post("/sessions", true, true, &empty)).await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);

        let html = text(send(&fix.console, get("/session/new", Some(EMAIL))).await).await;
        let csrf = csrf_for(&html, "/sessions");
        let body = format!("csrf={csrf}&label=agent&hours=4&ssh_key=ops/deploy");
        let created = send(&fix.console, post("/sessions", true, true, &body)).await;
        assert_eq!(created.status(), StatusCode::SEE_OTHER);
        let loc = created
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("location")
            .to_owned();
        let id = loc
            .trim_start_matches("/sessions/")
            .trim_end_matches("/token")
            .to_owned();
        let session = fix.console.session(&id).expect("session");
        assert_eq!(session.ssh_keys, vec!["deploy".to_string()]);
        assert!(session.services.is_empty());

        let page =
            text(send(&fix.console, get(&format!("/sessions/{id}"), Some(EMAIL))).await).await;
        assert!(
            page.contains("name=\"ssh_key\" value=\"deploy\" checked"),
            "{page}"
        );
        let csrf = csrf_for(&page, &format!("/sessions/{id}/services"));
        let cleared = format!("csrf={csrf}");
        let saved = send(
            &fix.console,
            post(&format!("/sessions/{id}/services"), true, true, &cleared),
        )
        .await;
        assert_eq!(saved.status(), StatusCode::SEE_OTHER);
        let session = fix.console.session(&id).expect("session");
        assert!(session.ssh_keys.is_empty());

        for path in [
            "/".to_string(),
            "/sessions".to_string(),
            format!("/sessions/{id}"),
            "/session/new".to_string(),
        ] {
            let page = text(send(&fix.console, get(&path, Some(EMAIL))).await).await;
            for line in key_text.lines().filter(|l| !l.starts_with("-----")) {
                assert!(!page.contains(line), "{path} shows the private key");
            }
        }
    }
}
