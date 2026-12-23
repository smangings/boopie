//! Admin pages for vaults, agent sessions, proxy approvals, and OAuth apps.
//!
//! The HTTP service is generated from `model/console.smithy`. Requests pass
//! through the same gate as the phone page: approver header, exact `Origin`,
//! `Sec-Fetch-Site`, the 16 KiB body limit, the 30 s read timeout, and the
//! security headers. State changes still need a single-use CSRF token. Only
//! passkey forms run the hash-pinned WebAuthn helper.

mod activity;

mod issuance;
mod secret_changes;
mod session_templates;

use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use boopie_console_server::server::body::{from_bytes, BoxBody, RequestBody};
use boopie_console_server::server::error::BoxError;
use boopie_console_server::server::request::extension::Extension;
use boopie_console_server::types::Blob;
use boopie_console_server::{ConsoleService, ConsoleServiceConfig, error, input, output};
use bytes::Bytes;
use http::{header, Request, Response, StatusCode};
use http_body::Body as HttpBody;
use http_body_util::BodyExt;
use serde::Deserialize;
use tower::Service;
use tower::util::BoxCloneService;

use super::policy::Target;
use super::sessions::valid_id;
use super::windows::MAX_MINUTES;
use super::{
    always::AlwaysView, ApprovalState, ApprovalView, ApproveMode, Console, OAuthAppView, OpError,
    Picked, ServiceView, SessionView, SshWindowView, VaultView, WindowView,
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
    let activity = Arc::clone(&console);
    let switch = Arc::clone(&console);
    let change_secret = console.clone();
    let decide_secret = console.clone();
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
    let window_op = Arc::clone(&console);
    let oauth_list = Arc::clone(&console);
    let oauth_connect = Arc::clone(&console);
    let oauth_finish = Arc::clone(&console);
    let oauth_disconnect = Arc::clone(&console);
    let health = Arc::clone(&console);
    let machines = console.clone();
    let new_machine = console.clone();
    let change_machine = console.clone();
    let connection = console.clone();
    let decision = console.clone();

    let service = ConsoleService::builder(ConsoleServiceConfig::builder().build())
        .get_overview(move |input, ext| overview_page(Arc::clone(&overview), input, ext))
        .get_activity(move |input, ext, count| {
            activity::show(Arc::clone(&activity), input, ext, count)
        })
        .set_kill_switch(move |input, ext| set_kill_switch(Arc::clone(&switch), input, ext))
        .change_secret(move |input, ext| secret_changes::change(change_secret.clone(), input, ext))
        .decide_secret_change(move |input, ext| {
            secret_changes::decide(decide_secret.clone(), input, ext)
        })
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
        .revoke_approval_window(move |input, ext| revoke_window(Arc::clone(&window_op), input, ext))
        .list_oauth_apps(move |input, ext| oauth_page(Arc::clone(&oauth_list), input, ext))
        .connect_oauth_app(move |input, ext| connect_oauth(Arc::clone(&oauth_connect), input, ext))
        .finish_oauth_consent(move |input, ext| finish_oauth(Arc::clone(&oauth_finish), input, ext))
        .disconnect_oauth_app(move |input, ext| {
            disconnect_oauth(Arc::clone(&oauth_disconnect), input, ext)
        })
        .list_machines(move |input, ext| issuance::list(machines.clone(), input, ext))
        .create_machine(move |input, ext| issuance::create(new_machine.clone(), input, ext))
        .change_machine(move |input, ext| issuance::change(change_machine.clone(), input, ext))
        .get_connection(move |input, ext| issuance::connection(connection.clone(), input, ext))
        .decide_connection(move |input, ext| issuance::decide(decision.clone(), input, ext))
        .get_proxy_health(move |input| healthz(Arc::clone(&health), input))
        .build()
        .expect("all ConsoleService operations registered");

    ConsoleHttp {
        console: Arc::clone(&console),
        inner: BoxCloneService::new(ExtraHttp {
            console,
            inner: BoxCloneService::new(service),
        }),
    }
}

#[derive(Clone)]
struct ExtraHttp {
    console: Arc<Console>,
    inner: BoxCloneService<Request<RequestBody>, Response<BoxBody>, Infallible>,
}

impl Service<Request<RequestBody>> for ExtraHttp {
    type Response = Response<BoxBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<BoxBody>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<RequestBody>) -> Self::Future {
        let console = Arc::clone(&self.console);
        let mut inner = self.inner.clone();
        Box::pin(async move {
            if extra_path(req.uri().path()) {
                Ok(handle_extra(console, req).await)
            } else {
                inner.call(req).await
            }
        })
    }
}

fn extra_path(path: &str) -> bool {
    path == "/always"
        || path == "/always/revoke"
        || path
            .strip_prefix("/sessions/")
            .is_some_and(|rest| rest.ends_with("/ssh-keys") || rest.ends_with("/ssh-windows/revoke"))
}

async fn handle_extra(console: Arc<Console>, req: Request<RequestBody>) -> Response<BoxBody> {
    let Some(approver) = req.extensions().get::<Approver>().cloned() else {
        return extra_text(StatusCode::FORBIDDEN, "Approver required.");
    };
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    if path == "/always" && (method == http::Method::GET || method == http::Method::HEAD) {
        return extra_html(StatusCode::OK, render_always(&console, &approver.email));
    }
    if method != http::Method::POST {
        return extra_text(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.");
    }
    if !approver.form_content_type {
        return extra_text(StatusCode::BAD_REQUEST, "Bad request.");
    }
    let bytes = match req.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return extra_text(StatusCode::BAD_REQUEST, "Bad request."),
    };
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        return extra_text(StatusCode::BAD_REQUEST, "Bad request.");
    };
    let pairs = form_pairs(&text);
    if path == "/always/revoke" {
        return extra_always_revoke(&console, &approver, &pairs);
    }
    if let Some(id) = path
        .strip_prefix("/sessions/")
        .and_then(|rest| rest.strip_suffix("/ssh-keys"))
    {
        return extra_ssh_keys(&console, &approver, id, &pairs);
    }
    if let Some(id) = path
        .strip_prefix("/sessions/")
        .and_then(|rest| rest.strip_suffix("/ssh-windows/revoke"))
    {
        return extra_ssh_window_revoke(&console, &approver, id, &pairs);
    }
    extra_text(StatusCode::NOT_FOUND, "Not found.")
}

fn extra_html(status: StatusCode, body: String) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(from_bytes(Bytes::from(body)))
        .unwrap_or_else(|_| extra_text(StatusCode::INTERNAL_SERVER_ERROR, "error"))
}

fn extra_text(status: StatusCode, body: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(from_bytes(Bytes::from(body.to_owned())))
        .unwrap_or_else(|_| Response::new(from_bytes(Bytes::from_static(b"error"))))
}

fn extra_redirect(location: &str) -> Response<BoxBody> {
    let body = page(
        "Redirect",
        &format!(
            "<p>Redirecting to <a href=\"{loc}\">{loc}</a>.</p>",
            loc = esc(location)
        ),
    );
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(from_bytes(Bytes::from(body)))
        .unwrap_or_else(|_| extra_text(StatusCode::INTERNAL_SERVER_ERROR, "error"))
}

fn extra_always_revoke(
    console: &Console,
    approver: &Approver,
    pairs: &[(String, String)],
) -> Response<BoxBody> {
    let vault = field(pairs, "vault");
    let kind = field(pairs, "kind");
    let name = field(pairs, "name");
    let target = field(pairs, "target");
    let session = field(pairs, "session");
    let binding = format!("always:{vault}:{kind}:{name}:{target}:{session}");
    if !console.take_csrf(field(pairs, "csrf"), &binding, &approver.email) {
        return extra_text(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let session_id = (!session.is_empty()).then_some(session);
    match console.revoke_always(vault, kind, name, target, session_id, &approver.email) {
        Ok(()) => extra_redirect("/always"),
        Err(err) => extra_text(StatusCode::BAD_REQUEST, err.message()),
    }
}

fn extra_ssh_keys(
    console: &Console,
    approver: &Approver,
    id: &str,
    pairs: &[(String, String)],
) -> Response<BoxBody> {
    if !valid_id(id) {
        return extra_text(StatusCode::NOT_FOUND, "Unknown session.");
    }
    if !console.take_csrf(
        field(pairs, "csrf"),
        &format!("session:{id}:ssh-keys"),
        &approver.email,
    ) {
        return extra_text(
            StatusCode::FORBIDDEN,
            "This form has expired or was already used. Reload the page.",
        );
    }
    match console.set_ssh_keys(id, &approver.email, &fields(pairs, "ssh_key")) {
        Ok(()) => extra_redirect(&format!("/sessions/{id}")),
        Err(err) => extra_text(StatusCode::BAD_REQUEST, err.message()),
    }
}

fn extra_ssh_window_revoke(
    console: &Console,
    approver: &Approver,
    id: &str,
    pairs: &[(String, String)],
) -> Response<BoxBody> {
    if !valid_id(id) {
        return extra_text(StatusCode::NOT_FOUND, "Unknown session.");
    }
    let key = field(pairs, "key");
    let target = field(pairs, "target");
    if !console.take_csrf(
        field(pairs, "csrf"),
        &format!("session:{id}:ssh-window:{key}:{target}"),
        &approver.email,
    ) {
        return extra_text(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    match console.revoke_ssh_window(id, key, target, &approver.email) {
        Ok(()) => extra_redirect(&format!("/sessions/{id}")),
        Err(err) => extra_text(StatusCode::BAD_REQUEST, err.message()),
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
        let console = Arc::clone(&self.console);
        let inner = self.inner.clone();
        Box::pin(async move {
            Ok(gate::dispatch_with_passkeys(
                console.origin(),
                console.passkeys.as_ref(),
                inner,
                req,
            )
            .await)
        })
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
        body: Blob::new(format!("{body}{}", console.audit.health())),
    }
}

async fn overview_page(
    console: Arc<Console>,
    _input: input::GetOverviewInput,
    Extension(approver): Extension<Approver>,
) -> output::GetOverviewOutput {
    output::GetOverviewOutput {
        body: Blob::new(render_index(&console, &approver.email)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwitchForm {
    csrf: String,
    action: String,
    revision: u64,
}

async fn set_kill_switch(
    console: Arc<Console>,
    input: input::SetKillSwitchInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::SetKillSwitchOutput, error::SetKillSwitchError> {
    use crate::admin_api::SwitchAction;
    let form: SwitchForm = parse_form(&approver, &input.form)?;
    let action = match form.action.as_str() {
        "on" => SwitchAction::On,
        "off" => return Err(err_forbidden("Resume requires the operator socket.").into()),
        _ => return Err(err_bad_request("Invalid switch action.").into()),
    };
    let binding = format!("kill-switch:{}:{}", form.action, form.revision);
    if !console.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(err_forbidden("Reload the overview and try again.").into());
    }
    console
        .kill_switch(action, Some(form.revision), &approver.email)
        .await
        .map_err(fail::<error::SetKillSwitchError>)?;
    let (location, body) = redirect("/");
    Ok(output::SetKillSwitchOutput { location, body })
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
    let id = if pairs.iter().any(|(key, _)| key == "template") {
        session_templates::create(&console, &pairs, &approver.email)?
    } else {
        create_manual_session(&console, &pairs, &approver)?
    };
    let (location, body) = redirect(&format!("/sessions/{id}/token"));
    Ok(output::CreateSessionOutput { location, body })
}

fn create_manual_session(
    console: &Console,
    pairs: &[(String, String)],
    approver: &Approver,
) -> Result<String, error::CreateSessionError> {
    if !console.take_csrf(field(pairs, "csrf"), "session-new", &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let label = clean_text(field(pairs, "label"), 80);
    let hours = match parse_hours(field(pairs, "hours")) {
        Ok(hours) => hours,
        Err(msg) => return Err(err_bad_request(&msg).into()),
    };
    let services = fields(pairs, "service");
    let ssh_keys = fields(pairs, "ssh_key");
    let (vault, services, ssh_keys) = match chosen_access(&services, &ssh_keys) {
        Ok(chosen) => chosen,
        Err(msg) => return Err(err_bad_request(&msg).into()),
    };
    let limits = super::spend::Limits::form(field(pairs, "tokens"), field(pairs, "cost_micros"))
        .map_err(err_bad_request)?;
    if ssh_keys.is_empty() {
        console
            .create_limited_session(&label, &approver.email, &vault, &services, hours, limits)
            .map_err(fail)
    } else {
        console
            .create_session_with(
                &label,
                &approver.email,
                &vault,
                &Picked { services, ssh_keys },
                hours,
            )
            .map_err(fail)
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
        console.set_services(&input.id, &approver.email, &fields(&pairs, "service")),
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
        .then(|| {
            console
                .approvals_for(&approver.email)
                .into_iter()
                .find(|a| a.id == input.id)
        })
        .flatten()
    else {
        return Err(err_not_found("Unknown approval.").into());
    };
    Ok(output::GetApprovalOutput {
        body: Blob::new(render_approval(&console, &view, &approver.email)),
    })
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    #[serde(default)]
    assertion: String,
    /// `once` (the default), `window`, `remember`, or `requested`.
    #[serde(default)]
    mode: String,
    #[serde(default)]
    minutes: String,
}

async fn approve(
    console: Arc<Console>,
    input: input::ApproveProxyRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::ApproveProxyRequestOutput, error::ApproveProxyRequestError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown approval.").into());
    }
    let form: ApproveForm = parse_form(&approver, &input.form)?;
    if form.mode == "requested" {
        if !form.minutes.is_empty() || !form.assertion.is_empty() {
            return Err(err_bad_request("Use the requested duration.").into());
        }
        if !console.take_csrf(
            &form.csrf,
            &format!("approval:{}", input.id),
            &approver.email,
        ) {
            return Err(err_forbidden("Reload the approval page.").into());
        }
        console
            .approve_requested(&input.id, &approver.email)
            .map_err(fail::<error::ApproveProxyRequestError>)?;
        let (location, body) = redirect(&format!("/approvals/{}", input.id));
        return Ok(output::ApproveProxyRequestOutput { location, body });
    }
    let mode = match form.mode.as_str() {
        "" | "once" => ApproveMode::Once,
        "remember" => ApproveMode::Remember,
        "window" => match parse_minutes(&form.minutes) {
            Ok(minutes) => ApproveMode::Window { minutes },
            Err(msg) => return Err(err_bad_request(&msg).into()),
        },
        _ => return Err(err_bad_request("Unknown approval mode.").into()),
    };
    let (location, body) = decide_fields::<error::ApproveProxyRequestError>(
        &console,
        &approver.email,
        &input.id,
        &form.csrf,
        Some((mode, &form.assertion)),
    )?;
    Ok(output::ApproveProxyRequestOutput { location, body })
}

async fn deny(
    console: Arc<Console>,
    input: input::DenyProxyRequestInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DenyProxyRequestOutput, error::DenyProxyRequestError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown approval.").into());
    }
    let form: CsrfForm = parse_form(&approver, &input.form)?;
    let (location, body) = decide_fields::<error::DenyProxyRequestError>(
        &console,
        &approver.email,
        &input.id,
        &form.csrf,
        None,
    )?;
    Ok(output::DenyProxyRequestOutput { location, body })
}

/// `mode` None denies. The CSRF token is spent before anything is decided.
fn decide_fields<E>(
    console: &Console,
    email: &str,
    id: &str,
    csrf: &str,
    mode: Option<(ApproveMode, &str)>,
) -> Result<(String, Blob), E>
where
    E: From<error::BadRequest>
        + From<error::Forbidden>
        + From<error::NotFound>
        + From<error::InternalError>,
{
    if !console.take_csrf(csrf, &format!("approval:{id}"), email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let result = match mode {
        Some((mode, assertion)) => console.approve_with(
            id,
            email,
            mode,
            Some(crate::passkey::Answer { csrf, assertion }),
        ),
        None => console.deny(id, email),
    };
    match result {
        Ok(()) => Ok(redirect(&format!("/approvals/{id}"))),
        Err(err) => Err(fail(err)),
    }
}

#[derive(Deserialize)]
struct WindowForm {
    csrf: String,
    service: String,
    #[serde(default)]
    tool: String,
}

async fn revoke_window(
    console: Arc<Console>,
    input: input::RevokeApprovalWindowInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::RevokeApprovalWindowOutput, error::RevokeApprovalWindowError> {
    if !valid_id(&input.id) {
        return Err(err_not_found("Unknown session.").into());
    }
    let form: WindowForm = parse_form(&approver, &input.form)?;
    let binding = window_binding(&input.id, &form.service, &form.tool);
    if !console.take_csrf(&form.csrf, &binding, &approver.email) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    if !valid_name(&form.service) || (!form.tool.is_empty() && !valid_name(&form.tool)) {
        return Err(err_bad_request("Unknown service.").into());
    }
    let target = Target {
        service: form.service,
        tool: (!form.tool.is_empty()).then_some(form.tool),
    };
    let (location, body) = after::<error::RevokeApprovalWindowError>(
        &input.id,
        console.revoke_window(&input.id, &target, &approver.email),
    )?;
    Ok(output::RevokeApprovalWindowOutput { location, body })
}

fn window_binding(session: &str, service: &str, tool: &str) -> String {
    format!("session:{session}:window:{service}:{tool}")
}

async fn oauth_page(
    console: Arc<Console>,
    _input: input::ListOauthAppsInput,
    Extension(approver): Extension<Approver>,
) -> output::ListOauthAppsOutput {
    output::ListOauthAppsOutput {
        body: Blob::new(render_oauth(&console, &approver.email)),
    }
}

async fn connect_oauth(
    console: Arc<Console>,
    input: input::ConnectOauthAppInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::ConnectOauthAppOutput, error::ConnectOauthAppError> {
    if !valid_name(&input.id) {
        return Err(err_not_found("Unknown OAuth app.").into());
    }
    let form: CsrfForm = parse_form(&approver, &input.form)?;
    if !console.take_csrf(
        &form.csrf,
        &format!("oauth:{}:connect", input.id),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    let link = console
        .start_oauth_consent(&input.id, &approver.email)
        .map_err(fail::<error::ConnectOauthAppError>)?;
    Ok(output::ConnectOauthAppOutput {
        body: Blob::new(render_consent_link(&console, &input.id, &link)),
    })
}

async fn finish_oauth(
    console: Arc<Console>,
    input: input::FinishOauthConsentInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::FinishOauthConsentOutput, error::FinishOauthConsentError> {
    console
        .finish_oauth_consent(
            &input.name,
            &approver.email,
            input.iss.as_deref(),
            input.state.as_deref(),
            input.code.as_deref(),
            input.error.as_deref(),
        )
        .await
        .map_err(fail::<error::FinishOauthConsentError>)?;
    let (location, body) = redirect("/oauth");
    Ok(output::FinishOauthConsentOutput { location, body })
}

async fn disconnect_oauth(
    console: Arc<Console>,
    input: input::DisconnectOauthAppInput,
    Extension(approver): Extension<Approver>,
) -> Result<output::DisconnectOauthAppOutput, error::DisconnectOauthAppError> {
    if !valid_name(&input.id) {
        return Err(err_not_found("Unknown OAuth app.").into());
    }
    let form: CsrfForm = parse_form(&approver, &input.form)?;
    if !console.take_csrf(
        &form.csrf,
        &format!("oauth:{}:disconnect", input.id),
        &approver.email,
    ) {
        return Err(
            err_forbidden("This form has expired or was already used. Reload the page.").into(),
        );
    }
    console
        .disconnect_oauth(&input.id, &approver.email)
        .await
        .map_err(fail::<error::DisconnectOauthAppError>)?;
    let (location, body) = redirect("/oauth");
    Ok(output::DisconnectOauthAppOutput { location, body })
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

fn parse_minutes(raw: &str) -> Result<u32, String> {
    let message = format!("minutes must be 1 to {MAX_MINUTES}");
    let minutes: u32 = raw.trim().parse().map_err(|_| message.clone())?;
    if !(1..=MAX_MINUTES).contains(&minutes) {
        return Err(message);
    }
    Ok(minutes)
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

fn chosen_access(
    services: &[String],
    ssh_keys: &[String],
) -> Result<(String, Vec<String>, Vec<String>), String> {
    let mut vault = None;
    let mut names = Vec::new();
    for value in services {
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
    let mut keys = Vec::new();
    for value in ssh_keys {
        let Some((vault_name, key)) = value.split_once('/') else {
            return Err("unknown SSH key".into());
        };
        if !valid_name(vault_name) || !valid_name(key) {
            return Err("unknown SSH key".into());
        }
        match &vault {
            None => vault = Some(vault_name.to_string()),
            Some(have) if have != vault_name => {
                return Err("one session belongs to one vault".into());
            }
            Some(_) => {}
        }
        if !keys.iter().any(|name: &String| name == key) {
            keys.push(key.to_string());
        }
    }
    vault
        .map(|vault| (vault, names, keys))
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
<style>{STYLE}</style></head><body><p><a href=\"/\">Overview</a> · <a href=\"/sessions\">Agent sessions</a> · <a href=\"/always\">Always</a> · <a href=\"/machines\">Machines</a> · <a href=\"/oauth\">OAuth apps</a> · <a href=\"/activity\">Activity</a></p>{body}</body></html>",
        esc(title)
    )
}

fn csrf_input(console: &Console, binding: &str, email: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        esc(&console.issue_csrf(binding, email))
    )
}

/// Storage health is relevant to all operators, but never reveal the
/// approval ID outside the audience allowed to see its history entry.
fn render_cleanup_warning(body: &mut String, console: &Console, visible: &[ApprovalView]) {
    let Some((id, failure)) = super::lock(&console.inner).sessions.cleanup_warning.clone() else {
        return;
    };
    let _ = write!(
        body,
        "<p class=\"warn\" role=\"alert\"><strong>Session writes paused.</strong> A remembered grant took effect but cleanup failed (<code>{}</code>). Check storage and restart the console before changing sessions. Verify grants after restart.",
        failure.reason()
    );
    if visible.iter().any(|view| view.id == id) {
        let _ = write!(body, " Approval: <code>{}</code>.", esc(&id));
    }
    body.push_str("</p>");
}

fn render_index(console: &Console, email: &str) -> String {
    let proxy = if console.proxy_up() { "yes" } else { "no" };
    let mut body = format!(
        "<h1>boopie</h1><p>Proxy <code>{}</code> · listening: {proxy}</p>",
        esc(console.proxy_label())
    );
    let approvals = console.approvals_for(email);
    render_cleanup_warning(&mut body, console, &approvals);
    match console.switch_status() {
        Ok(s) if s.paused => {
            let _ = write!(
                body,
                "<section><h2>Kill switch</h2><p><strong>Releases paused</strong> · {} · revision {}</p><p>Only the operator socket can resume releases: <code>boopie admin kill-switch off</code>.</p></section>",
                s.scope(),
                s.revision
            );
        }
        status => {
            let (state, scope, revision, label) = match status {
                Ok(s) => (
                    "Releases enabled",
                    s.scope(),
                    s.revision,
                    "End all sessions, close windows and pause releases",
                ),
                Err(_) => (
                    "Pause incomplete",
                    "Protection unconfirmed. Isolate the broker and check storage before retrying",
                    super::lock(&console.inner).switch.revision,
                    "Retry pause",
                ),
            };
            let csrf = csrf_input(console, &format!("kill-switch:on:{revision}"), email);
            let _ = write!(
                body,
                r#"<section><h2>Kill switch</h2><p><strong>{state}</strong> · {scope} · revision {revision}</p><form method="post" action="/kill-switch">{csrf}<input type="hidden" name="revision" value="{revision}"><input type="hidden" name="action" value="on"><button class="warn" type="submit">{label}</button></form></section>"#
            );
        }
    }
    secret_changes::render(&mut body, console, email);
    let global = console.global_rules();
    if !global.is_empty() {
        body.push_str("<h2>Rules for every vault</h2>");
        rule_list(&mut body, &global);
    }
    body.push_str("<h2>Vaults</h2>");
    let vaults = console.vaults();
    if vaults.is_empty() {
        body.push_str("<p class=\"muted\">No vaults in the trust config.</p>");
    }
    for vault in &vaults {
        render_vault(&mut body, vault);
        if let Some(full) = console.config().vault(&vault.name)
            && !full.ssh_keys.is_empty()
        {
            body.push_str("<table><tr><th>SSH key</th><th>Fingerprint</th><th>Hosts and repos</th></tr>");
            for key in &full.ssh_keys {
                let mut extra = String::new();
                for host in &key.hosts {
                    let _ = write!(
                        extra,
                        "<div>{}: {}</div>",
                        esc(&host.name),
                        esc(host.permission.label())
                    );
                }
                for repo in &key.repos {
                    let _ = write!(
                        extra,
                        "<div>{}: {}</div>",
                        esc(&repo.repo),
                        esc(repo.permission.label())
                    );
                }
                let _ = write!(
                    body,
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                    esc(&key.name),
                    esc(&key.public.fingerprint()),
                    extra
                );
            }
            body.push_str("</table>");
        }
    }
    body.push_str("<h2>Waiting approvals</h2>");
    let waiting: Vec<_> = approvals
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
                "<li><a href=\"/approvals/{}\">{} {}</a> · {} · {}</li>",
                esc(&approval.id),
                esc(&approval.method),
                esc(&request_target(
                    &approval.host,
                    &approval.path,
                    &approval.query
                )),
                esc(&approval.session_label),
                esc(&approval.service)
            );
        }
        body.push_str("</ul>");
    }
    body.push_str("<h2>Approval windows</h2>");
    render_windows(&mut body, console, &console.windows(), email, true);
    body.push_str("<h2>SSH windows</h2>");
    render_ssh_windows(&mut body, console, &console.ssh_windows(), email, true);
    let _ = write!(
        body,
        "<p><a href=\"/session/new\">New agent session</a> · <a href=\"/always\">Always permissions</a></p>"
    );
    page("boopie", &body)
}

/// Open windows, each with a form that closes it.
fn render_windows(
    body: &mut String,
    console: &Console,
    windows: &[WindowView],
    email: &str,
    with_session: bool,
) {
    if windows.is_empty() {
        body.push_str("<p class=\"muted\">None open.</p>");
        return;
    }
    body.push_str(if with_session {
        "<table><tr><th>Session</th><th>Service</th><th>Tool</th><th>Until</th><th>By</th><th></th></tr>"
    } else {
        "<table><tr><th>Service</th><th>Tool</th><th>Until</th><th>By</th><th></th></tr>"
    });
    for window in windows {
        let tool = window.tool.clone().unwrap_or_default();
        body.push_str("<tr>");
        if with_session {
            let _ = write!(
                body,
                "<td><a href=\"/sessions/{}\">{}</a></td>",
                esc(&window.session_id),
                esc(&window.session_label)
            );
        }
        let _ = write!(
            body,
            "<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><form method=\"post\" action=\"/sessions/{}/windows/revoke\">{}<input type=\"hidden\" name=\"service\" value=\"{}\"><input type=\"hidden\" name=\"tool\" value=\"{}\"><button type=\"submit\">Revoke</button></form></td></tr>",
            esc(&window.service),
            esc(if tool.is_empty() {
                "(whole service)"
            } else {
                &tool
            }),
            esc(&rfc3339(window.until_unix)),
            esc(&window.by),
            esc(&window.session_id),
            csrf_input(
                console,
                &window_binding(&window.session_id, &window.service, &tool),
                email
            ),
            esc(&window.service),
            esc(&tool)
        );
    }
    body.push_str("</table>");
}

fn render_ssh_windows(
    body: &mut String,
    console: &Console,
    windows: &[SshWindowView],
    email: &str,
    with_session: bool,
) {
    if windows.is_empty() {
        body.push_str("<p class=\"muted\">None open.</p>");
        return;
    }
    body.push_str(if with_session {
        "<table><tr><th>Session</th><th>Key</th><th>Target</th><th>Until</th><th>By</th><th></th></tr>"
    } else {
        "<table><tr><th>Key</th><th>Target</th><th>Until</th><th>By</th><th></th></tr>"
    });
    for window in windows {
        body.push_str("<tr>");
        if with_session {
            let _ = write!(
                body,
                "<td><a href=\"/sessions/{}\">{}</a></td>",
                esc(&window.session_id),
                esc(&window.session_label)
            );
        }
        let _ = write!(
            body,
            "<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><form method=\"post\" action=\"/sessions/{}/ssh-windows/revoke\">{}<input type=\"hidden\" name=\"key\" value=\"{}\"><input type=\"hidden\" name=\"target\" value=\"{}\"><button type=\"submit\">Revoke</button></form></td></tr>",
            esc(&window.key),
            esc(&window.target),
            esc(&rfc3339(window.until_unix)),
            esc(&window.by),
            esc(&window.session_id),
            csrf_input(
                console,
                &format!(
                    "session:{}:ssh-window:{}:{}",
                    window.session_id, window.key, window.target
                ),
                email
            ),
            esc(&window.key),
            esc(&window.target)
        );
    }
    body.push_str("</table>");
}

fn render_always(console: &Console, email: &str) -> String {
    let mut body = String::from(
        "<h1>Always permissions</h1><p>Standing <code>always</code> from the trust config and from session grants. Revoking one makes the next matching call or signature ask again. The revoke survives a restart and a reload.</p>",
    );
    let listed = console.always_listed();
    if listed.is_empty() {
        body.push_str("<p class=\"muted\">None in effect.</p>");
        return page("Always permissions", &body);
    }
    body.push_str("<table><tr><th>Vault</th><th>Kind</th><th>Name</th><th>Target</th><th>Source</th><th></th></tr>");
    for item in &listed {
        always_row(&mut body, console, item, email);
    }
    body.push_str("</table>");
    page("Always permissions", &body)
}

fn always_row(body: &mut String, console: &Console, item: &AlwaysView, email: &str) {
    let session = item.session_id.clone().unwrap_or_default();
    let binding = format!(
        "always:{}:{}:{}:{}:{}",
        item.vault, item.kind, item.name, item.target, session
    );
    let _ = write!(
        body,
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><form method=\"post\" action=\"/always/revoke\">{}<input type=\"hidden\" name=\"vault\" value=\"{}\"><input type=\"hidden\" name=\"kind\" value=\"{}\"><input type=\"hidden\" name=\"name\" value=\"{}\"><input type=\"hidden\" name=\"target\" value=\"{}\"><input type=\"hidden\" name=\"session\" value=\"{}\"><button type=\"submit\">Revoke</button></form></td></tr>",
        esc(&item.vault),
        esc(&item.kind),
        esc(&item.name),
        esc(if item.target.is_empty() {
            "(whole)"
        } else {
            &item.target
        }),
        esc(&item.source),
        csrf_input(console, &binding, email),
        esc(&item.vault),
        esc(&item.kind),
        esc(&item.name),
        esc(&item.target),
        esc(&session)
    );
}

fn rule_list(body: &mut String, rules: &[String]) {
    body.push_str("<ul>");
    for rule in rules {
        let _ = write!(body, "<li>{}</li>", esc(rule));
    }
    body.push_str("</ul>");
}

fn render_vault(body: &mut String, vault: &VaultView) {
    let _ = write!(body, "<h3>{}</h3>", esc(&vault.name));
    if !vault.rules.is_empty() {
        body.push_str("<p>Rules for every service in this vault:</p>");
        rule_list(body, &vault.rules);
    }
    if vault.services.is_empty() {
        body.push_str("<p class=\"muted\">No services.</p>");
    } else {
        body.push_str("<table><tr><th>Service</th><th>Upstream</th><th>Permission</th><th>Tools and rules</th></tr>");
        for service in &vault.services {
            render_service_row(body, service);
        }
        body.push_str("</table>");
    }
}

fn render_service_row(body: &mut String, service: &ServiceView) {
    let mut extra = String::new();
    if service.step_up {
        extra.push_str("<strong>Passkey required</strong> ");
    }
    if service.two_person {
        extra.push_str("<strong>Two different approvers required</strong>");
    }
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
    if console
        .config()
        .vaults
        .iter()
        .any(|v| v.session_spend.is_some())
    {
        body.push_str(r#"<fieldset><legend>Lower session spend caps (optional)</legend><p>Leave blank to use the vault limits.</p><label>Tokens <input name="tokens" type="number" min="1"></label><label>Cost (millionths) <input name="cost_micros" type="number" min="1"></label></fieldset>"#);
    }
    service_picker(&mut body, console);
    ssh_key_picker(&mut body, console, None);
    body.push_str("<button type=\"submit\">Create session</button></form>");
    // Keep the manual form first for clients that select by action alone.
    session_templates::render(&mut body, console, email);
    page("New agent session", &body)
}

fn service_picker(body: &mut String, console: &Console) {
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
    body.push_str("</fieldset>");
}

fn ssh_key_picker(body: &mut String, console: &Console, selected: Option<&SessionView>) {
    let vaults = console.config();
    if vaults.vaults.iter().all(|vault| vault.ssh_keys.is_empty()) {
        return;
    }
    body.push_str("<fieldset><legend>SSH keys</legend><p class=\"muted\">A session may list keys from the same vault as its services. Machine and process-bound sessions cannot use SSH keys.</p>");
    for vault in &vaults.vaults {
        if selected.is_some_and(|view| view.vault != vault.name) {
            continue;
        }
        if vault.ssh_keys.is_empty() {
            continue;
        }
        let _ = write!(body, "<p><strong>{}</strong></p>", esc(&vault.name));
        for key in &vault.ssh_keys {
            let checked = if selected
                .is_some_and(|view| view.ssh_keys.iter().any(|name| name == &key.name))
            {
                " checked"
            } else {
                ""
            };
            let value = if selected.is_some() {
                key.name.clone()
            } else {
                format!("{}/{}", vault.name, key.name)
            };
            let _ = write!(
                body,
                "<label><input type=\"checkbox\" name=\"ssh_key\" value=\"{}\"{checked}> {} <span class=\"muted\">({})</span></label>",
                esc(&value),
                esc(&key.name),
                esc(&key.public.fingerprint())
            );
        }
    }
    body.push_str("</fieldset>");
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
    let _ = write!(
        body,
        "<p><a href=\"/activity?session={}\">Session activity</a></p>",
        esc(&view.id)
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
    body.push_str("<button type=\"submit\">Save services</button></form>");

    body.push_str("<h2>SSH keys</h2><form method=\"post\" action=\"");
    let _ = write!(body, "/sessions/{}/ssh-keys\">", esc(&view.id));
    body.push_str(&csrf_input(
        console,
        &format!("session:{}:ssh-keys", view.id),
        email,
    ));
    ssh_key_picker(&mut body, console, Some(view));
    body.push_str("<button type=\"submit\">Save SSH keys</button></form>");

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
            esc(&format!(
                "{who}: {}{}",
                grant.permission.label(),
                if grant.stale {
                    " (stale: limits every call to this service until revoked or set again)"
                } else {
                    ""
                }
            ))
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

    body.push_str("<h2>Approval windows</h2><p class=\"muted\">While a window is open, calls to that service and tool that need approval are sent without asking. Block, never, rate limits and approval rules still apply. Windows end at a restart.</p>");
    let windows: Vec<WindowView> = console
        .windows()
        .into_iter()
        .filter(|window| window.session_id == view.id)
        .collect();
    render_windows(&mut body, console, &windows, email, false);
    body.push_str("<h2>SSH windows</h2><p class=\"muted\">A window covers one key and one target: a host key and login user, or a repository. Windows end at a restart.</p>");
    let ssh_windows: Vec<SshWindowView> = console
        .ssh_windows()
        .into_iter()
        .filter(|window| window.session_id == view.id)
        .collect();
    render_ssh_windows(&mut body, console, &ssh_windows, email, false);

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

fn render_oauth(console: &Console, email: &str) -> String {
    let mut body = String::from("<h1>OAuth apps</h1>");
    body.push_str("<p class=\"muted\">Consent once here. boopie keeps the refresh token, mints access tokens when a service call needs one, and never shows either.</p>");
    let apps = console.oauth_apps();
    if apps.is_empty() {
        body.push_str("<p class=\"muted\">No OAuth apps in the trust config.</p>");
    }
    for app in &apps {
        render_oauth_app(&mut body, console, app, email);
    }
    page("OAuth apps", &body)
}

fn render_oauth_app(body: &mut String, console: &Console, app: &OAuthAppView, email: &str) {
    let used_by = if app.used_by.is_empty() {
        "no service".to_string()
    } else {
        app.used_by.join(", ")
    };
    let scopes = if app.scopes.is_empty() {
        "none".to_string()
    } else {
        app.scopes.join(" ")
    };
    let _ = write!(
        body,
        "<h2>{}</h2><p>Provider <code>{}</code> · scopes <code>{}</code> · used by {}</p>",
        esc(&app.name),
        esc(&app.provider),
        esc(&scopes),
        esc(&used_by)
    );
    let _ = write!(
        body,
        "<p>Register this redirect URI: <code>{}</code></p>",
        esc(&console.oauth_redirect_uri(&app.name))
    );
    let connect_label = match &app.connection {
        Some(connection) => {
            let refreshed = connection
                .refreshed_unix
                .map_or_else(|| "not yet".to_string(), rfc3339);
            let _ = write!(
                body,
                "<p class=\"ok\">Connected by {} on {}. Last refresh: {}. Granted scopes: <code>{}</code>.</p>",
                esc(&connection.by),
                esc(&rfc3339(connection.since_unix)),
                esc(&refreshed),
                esc(&connection.scope)
            );
            if connection.unsaved {
                body.push_str("<p class=\"warn\">Refresh token not saved. Check state storage before restarting. boopie will retry automatically.</p>");
            }
            if connection.extra_scopes {
                body.push_str("<p class=\"warn\">The provider granted additional scopes. Check permissions at the provider.</p>");
            }
            if let Some(expires) = connection.access_expires_unix {
                let _ = write!(
                    body,
                    "<p class=\"muted\">The access token in memory expires {}.</p>",
                    esc(&rfc3339(expires))
                );
            }
            "Connect again"
        }
        None => {
            if let Some(lost) = app.lost_unix {
                let _ = write!(
                    body,
                    "<p class=\"warn\">The provider refused the refresh token on {}. Connect again.</p>",
                    esc(&rfc3339(lost))
                );
            } else {
                body.push_str("<p class=\"muted\">Not connected.</p>");
            }
            "Connect"
        }
    };
    let _ = write!(
        body,
        "<form method=\"post\" action=\"/oauth/{}/connect\">{}<button type=\"submit\">{connect_label}</button></form>",
        esc(&app.name),
        csrf_input(console, &format!("oauth:{}:connect", app.name), email)
    );
    if app.connection.is_some() {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"/oauth/{}/disconnect\">{}<button type=\"submit\">Disconnect</button></form>\
<p class=\"muted\">Disconnect forgets the refresh token here and requests revocation if configured. Verify revocation at the provider.</p>",
            esc(&app.name),
            csrf_input(console, &format!("oauth:{}:disconnect", app.name), email)
        );
    }
}

fn render_consent_link(console: &Console, name: &str, link: &str) -> String {
    let provider = console
        .oauth_apps()
        .into_iter()
        .find(|app| app.name == name)
        .map(|app| app.provider)
        .unwrap_or_default();
    let mut body = String::new();
    let _ = write!(
        body,
        "<h1>Connect {}</h1><p>Give consent at <code>{}</code>. The provider then sends you back here. This link works once, for 10 minutes, and only for you.</p>\
<p><a href=\"{}\">Continue to {}</a></p><p><a href=\"/oauth\">Back to OAuth apps</a></p>",
        esc(name),
        esc(&provider),
        esc(link),
        esc(&provider)
    );
    page("Connect", &body)
}

fn request_target(host: &str, path: &str, query: &str) -> String {
    if query.is_empty() {
        format!("{host}{path}")
    } else {
        format!("{host}{path}?{query}")
    }
}

fn passkey_form(console: &Console, id: &str, email: &str, action: &str) -> Option<String> {
    let csrf = console.issue_csrf(&format!("approval:{id}"), email);
    let mut inner = super::lock(&console.inner);
    console.check_live(&mut inner, id, email).ok()?;
    let pending = inner.pending.get_mut(id)?;
    let lifetime = pending
        .deadline
        .saturating_duration_since(std::time::Instant::now());
    pending
        .step_up
        .as_mut()?
        .form(console.passkeys.as_ref(), email, &csrf, action, lifetime)
}

fn render_approval(console: &Console, view: &ApprovalView, email: &str) -> String {
    let mut body = String::new();
    render_cleanup_warning(&mut body, console, std::slice::from_ref(view));
    let via = match &view.tool {
        Some(tool) => format!("{} (tool {tool})", view.service),
        None => view.service.clone(),
    };
    if let Some(minutes) = view.requested_minutes {
        let breadth = if view.tool.is_some() {
            "this tool only"
        } else {
            "the whole service"
        };
        let _ = write!(
            body,
            "<h1>Approval window</h1><p>Session <a href=\"/sessions/{}\">{} ({})</a> requested up to {minutes} minutes for <strong>{}</strong> ({breadth}).</p>\
            <p>No call is waiting. All holders of this session can make repeated matching calls without a permission prompt until the window or session ends. Rules and limits still apply.</p>",
            esc(&view.session_id),
            esc(&view.session_label),
            esc(&view.session_id),
            esc(&via)
        );
        if view.state == ApprovalState::Waiting {
            let csrf = csrf_input(console, &format!("approval:{}", view.id), email);
            let id = esc(&view.id);
            let _ = write!(
                body,
                "<p>Requester reason (untrusted): <bdi>{}</bdi></p><p>About {}s left to decide.</p>\
                <form method=\"post\" action=\"/approvals/{id}/approve\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"requested\"><button type=\"submit\">Approve for up to {minutes} minutes</button></form>\
                <form method=\"post\" action=\"/approvals/{id}/deny\">{csrf}<button type=\"submit\">Deny</button></form>",
                esc(view.preview.as_deref().unwrap_or_default()),
                view.secs_left
            );
        } else {
            let _ = write!(
                body,
                "<p>Decision: {:?}. Check current windows on the session page.</p>",
                view.state
            );
        }
        return page("Approval window", &body);
    }
    let _ = write!(
        body,
        "<h1>Approval</h1><p>{} wants <code>{} {}</code> via {}.</p>\
<p>Body {} bytes, SHA-256 <code>{}</code>.</p>\
<p><a href=\"/sessions/{}\">Session</a></p>",
        esc(&view.session_label),
        esc(&view.method),
        esc(&request_target(&view.host, &view.path, &view.query)),
        esc(&via),
        view.body_len,
        esc(&view.body_sha256),
        esc(&view.session_id)
    );
    if view.method == "GIT" {
        body.push_str("<p class=\"muted\">The repository name is the requester's claim. A commit does not name its repository.</p>");
    }
    match view.state {
        ApprovalState::Waiting => {
            if let Some(preview) = &view.preview {
                let _ = write!(
                    body,
                    "<p>Request preview (untrusted)</p><p><code>{}</code></p>",
                    esc(preview)
                );
            }
            let _ = write!(
                body,
                "<p>About {}s left. If nobody answers, the request is not sent.</p>",
                view.secs_left
            );
            if let Some(votes) = view.quorum_votes {
                let _ = write!(
                    body,
                    "<p>{votes} of 2 approvals. Two different approvers are required.</p>"
                );
            }
            let csrf = csrf_input(console, &format!("approval:{}", view.id), email);
            let action = format!("/approvals/{}/approve", esc(&view.id));
            if view.step_up {
                let form = passkey_form(console, &view.id, email, &action);
                body.push_str(form.as_deref().unwrap_or(crate::passkey::UNAVAILABLE));
            } else {
                let _ = write!(
                    body,
                    "<form method=\"post\" action=\"{action}\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"once\"><button type=\"submit\">Approve once</button></form>"
                );
            }
            if view.standing && matches!(view.method.as_str(), "SSH" | "GIT") {
                let _ = write!(
                    body,
                    "<form method=\"post\" action=\"{action}\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"window\"><label>Approve this and later matching signatures for <input name=\"minutes\" value=\"15\" size=\"3\" inputmode=\"numeric\" required> minutes (1 to {MAX_MINUTES})</label><button type=\"submit\">Approve for N minutes</button></form>"
                );
            } else if view.standing {
                let _ = write!(
                    body,
                    "<form method=\"post\" action=\"{action}\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"window\"><label>Approve this and the same calls to {} for <input name=\"minutes\" value=\"15\" size=\"3\" inputmode=\"numeric\" required> minutes (1 to {MAX_MINUTES})</label><button type=\"submit\">Approve for N minutes</button></form>\
<form method=\"post\" action=\"{action}\">{csrf}<input type=\"hidden\" name=\"mode\" value=\"remember\"><button type=\"submit\">Approve and remember</button> <span class=\"muted\">Adds a session grant of always for {}.</span></form>",
                    esc(&via),
                    esc(&via)
                );
            } else if view.quorum_votes.is_none() && !view.step_up {
                body.push_str("<p class=\"muted\">This call can only be approved once: an approval rule holds it, or it does not map to one tool.</p>");
            }
            let _ = write!(
                body,
                "<form method=\"post\" action=\"/approvals/{}/deny\">{csrf}<button type=\"submit\">Deny</button></form>",
                esc(&view.id)
            );
        }
        ApprovalState::Approved => {
            let how = match view.mode {
                Some(ApproveMode::Window { minutes }) => {
                    format!(" for this call and {minutes} minutes")
                }
                Some(ApproveMode::Remember) => " and remembered as a session grant".to_string(),
                _ => String::new(),
            };
            let _ = write!(
                body,
                "<p class=\"ok\">Approved by {}{}.</p>",
                esc(&view.by),
                esc(&how)
            );
        }
        ApprovalState::Denied => {
            let _ = write!(body, "<p class=\"warn\">Denied by {}.</p>", esc(&view.by));
        }
        ApprovalState::Cancelled => {
            return page(
                "Approval",
                "<h1>Approval cancelled</h1><p>The request was not sent.</p>",
            );
        }
        ApprovalState::TimedOut => {
            body.push_str("<p class=\"warn\">Timed out. The request was not sent.</p>");
        }
    }
    page("Approval", &body)
}

#[cfg(test)]
mod tests {
    mod activity;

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
        let body = text(health).await;
        assert!(body.contains("proxy:") && body.contains("audit writable: yes"));
        fix.console.audit.fail_next_append(0);
        for expected in ["no", "yes"] {
            fix.console.audit("request", serde_json::json!({}));
            let health = send(&fix.console, get("/healthz", None)).await;
            assert!(
                text(health)
                    .await
                    .contains(&format!("audit writable: {expected}"))
            );
        }
        for email in [None, Some("first@example.com,second@example.com")] {
            let page = send(&fix.console, get("/", email)).await;
            assert_eq!(page.status(), StatusCode::FORBIDDEN);
            assert!(!text(page).await.contains("@example.com"));
        }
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
    async fn session_spend_form_can_only_reduce_a_configured_limit() {
        let fix = fixture(
            r#"{"vaults":[{"name":"agents","session_spend":{"tokens":10},"services":[{"name":"api","host":"example.com","scheme":"https","spend":{},"credential":{"header":"authorization","value_file":"up.token"},"permission":"always"}]}]}"#,
        );
        for (fields, expected) in [
            ("tokens=11", 400),
            ("tokens=0", 400),
            ("cost_micros=1", 400),
            ("tokens=4", 303),
        ] {
            let html = text(send(&fix.console, get("/session/new", Some(EMAIL))).await).await;
            assert!(html.contains("name=\"tokens\""));
            let csrf = csrf_for(&html, "/sessions");
            let body = format!("csrf={csrf}&label=agent&hours=1&service=agents/api&{fields}");
            let created = send(&fix.console, post("/sessions", true, true, &body)).await;
            assert_eq!(created.status(), expected);
        }
        let stored: serde_json::Value = serde_json::from_slice(
            &std::fs::read(fix.state.join("sessions.json")).expect("sessions"),
        )
        .expect("session state");
        assert_eq!(stored["sessions"][0]["spend"]["limits"]["tokens"], 4);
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
}
