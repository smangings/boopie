//! Management console: vaults, agent sessions, and the injecting proxy.
//!
//! The admin page is the same shape of gate as the approval broker (unix
//! socket, `X-Approver-Email`, exact `Origin`, single-use CSRF). The proxy
//! is separate. It never forwards to a host that is not a service in the
//! session's vault, and it reads the credential (a file, a secret from the
//! secret store, or an access token minted from an OAuth app's refresh
//! token) only after the policy says to send the request.

mod admin;
mod agent_routes;
mod config;
mod oauth;
mod placement;
mod policy;
mod proxy;
mod sessions;

pub use admin::router;
pub use config::TrustConfig;
pub use oauth::{ConnectionView, OAuthAppView};
pub use proxy::serve as serve_proxy;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::agent_api::Decision;
use crate::audit::AuditFile;
use crate::bws::SecretSource;
use crate::config::check_origin;
use crate::push::{Notifier, Priority, Push};
use crate::util::{ct_eq, random_hex, unix_now};

use config::{Action, Credential, Permission, Source};
use policy::{Injection, RateDeny, Verdict};
use sessions::{Grant, Session, SessionStore};

const MAX_PENDING: usize = 16;
const MAX_PENDING_PER_SESSION: usize = 4;

/// A change the admin page can show, or a failure to save it.
#[derive(Debug)]
pub enum OpError {
    Invalid(String),
    Failed(String),
}

impl OpError {
    fn invalid(msg: impl Into<String>) -> Self {
        Self::Invalid(msg.into())
    }

    fn failed(msg: impl Into<String>) -> Self {
        Self::Failed(msg.into())
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(m) | Self::Failed(m) => m,
        }
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, Self::Invalid(_))
    }
}

pub struct OpenOpts {
    pub origin: String,
    pub approval_wait: Duration,
    pub proxy_label: String,
    pub notifier: Option<std::sync::Arc<dyn Notifier>>,
    /// Required when a service names a `secret`. Fetched on each request.
    pub secret_store: Option<std::sync::Arc<dyn SecretSource>>,
}

impl OpenOpts {
    pub fn new(origin: impl Into<String>, proxy_label: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            approval_wait: Duration::from_secs(180),
            proxy_label: proxy_label.into(),
            notifier: None,
            secret_store: None,
        }
    }
}

struct CsrfEntry {
    binding: String,
    email: String,
    issued: Instant,
}

struct Reveal {
    token: Zeroizing<String>,
    email: String,
    issued: Instant,
}

struct Pending {
    id: String,
    session_id: String,
    session_label: String,
    service: String,
    method: String,
    host: String,
    path: String,
    query: String,
    body_len: usize,
    body_sha256: String,
    deadline: Instant,
    tx: oneshot::Sender<bool>,
}

struct Decided {
    id: String,
    session_id: String,
    session_label: String,
    service: String,
    method: String,
    host: String,
    path: String,
    query: String,
    body_len: usize,
    body_sha256: String,
    outcome: &'static str,
    by: String,
}

struct Inner {
    sessions: SessionStore,
    csrf: HashMap<String, CsrfEntry>,
    reveals: HashMap<String, Reveal>,
    pending: HashMap<String, Pending>,
    history: Vec<Decided>,
    rates: policy::Rates,
    deny_log: HashMap<String, u64>,
}

fn lock<T>(inner: &Mutex<T>) -> MutexGuard<'_, T> {
    inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub struct Console {
    inner: Mutex<Inner>,
    config: TrustConfig,
    creds: PathBuf,
    origin: String,
    approval_wait: Duration,
    proxy_label: String,
    http: reqwest::Client,
    audit: AuditFile,
    notifier: Option<std::sync::Arc<dyn Notifier>>,
    secret_store: Option<std::sync::Arc<dyn SecretSource>>,
    oauth: oauth::OAuthState,
    _state_lock: std::os::fd::OwnedFd,
    proxy_up: AtomicBool,
}

pub struct SessionView {
    pub id: String,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub services: Vec<String>,
    pub grants: Vec<Grant>,
    pub ends_unix: u64,
    pub open: bool,
    pub stopped: bool,
}

pub struct ToolView {
    pub name: String,
    pub permission: Permission,
}

pub struct ServiceView {
    pub name: String,
    pub host: String,
    pub scheme: String,
    pub permission: Permission,
    pub tools: Vec<ToolView>,
    pub rules: Vec<String>,
}

pub struct VaultView {
    pub name: String,
    pub services: Vec<ServiceView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    Waiting,
    Approved,
    Denied,
    TimedOut,
}

pub struct ApprovalView {
    pub id: String,
    pub session_id: String,
    pub session_label: String,
    pub service: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub body_len: usize,
    pub body_sha256: String,
    pub state: ApprovalState,
    pub by: String,
    pub secs_left: u64,
}

pub(crate) struct Stop {
    pub status: u16,
    pub message: String,
    pub retry_after: Option<u64>,
    pub decision: Decision,
}

pub(crate) struct ForwardNow {
    pub injection: Injection,
    pub session_id: String,
}

pub(crate) struct HoldNow {
    pub approval_id: String,
    pub rx: oneshot::Receiver<bool>,
    pub session_id: String,
}

pub(crate) enum Start {
    Forward(ForwardNow),
    Hold(HoldNow),
    Stop(Stop),
}

impl Console {
    pub fn open(
        config: TrustConfig,
        state: &Path,
        creds: &Path,
        opts: OpenOpts,
    ) -> Result<std::sync::Arc<Self>, String> {
        check_origin(&opts.origin).map_err(|e| format!("BOOPIE_ORIGIN: {e}"))?;
        let state_error = |e: String| format!("STATE_DIRECTORY: {e}");
        let state_dir = crate::safe_file::open_dir(state).map_err(state_error)?;
        crate::safe_file::require_private_dir(&state_dir).map_err(state_error)?;
        let state_lock = lock_console(&state_dir).map_err(state_error)?;
        for vault in &config.vaults {
            for service in &vault.services {
                match &service.credential.source {
                    Source::File(name) => {
                        let _ = read_credential(creds, name)?;
                    }
                    Source::SecretStore(_) if opts.secret_store.is_none() => {
                        return Err(format!(
                            "{}/{}: the credential names a secret, and no secret store is configured",
                            vault.name, service.name
                        ));
                    }
                    Source::SecretStore(_) | Source::OAuth(_) => {}
                }
            }
        }
        for app in &config.oauth_apps {
            match &app.client_secret {
                Some(Source::File(name)) => {
                    let _ = read_credential(creds, name)?;
                }
                Some(Source::SecretStore(_)) if opts.secret_store.is_none() => {
                    return Err(format!(
                        "OAuth app {}: the client secret names a secret, and no secret store is configured",
                        app.name
                    ));
                }
                _ => {}
            }
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|_| "cannot build the HTTP client".to_string())?;
        let sessions = SessionStore::load(state, &config)?;
        let audit = AuditFile::open(state)?;
        let (oauth, dropped) = oauth::OAuthState::load(state_dir, creds, &config)?;
        let console = Self {
            inner: Mutex::new(Inner {
                sessions,
                csrf: HashMap::new(),
                reveals: HashMap::new(),
                pending: HashMap::new(),
                history: Vec::new(),
                rates: policy::Rates::default(),
                deny_log: HashMap::new(),
            }),
            config,
            creds: creds.to_path_buf(),
            origin: opts.origin,
            approval_wait: opts.approval_wait,
            proxy_label: opts.proxy_label,
            http,
            audit,
            _state_lock: state_lock,
            notifier: opts.notifier,
            secret_store: opts.secret_store,
            oauth,
            proxy_up: AtomicBool::new(false),
        };
        console.audit(
            "start",
            json!({"origin": console.origin, "proxy": console.proxy_label}),
        );
        for dropped in dropped {
            console.audit(
                "oauth_disconnect",
                json!({"app": dropped.app, "by": "", "reason": dropped.reason, "had_token": true}),
            );
            console.notify_oauth(format!(
                "Dropped {} (connected by {}): {}.",
                dropped.app, dropped.by, dropped.reason
            ));
        }
        Ok(std::sync::Arc::new(console))
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn proxy_label(&self) -> &str {
        &self.proxy_label
    }

    pub fn proxy_up(&self) -> bool {
        self.proxy_up.load(Ordering::Relaxed)
    }

    pub(crate) fn set_proxy_up(&self, up: bool) {
        self.proxy_up.store(up, Ordering::Relaxed);
    }

    pub(crate) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn approval_wait(&self) -> Duration {
        self.approval_wait
    }

    pub fn vaults(&self) -> Vec<VaultView> {
        self.config.vaults.iter().map(vault_view).collect()
    }

    pub fn sessions(&self) -> (Vec<SessionView>, Vec<SessionView>) {
        let now = unix_now();
        let inner = lock(&self.inner);
        let mut open = Vec::new();
        let mut closed = Vec::new();
        for session in inner.sessions.list() {
            let view = session_view(session, now);
            if view.open {
                open.push(view);
            } else {
                closed.push(view);
            }
        }
        open.sort_by_key(|view| std::cmp::Reverse(view.ends_unix));
        closed.sort_by_key(|view| std::cmp::Reverse(view.ends_unix));
        (open, closed)
    }

    pub fn session(&self, id: &str) -> Option<SessionView> {
        let now = unix_now();
        lock(&self.inner)
            .sessions
            .get(id)
            .map(|s| session_view(s, now))
    }

    pub fn approvals(&self) -> Vec<ApprovalView> {
        let inner = lock(&self.inner);
        let mut views: Vec<ApprovalView> = inner.pending.values().map(pending_view).collect();
        for item in &inner.history {
            views.push(decided_view(item));
        }
        views.sort_by(|a, b| a.id.cmp(&b.id));
        views
    }

    pub fn approval(&self, id: &str) -> Option<ApprovalView> {
        self.approvals().into_iter().find(|a| a.id == id)
    }

    pub fn issue_csrf(&self, binding: &str, email: &str) -> String {
        let token = random_hex(24);
        let mut inner = lock(&self.inner);
        if inner.csrf.len() >= 2000 {
            let ttl = Duration::from_secs(30 * 60);
            inner.csrf.retain(|_, entry| entry.issued.elapsed() < ttl);
            if inner.csrf.len() >= 2000 {
                let mut order: Vec<(Instant, String)> = inner
                    .csrf
                    .iter()
                    .map(|(token, entry)| (entry.issued, token.clone()))
                    .collect();
                order.sort_by_key(|(issued, _)| *issued);
                let excess = inner.csrf.len().saturating_sub(1500);
                for (_, token) in order.into_iter().take(excess) {
                    inner.csrf.remove(&token);
                }
            }
        }
        inner.csrf.insert(
            token.clone(),
            CsrfEntry {
                binding: binding.to_string(),
                email: email.to_string(),
                issued: Instant::now(),
            },
        );
        token
    }

    pub fn take_csrf(&self, token: &str, binding: &str, email: &str) -> bool {
        let Some(entry) = lock(&self.inner).csrf.remove(token) else {
            return false;
        };
        ct_eq(entry.binding.as_bytes(), binding.as_bytes())
            && ct_eq(entry.email.as_bytes(), email.as_bytes())
            && entry.issued.elapsed() < Duration::from_secs(30 * 60)
    }

    pub fn create_session(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
    ) -> Result<String, OpError> {
        if label.is_empty() || label.chars().count() > 81 {
            return Err(OpError::invalid("the label must be 1 to 80 characters"));
        }
        let (session, token) =
            sessions::new_session(&self.config, label, by, vault, services, hours, unix_now())
                .map_err(OpError::invalid)?;
        let id = session.id.clone();
        let audit = json!({
            "id": id,
            "label": label,
            "by": by,
            "vault": vault,
            "services": services,
            "ends_unix": session.ends_unix,
        });
        {
            let mut inner = lock(&self.inner);
            inner.sessions.insert(session).map_err(OpError::failed)?;
            inner.reveals.insert(
                id.clone(),
                Reveal {
                    token: Zeroizing::new(token),
                    email: by.to_string(),
                    issued: Instant::now(),
                },
            );
        }
        self.audit("session_create", audit);
        Ok(id)
    }

    /// The session token, once, for the approver who created it.
    pub fn take_reveal(&self, id: &str, email: &str) -> Option<String> {
        let mut inner = lock(&self.inner);
        let reveal = inner.reveals.remove(id)?;
        if !ct_eq(reveal.email.as_bytes(), email.as_bytes())
            || reveal.issued.elapsed() >= Duration::from_secs(5 * 60)
        {
            return None;
        }
        Some(reveal.token.to_string())
    }

    pub fn grant(
        &self,
        id: &str,
        by: &str,
        service: &str,
        tool: Option<String>,
        permission: Permission,
    ) -> Result<(), OpError> {
        let grant = Grant {
            service: service.to_string(),
            tool: tool.clone(),
            permission,
        };
        let tool_name = tool.clone();
        lock(&self.inner)
            .sessions
            .update(id, |session| {
                sessions::apply_grant(&self.config, session, grant)
            })
            .map_err(OpError::invalid)?;
        self.audit(
            "grant",
            json!({
                "id": id,
                "by": by,
                "service": service,
                "tool": tool_name,
                "permission": permission_name(permission),
            }),
        );
        Ok(())
    }

    pub fn revoke_grant(
        &self,
        id: &str,
        by: &str,
        service: &str,
        tool: Option<&str>,
    ) -> Result<(), OpError> {
        let owned = tool.map(str::to_string);
        lock(&self.inner)
            .sessions
            .update(id, |session| sessions::revoke_grant(session, service, tool))
            .map_err(OpError::invalid)?;
        self.audit(
            "grant_revoke",
            json!({"id": id, "by": by, "service": service, "tool": owned}),
        );
        Ok(())
    }

    pub fn set_services(&self, id: &str, by: &str, services: &[String]) -> Result<(), OpError> {
        lock(&self.inner)
            .sessions
            .update(id, |session| {
                sessions::set_services(&self.config, session, services)
            })
            .map_err(OpError::invalid)?;
        self.audit(
            "session_services",
            json!({"id": id, "by": by, "services": services}),
        );
        Ok(())
    }

    pub fn set_hours(&self, id: &str, by: &str, hours: u64) -> Result<(), OpError> {
        let now = unix_now();
        lock(&self.inner)
            .sessions
            .update(id, |session| sessions::set_hours(session, hours, now))
            .map_err(OpError::invalid)?;
        self.audit(
            "session_expiry",
            json!({"id": id, "by": by, "hours": hours}),
        );
        Ok(())
    }

    pub fn stop_session(&self, id: &str, by: &str) -> Result<(), OpError> {
        let now = unix_now();
        lock(&self.inner)
            .sessions
            .update(id, |session| sessions::stop(session, now))
            .map_err(OpError::invalid)?;
        self.audit("session_end", json!({"id": id, "by": by}));
        Ok(())
    }

    pub fn decide_approval(&self, id: &str, by: &str, allow: bool) -> Result<(), OpError> {
        let decided = {
            let mut inner = lock(&self.inner);
            let Some(pending) = inner.pending.remove(id) else {
                return Err(OpError::invalid("unknown approval"));
            };
            if pending.deadline <= Instant::now() {
                record(&mut inner, &pending, "timed out", by);
                return Err(OpError::invalid("approval expired"));
            }
            let outcome = if allow { "approved" } else { "denied" };
            record(&mut inner, &pending, outcome, by);
            let _ = pending.tx.send(allow);
            (
                pending.session_id,
                pending.service,
                pending.method,
                pending.host,
                pending.path,
            )
        };
        self.audit(
            if allow { "approve" } else { "deny" },
            json!({
                "id": id,
                "by": by,
                "session": decided.0,
                "service": decided.1,
                "method": decided.2,
                "host": decided.3,
                "path": decided.4,
            }),
        );
        Ok(())
    }

    pub(crate) fn note_timeout(&self, id: &str) {
        let fields = {
            let mut inner = lock(&self.inner);
            let Some(pending) = inner.pending.remove(id) else {
                return;
            };
            let fields = json!({
                "id": id,
                "session": pending.session_id,
                "service": pending.service,
                "method": pending.method,
                "host": pending.host,
                "path": pending.path,
            });
            record(&mut inner, &pending, "timed out", "");
            fields
        };
        self.audit("approval_timeout", fields);
    }

    pub(crate) fn start_request(
        &self,
        token: &str,
        method: &str,
        host: &str,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> Start {
        let now = unix_now();
        let mut inner = lock(&self.inner);
        let Some(session) = inner.sessions.find_token(token).cloned() else {
            drop(inner);
            self.audit_deny(
                "anon\tsession refused",
                json!({"method": method, "host": host, "path": path, "message": "session refused"}),
            );
            return Start::Stop(Stop {
                status: 407,
                message: "session refused".into(),
                retry_after: None,
                decision: Decision::Unauthenticated,
            });
        };
        let verdict = policy::evaluate(
            &self.config,
            &session,
            policy::Query {
                method,
                host,
                path,
                now,
                approved: false,
            },
            &inner.rates,
        );
        match verdict {
            Verdict::Forward(injection) => {
                if let Some(limit) =
                    commit_rate(&self.config, &mut inner, &session, method, host, path, now)
                {
                    return Start::Stop(rate_stop(limit));
                }
                let session_id = session.id.clone();
                let service = injection.service.clone();
                drop(inner);
                self.audit(
                    "proxy_forward",
                    json!({
                        "session": session_id,
                        "service": service,
                        "method": method,
                        "host": host,
                        "path": path,
                    }),
                );
                Start::Forward(ForwardNow {
                    injection,
                    session_id,
                })
            }
            Verdict::Hold(injection) => {
                let session_waiting = inner
                    .pending
                    .values()
                    .filter(|pending| pending.session_id == session.id)
                    .count();
                if session_waiting >= MAX_PENDING_PER_SESSION {
                    return Start::Stop(Stop {
                        status: 503,
                        message: "too many approvals are already waiting for this session".into(),
                        retry_after: None,
                        decision: Decision::Busy,
                    });
                }
                if inner.pending.len() >= MAX_PENDING {
                    return Start::Stop(Stop {
                        status: 503,
                        message: "too many approvals are already waiting".into(),
                        retry_after: None,
                        decision: Decision::Busy,
                    });
                }
                let (tx, rx) = oneshot::channel();
                let id = random_hex(16);
                let body_len = body.len();
                let body_sha256 = body_sha256(body);
                let query = placement::client_query(&injection.credential.placement, query);
                let query = query.as_ref();
                let shown = if query.is_empty() {
                    format!("{method} {host}{path}")
                } else {
                    format!("{method} {host}{path}?{query}")
                };
                let pending = Pending {
                    id: id.clone(),
                    session_id: session.id.clone(),
                    session_label: session.label.clone(),
                    service: injection.service.clone(),
                    method: method.to_string(),
                    host: host.to_string(),
                    path: path.to_string(),
                    query: query.to_string(),
                    body_len,
                    body_sha256: body_sha256.clone(),
                    deadline: Instant::now() + self.approval_wait,
                    tx,
                };
                let push = Push {
                    title: "boopie: approval needed".into(),
                    body: format!(
                        "{} wants {shown} ({}), body {body_len} bytes, sha256 {body_sha256}",
                        pending.session_label, pending.service
                    ),
                    priority: Priority::High,
                    click: Some(format!("{}/approvals/{id}", self.origin)),
                };
                let session_id = session.id.clone();
                inner.pending.insert(id.clone(), pending);
                drop(inner);
                if let Some(notifier) = &self.notifier {
                    notifier.send(push);
                }
                self.audit(
                    "approval_request",
                    json!({
                        "id": id,
                        "session": session_id,
                        "service": injection.service,
                        "method": method,
                        "host": host,
                        "path": path,
                    }),
                );
                Start::Hold(HoldNow {
                    approval_id: id,
                    rx,
                    session_id,
                })
            }
            Verdict::Deny { status, message } => {
                let session_id = session.id.clone();
                drop(inner);
                self.audit_deny(
                    &format!("{session_id}\t{message}"),
                    json!({
                        "session": session_id,
                        "method": method,
                        "host": host,
                        "path": path,
                        "message": message,
                    }),
                );
                Start::Stop(Stop {
                    status,
                    message,
                    retry_after: None,
                    decision: Decision::Denied,
                })
            }
            Verdict::RateLimited(limit) => Start::Stop(rate_stop(limit)),
        }
    }

    /// A person already approved this call. Block, never, and the rate limit
    /// are checked again; the approval permission is not.
    pub(crate) fn release_request(
        &self,
        session_id: &str,
        method: &str,
        host: &str,
        path: &str,
    ) -> Result<Injection, Stop> {
        let now = unix_now();
        let mut inner = lock(&self.inner);
        let Some(session) = inner.sessions.get(session_id).cloned() else {
            return Err(Stop {
                status: 403,
                message: "session ended".into(),
                retry_after: None,
                decision: Decision::Denied,
            });
        };
        let verdict = policy::evaluate(
            &self.config,
            &session,
            policy::Query {
                method,
                host,
                path,
                now,
                approved: true,
            },
            &inner.rates,
        );
        match verdict {
            Verdict::Forward(injection) | Verdict::Hold(injection) => {
                if let Some(limit) =
                    commit_rate(&self.config, &mut inner, &session, method, host, path, now)
                {
                    return Err(rate_stop(limit));
                }
                let service = injection.service.clone();
                drop(inner);
                self.audit(
                    "proxy_forward",
                    json!({
                        "session": session_id,
                        "service": service,
                        "method": method,
                        "host": host,
                        "path": path,
                        "approved": true,
                    }),
                );
                Ok(injection)
            }
            Verdict::Deny { status, message } => Err(Stop {
                status,
                message,
                retry_after: None,
                decision: Decision::Denied,
            }),
            Verdict::RateLimited(limit) => Err(rate_stop(limit)),
        }
    }

    /// The value for one forward: the file is read again, or the secret is
    /// fetched from the secret store again. Neither is cached. An OAuth
    /// access token is kept in memory until shortly before it expires, then
    /// minted again. An error never includes the value.
    pub(crate) async fn credential_value(
        &self,
        credential: &Credential,
        session: &str,
    ) -> Result<std::sync::Arc<Zeroizing<String>>, String> {
        let value = match &credential.source {
            Source::File(name) => read_credential(&self.creds, name),
            Source::SecretStore(name) => {
                let Some(store) = &self.secret_store else {
                    return Err("no secret store is configured".into());
                };
                let value = store.fetch(name).await?;
                placement::check_value(value).map_err(str::to_string)
            }
            Source::OAuth(app) => return self.oauth_access(app, session).await,
        }?;
        Ok(std::sync::Arc::new(value))
    }

    /// The forward was allowed, and nothing was sent: the value could not be
    /// read, fetched, or placed. The line names the service, not the value.
    pub(crate) fn note_credential_error(
        &self,
        session_id: &str,
        injection: &Injection,
        error: &str,
    ) {
        self.audit(
            "credential_unavailable",
            json!({
                "session": session_id,
                "service": injection.service,
                "source": injection.credential.source_kind(),
                "error": crate::util::scrub_hex_runs(error),
            }),
        );
    }

    pub fn housekeeping(&self) {
        let now = unix_now();
        let mut inner = lock(&self.inner);
        inner
            .reveals
            .retain(|_, reveal| reveal.issued.elapsed() < Duration::from_secs(5 * 60));
        inner.rates.prune(now);
        if inner.deny_log.len() > 256 {
            inner.deny_log.clear();
        }
        let _ = inner.sessions.purge(now);
        drop(inner);
        self.oauth.housekeeping();
        self.retry_oauth_save();
    }

    fn audit(&self, event: &str, fields: Value) {
        if let Err(e) = self.audit.write(event, fields) {
            eprintln!("boopie audit: {e}");
        }
    }

    fn audit_deny(&self, key: &str, fields: Value) {
        let now = unix_now();
        let emit = {
            let mut inner = lock(&self.inner);
            let fresh = match inner.deny_log.get(key) {
                Some(prev) => now.saturating_sub(*prev) >= 60,
                None => true,
            };
            if fresh {
                inner.deny_log.insert(key.to_string(), now);
            }
            fresh
        };
        if emit {
            self.audit("proxy_deny", fields);
        }
    }
}

fn commit_rate(
    config: &TrustConfig,
    inner: &mut Inner,
    session: &Session,
    method: &str,
    host: &str,
    path: &str,
    now: u64,
) -> Option<RateDeny> {
    let rules = policy::rate_rules(config, session, method, host, path);
    inner.rates.commit(&session.vault, &rules, now)
}

fn body_sha256(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(body))
}

fn rate_stop(limit: RateDeny) -> Stop {
    Stop {
        status: 429,
        message: format!(
            "rate limit reached for {} ({} per {})",
            limit.rule,
            limit.max_requests,
            policy::window_name(limit.window_secs)
        ),
        retry_after: Some(limit.retry_after),
        decision: Decision::RateLimited,
    }
}

fn record(inner: &mut Inner, pending: &Pending, outcome: &'static str, by: &str) {
    inner.history.insert(
        0,
        Decided {
            id: pending.id.clone(),
            session_id: pending.session_id.clone(),
            session_label: pending.session_label.clone(),
            service: pending.service.clone(),
            method: pending.method.clone(),
            host: pending.host.clone(),
            path: pending.path.clone(),
            query: pending.query.clone(),
            body_len: pending.body_len,
            body_sha256: pending.body_sha256.clone(),
            outcome,
            by: by.to_string(),
        },
    );
    inner.history.truncate(64);
}

fn pending_view(pending: &Pending) -> ApprovalView {
    ApprovalView {
        id: pending.id.clone(),
        session_id: pending.session_id.clone(),
        session_label: pending.session_label.clone(),
        service: pending.service.clone(),
        method: pending.method.clone(),
        host: pending.host.clone(),
        path: pending.path.clone(),
        query: pending.query.clone(),
        body_len: pending.body_len,
        body_sha256: pending.body_sha256.clone(),
        state: ApprovalState::Waiting,
        by: String::new(),
        secs_left: pending
            .deadline
            .saturating_duration_since(Instant::now())
            .as_secs(),
    }
}

fn decided_view(item: &Decided) -> ApprovalView {
    let state = match item.outcome {
        "approved" => ApprovalState::Approved,
        "denied" => ApprovalState::Denied,
        _ => ApprovalState::TimedOut,
    };
    ApprovalView {
        id: item.id.clone(),
        session_id: item.session_id.clone(),
        session_label: item.session_label.clone(),
        service: item.service.clone(),
        method: item.method.clone(),
        host: item.host.clone(),
        path: item.path.clone(),
        query: item.query.clone(),
        body_len: item.body_len,
        body_sha256: item.body_sha256.clone(),
        state,
        by: item.by.clone(),
        secs_left: 0,
    }
}

fn session_view(session: &Session, now: u64) -> SessionView {
    SessionView {
        id: session.id.clone(),
        label: session.label.clone(),
        started_by: session.started_by.clone(),
        vault: session.vault.clone(),
        services: session.services.clone(),
        grants: session.grants.clone(),
        ends_unix: session.ends_unix,
        open: session.is_open(now),
        stopped: session.stopped,
    }
}

fn vault_view(vault: &config::Vault) -> VaultView {
    VaultView {
        name: vault.name.clone(),
        services: vault.services.iter().map(service_view).collect(),
    }
}

fn service_view(service: &config::Service) -> ServiceView {
    ServiceView {
        name: service.name.clone(),
        host: service.host.clone(),
        scheme: service.scheme.clone(),
        permission: service.permission,
        tools: service
            .tools
            .iter()
            .map(|tool| ToolView {
                name: tool.name.clone(),
                permission: tool.permission,
            })
            .collect(),
        rules: service.rules.iter().map(rule_label).collect(),
    }
}

fn rule_label(rule: &config::Rule) -> String {
    let action = match &rule.action {
        Action::Block => "block".to_string(),
        Action::Approval => "needs approval".to_string(),
        Action::Allow => "allow".to_string(),
        Action::RateLimit {
            max_requests,
            window_secs,
        } => format!("{max_requests} per {}", policy::window_name(*window_secs)),
    };
    format!("{} ({action})", rule.name)
}

fn permission_name(permission: Permission) -> &'static str {
    match permission {
        Permission::Always => "always",
        Permission::Approval => "approval",
        Permission::Never => "never",
    }
}

/// Keep the descriptor alive until the last console user has gone away.
fn lock_console(dir: &std::os::fd::OwnedFd) -> Result<std::os::fd::OwnedFd, String> {
    use rustix::fs::{FileType, FlockOperation, Mode, OFlags, flock, fstat, openat};
    let file = openat(
        dir,
        "console.lock",
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| "cannot open console.lock")?;
    let stat = fstat(&file).map_err(|_| "cannot stat console.lock")?;
    if !FileType::from_raw_mode(stat.st_mode).is_file()
        || stat.st_nlink != 1
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o077 != 0
    {
        return Err("console.lock must be a private regular file".into());
    }
    flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "cannot lock console.lock: is another console using this state directory?")?;
    Ok(file)
}

/// Optional ntfy pushes for approval requests. The token is the credential
/// file `ntfy_token`. Missing URL and topic means the console stays quiet.
pub fn ntfy_notifier(
    creds: &Path,
    server: &str,
    topic: &str,
) -> Result<std::sync::Arc<dyn Notifier>, String> {
    crate::config::check_ntfy_server(server).map_err(|e| format!("BOOPIE_NTFY_URL: {e}"))?;
    crate::config::check_ntfy_topic(topic).map_err(|e| format!("BOOPIE_NTFY_TOPIC: {e}"))?;
    let token = read_credential(creds, "ntfy_token")?;
    let ntfy = crate::push::Ntfy::new(&format!("{server}/{topic}"), &token)?;
    Ok(std::sync::Arc::new(ntfy))
}

/// A credential file: `<name>`, or `<name>.sealed` opened with `seal_key`.
/// Read again on each call. Both are held to the same text rules.
pub(crate) fn read_credential(dir: &Path, name: &str) -> Result<Zeroizing<String>, String> {
    use std::os::unix::fs::PermissionsExt;
    if !crate::secrets::valid_name(name) || name == crate::sealed::KEY_FILE {
        return Err(format!("{name}: not a credential file name"));
    }
    let bytes = match crate::sealed::read_if_sealed(dir, name)? {
        Some(bytes) => bytes,
        None => {
            let path = dir.join(name);
            let meta = std::fs::metadata(&path)
                .map_err(|e| format!("{name}: cannot stat ({})", e.kind()))?;
            if !meta.is_file() {
                return Err(format!("{name}: not a file"));
            }
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{name}: must not be readable by group or others (mode {:o})",
                    mode & 0o777
                ));
            }
            if meta.len() == 0 || meta.len() > 4096 {
                return Err(format!("{name}: must be 1 to 4096 bytes"));
            }
            let bytes = std::fs::read(&path)
                .map(Zeroizing::new)
                .map_err(|e| format!("{name}: cannot read ({})", e.kind()))?;
            crate::sealed::refuse_sealed_text(name, &bytes)?;
            bytes
        }
    };
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err(format!("{name}: must be 1 to 4096 bytes"));
    }
    let mut text = Zeroizing::new(
        String::from_utf8(bytes.to_vec()).map_err(|_| format!("{name}: must be text"))?,
    );
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() || !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(format!(
            "{name}: must be visible ASCII, with at most one trailing newline"
        ));
    }
    Ok(text)
}
