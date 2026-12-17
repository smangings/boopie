//! Management console: vaults, agent sessions, the injecting proxy, and the
//! SSH keys it signs logins and git commits with.
//!
//! The admin page is the same shape of gate as the approval broker (unix
//! socket, `X-Approver-Email`, exact `Origin`, single-use CSRF). The proxy
//! is separate. It never forwards to a host that is not a service in the
//! session's vault, and it reads the credential (a file, or a secret from
//! the secret store) only after the policy says to send the request. An SSH
//! key's private half is read the same way: only to sign, after the policy
//! (and a person, when the key's entry says so) allows it.

mod admin;
mod agent_routes;
mod config;
mod placement;
mod policy;
mod proxy;
mod sessions;
mod ssh;
mod ssh_keys;
#[cfg(test)]
mod ssh_tests;

pub use admin::router;
pub use config::TrustConfig;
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
pub use sessions::Picked;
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
    subject: Subject,
    deadline: Instant,
    tx: oneshot::Sender<bool>,
}

struct Decided {
    id: String,
    session_id: String,
    session_label: String,
    subject: Subject,
    outcome: &'static str,
    by: String,
}

/// What an approval is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A call the proxy holds.
    Http(HttpCall),
    /// A signature with an SSH key the console holds.
    Ssh(SshAsk),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpCall {
    pub service: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub body_len: usize,
    pub body_sha256: String,
}

/// The key, and what it would sign. Names and fingerprints only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshAsk {
    pub key: String,
    pub key_fingerprint: String,
    pub target: SshTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshTarget {
    /// An SSH login to a host the trust file names, matched by its host key.
    Login {
        host: String,
        host_fingerprint: String,
        user: String,
        via: Vec<String>,
    },
    /// A git signature. `repo` is the requester's word; `object`, `title`,
    /// and `author` come from the bytes being signed.
    Git {
        repo: String,
        object: String,
        title: String,
        author: String,
    },
}

impl SshTarget {
    fn via_suffix(&self) -> String {
        match self {
            Self::Login { via, .. } if !via.is_empty() => format!(" via {}", via.join(", ")),
            _ => String::new(),
        }
    }
}

impl Subject {
    pub fn http(&self) -> Option<&HttpCall> {
        match self {
            Self::Http(call) => Some(call),
            Self::Ssh(_) => None,
        }
    }

    /// One line for the overview, the push, and the session label.
    pub fn summary(&self) -> String {
        match self {
            Self::Http(call) => {
                let target = if call.query.is_empty() {
                    format!("{}{}", call.host, call.path)
                } else {
                    format!("{}{}?{}", call.host, call.path, call.query)
                };
                format!("{} {target} ({})", call.method, call.service)
            }
            Self::Ssh(ask) => match &ask.target {
                SshTarget::Login { host, user, .. } => {
                    format!(
                        "SSH login to {host}{} as {user} with key {}",
                        ask.target.via_suffix(),
                        ask.key
                    )
                }
                SshTarget::Git { repo, object, .. } => {
                    format!("git {object} signature for {repo} with key {}", ask.key)
                }
            },
        }
    }

    /// The audit fields that name what was asked. Never a value.
    fn audit_fields(&self, fields: &mut serde_json::Map<String, Value>) {
        match self {
            Self::Http(call) => {
                fields.insert("service".into(), json!(call.service));
                fields.insert("method".into(), json!(call.method));
                fields.insert("host".into(), json!(call.host));
                fields.insert("path".into(), json!(call.path));
            }
            Self::Ssh(ask) => {
                fields.insert("ssh_key".into(), json!(ask.key));
                fields.insert("key_fingerprint".into(), json!(ask.key_fingerprint));
                match &ask.target {
                    SshTarget::Login {
                        host,
                        host_fingerprint,
                        user,
                        via,
                    } => {
                        fields.insert("kind".into(), json!("ssh_login"));
                        fields.insert("ssh_host".into(), json!(host));
                        fields.insert("host_fingerprint".into(), json!(host_fingerprint));
                        fields.insert("user".into(), json!(user));
                        fields.insert("via".into(), json!(via));
                    }
                    SshTarget::Git { repo, object, .. } => {
                        fields.insert("kind".into(), json!("git_sign"));
                        fields.insert("repo".into(), json!(repo));
                        fields.insert("object".into(), json!(object));
                    }
                }
            }
        }
    }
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

fn lock(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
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
    proxy_up: AtomicBool,
}

pub struct SessionView {
    pub id: String,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub services: Vec<String>,
    pub ssh_keys: Vec<String>,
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
    pub ssh_keys: Vec<SshKeyView>,
}

/// A key as the admin page lists it: names, fingerprints, and permissions.
pub struct SshKeyView {
    pub name: String,
    pub fingerprint: String,
    /// `name (users): permission`, one per host.
    pub hosts: Vec<String>,
    /// `pattern: permission`, one per repo entry.
    pub repos: Vec<String>,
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
    pub subject: Subject,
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
        check_private_dir(state)?;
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
                    Source::SecretStore(_) => {}
                }
            }
            for key in &vault.ssh_keys {
                match &key.source {
                    Source::File(_) => {
                        ssh::key_from_file(creds, key)
                            .map_err(|e| format!("{}/{}: {e}", vault.name, key.name))?;
                    }
                    Source::SecretStore(_) if opts.secret_store.is_none() => {
                        return Err(format!(
                            "{}/{}: the ssh key names a secret, and no secret store is configured",
                            vault.name, key.name
                        ));
                    }
                    Source::SecretStore(_) => {}
                }
            }
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|_| "cannot build the HTTP client".to_string())?;
        let console = Self {
            inner: Mutex::new(Inner {
                sessions: SessionStore::load(state, &config)?,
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
            audit: AuditFile::open(state)?,
            notifier: opts.notifier,
            secret_store: opts.secret_store,
            proxy_up: AtomicBool::new(false),
        };
        console.audit(
            "start",
            json!({"origin": console.origin, "proxy": console.proxy_label}),
        );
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

    /// A new session with `services` only. See [`Console::create_session_with`].
    pub fn create_session(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
    ) -> Result<String, OpError> {
        self.create_session_with(label, by, vault, &Picked::services(services), hours)
    }

    pub fn create_session_with(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        picked: &Picked,
        hours: u64,
    ) -> Result<String, OpError> {
        if label.is_empty() || label.chars().count() > 81 {
            return Err(OpError::invalid("the label must be 1 to 80 characters"));
        }
        let (session, token) =
            sessions::new_session(&self.config, label, by, vault, picked, hours, unix_now())
                .map_err(OpError::invalid)?;
        let id = session.id.clone();
        let audit = json!({
            "id": id,
            "label": label,
            "by": by,
            "vault": vault,
            "services": session.services,
            "ssh_keys": session.ssh_keys,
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

    pub fn set_services(&self, id: &str, by: &str, picked: &Picked) -> Result<(), OpError> {
        lock(&self.inner)
            .sessions
            .update(id, |session| {
                sessions::set_services(&self.config, session, picked)
            })
            .map_err(OpError::invalid)?;
        self.audit(
            "session_services",
            json!({"id": id, "by": by, "services": picked.services, "ssh_keys": picked.ssh_keys}),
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
            let mut fields = serde_json::Map::new();
            fields.insert("id".into(), json!(id));
            fields.insert("by".into(), json!(by));
            fields.insert("session".into(), json!(pending.session_id));
            pending.subject.audit_fields(&mut fields);
            fields
        };
        self.audit(
            if allow { "approve" } else { "deny" },
            Value::Object(decided),
        );
        Ok(())
    }

    pub(crate) fn note_timeout(&self, id: &str) {
        let fields = {
            let mut inner = lock(&self.inner);
            let Some(pending) = inner.pending.remove(id) else {
                return;
            };
            let mut fields = serde_json::Map::new();
            fields.insert("id".into(), json!(id));
            fields.insert("session".into(), json!(pending.session_id));
            pending.subject.audit_fields(&mut fields);
            record(&mut inner, &pending, "timed out", "");
            fields
        };
        self.audit("approval_timeout", Value::Object(fields));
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
                let body_len = body.len();
                let body_sha256 = body_sha256(body);
                let query = placement::client_query(&injection.credential.placement, query);
                let call = HttpCall {
                    service: injection.service.clone(),
                    method: method.to_string(),
                    host: host.to_string(),
                    path: path.to_string(),
                    query: query.to_string(),
                    body_len,
                    body_sha256: body_sha256.clone(),
                };
                let push_body = format!(
                    "{} wants {}, body {body_len} bytes, sha256 {body_sha256}",
                    session.label,
                    Subject::Http(call.clone()).summary()
                );
                match self.hold(inner, &session, Subject::Http(call), push_body) {
                    Ok(hold) => Start::Hold(hold),
                    Err(stop) => Start::Stop(stop),
                }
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
    /// fetched from the secret store again. Nothing is cached, and an error
    /// never includes the value.
    pub(crate) async fn credential_value(
        &self,
        credential: &Credential,
    ) -> Result<Zeroizing<String>, String> {
        match &credential.source {
            Source::File(name) => read_credential(&self.creds, name),
            Source::SecretStore(name) => {
                let Some(store) = &self.secret_store else {
                    return Err("no secret store is configured".into());
                };
                let value = store.fetch(name).await?;
                placement::check_value(value).map_err(str::to_string)
            }
        }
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

    /// Queue an approval for `subject`, push it, and audit it. Refused with
    /// 503 when this session, or the console, already has too many waiting.
    fn hold(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        session: &Session,
        subject: Subject,
        push_body: String,
    ) -> Result<HoldNow, Stop> {
        let session_waiting = inner
            .pending
            .values()
            .filter(|pending| pending.session_id == session.id)
            .count();
        if session_waiting >= MAX_PENDING_PER_SESSION {
            return Err(Stop {
                status: 503,
                message: "too many approvals are already waiting for this session".into(),
                retry_after: None,
                decision: Decision::Busy,
            });
        }
        if inner.pending.len() >= MAX_PENDING {
            return Err(Stop {
                status: 503,
                message: "too many approvals are already waiting".into(),
                retry_after: None,
                decision: Decision::Busy,
            });
        }
        let (tx, rx) = oneshot::channel();
        let id = random_hex(16);
        let mut fields = serde_json::Map::new();
        fields.insert("id".into(), json!(id));
        fields.insert("session".into(), json!(session.id));
        subject.audit_fields(&mut fields);
        let push = Push {
            title: "boopie: approval needed".into(),
            body: push_body,
            priority: Priority::High,
            click: Some(format!("{}/approvals/{id}", self.origin)),
        };
        inner.pending.insert(
            id.clone(),
            Pending {
                id: id.clone(),
                session_id: session.id.clone(),
                session_label: session.label.clone(),
                subject,
                deadline: Instant::now() + self.approval_wait,
                tx,
            },
        );
        drop(inner);
        if let Some(notifier) = &self.notifier {
            notifier.send(push);
        }
        self.audit("approval_request", Value::Object(fields));
        Ok(HoldNow {
            approval_id: id,
            rx,
            session_id: session.id.clone(),
        })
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
    }

    fn audit(&self, event: &str, fields: Value) {
        if let Err(e) = self.audit.write(event, fields) {
            eprintln!("boopie audit: {e}");
        }
    }

    fn audit_deny(&self, key: &str, fields: Value) {
        self.audit_deny_as("proxy_deny", key, fields);
    }

    /// A refusal, written at most once a minute per key.
    fn audit_deny_as(&self, event: &str, key: &str, fields: Value) {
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
            self.audit(event, fields);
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
            subject: pending.subject.clone(),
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
        subject: pending.subject.clone(),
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
        subject: item.subject.clone(),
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
        ssh_keys: session.ssh_keys.clone(),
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
        ssh_keys: vault.ssh_keys.iter().map(ssh_key_view).collect(),
    }
}

fn ssh_key_view(key: &config::SshKey) -> SshKeyView {
    SshKeyView {
        name: key.name.clone(),
        fingerprint: key.public.fingerprint(),
        hosts: key
            .hosts
            .iter()
            .map(|host| {
                let users = if host.users.is_empty() {
                    "any user".to_string()
                } else {
                    host.users.join(", ")
                };
                format!("{} ({users}): {}", host.name, host.permission.label())
            })
            .collect(),
        repos: key
            .repos
            .iter()
            .map(|repo| format!("{}: {}", repo.repo, repo.permission.label()))
            .collect(),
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

fn check_private_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("state directory: cannot stat ({})", e.kind()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "state directory must not be readable by others (mode {:o}, want 0700)",
            mode & 0o777
        ));
    }
    Ok(())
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
    let mut text = read_private_text(dir, name)?;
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

/// A credential file's text, `<name>` or `<name>.sealed`: a regular file, no
/// group or other access, 1 to 4096 bytes of UTF-8. An error names the file,
/// never its text. An SSH key file is multi-line, so line rules are the
/// caller's.
pub(crate) fn read_private_text(dir: &Path, name: &str) -> Result<Zeroizing<String>, String> {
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
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{name}: must be text"))?;
    Ok(Zeroizing::new(text.to_string()))
}
