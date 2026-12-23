//! Management console: vaults, agent sessions, and the injecting proxy.
//!
//! The admin page is the same shape of gate as the approval broker (unix
//! socket, `X-Approver-Email`, exact `Origin`, single-use CSRF). The proxy
//! is separate. It never forwards to a host that is not a service in the
//! session's vault, and it reads the credential (a file, a secret from the
//! secret store, or an access token minted from an OAuth app's refresh
//! token) only after the policy says to send the request.

mod admin;
pub(crate) mod always;
mod admin_socket;
mod agent_routes;
mod anomalies;
mod body;
mod break_glass;
mod config;
mod connections;
mod elevation;
mod issuance;
mod issuer;
mod kill_switch;
mod machines;
mod metrics;
mod oauth;
mod placement;
mod policy;
pub mod policy_cases;
mod preview;
#[cfg(target_os = "linux")]
mod process;
pub(crate) mod proxy;
#[cfg(target_os = "linux")]
pub use process::ProcessIssuer;
mod quorum;
mod reload;
mod scheduling;
mod scrub;
mod secret_changes;
pub(crate) mod sessions;
mod spend;
mod ssh;
mod ssh_keys;
mod ssh_windows;
mod url_privacy;
mod windows;

#[cfg(test)]
mod ops_tests;
#[cfg(test)]
mod ssh_tests;

pub use admin::router;
pub use admin_socket::{bind as bind_admin_socket, serve as serve_admin_socket};
pub use config::TrustConfig;
pub(crate) use elevation::safe_request_text;
pub use issuance::Issuer;
pub use oauth::{ConnectionView, OAuthAppView};
pub use policy::Target;
pub use proxy::serve as serve_proxy;
pub use reload::{ReloadReport, SessionChange};
pub use sessions::Picked;
pub use windows::MAX_MINUTES as MAX_WINDOW_MINUTES;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::admin_api::GrantInfo;
use crate::agent_api::Decision;
use crate::audit::AuditFile;
use crate::canary::{self, Hit};
use crate::config::check_origin;
use crate::push::{FanOut, Notifier, NotifierSettings, Priority, Push};
use crate::secret_store::SecretSource;
use crate::util::{ct_eq, random_hex, unix_now};

use config::{Action, Credential, Permission, Source};
use policy::{Injection, RateDeny, Verdict};
use sessions::{Grant, Session, SessionStore};
use url_privacy::redact_url_text;
use windows::{Closed, Window, Windows};

pub(crate) const LOCK_FILE: &str = "console.lock";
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
    pub schedule: crate::schedule::Schedule,
    /// Require a TOTP for approvals over the operator socket.
    pub break_glass: bool,
    pub control_directory: Option<PathBuf>,
    pub origin: String,
    pub approval_wait: Duration,
    pub proxy_label: String,
    pub metrics_bind: Option<std::net::SocketAddr>,
    pub audit_sinks: crate::audit::Sinks,
    pub notifier: Option<std::sync::Arc<dyn Notifier>>,
    /// Idempotent kill switch activation for canary services.
    pub activate: Option<canary::Activate>,
    /// Required when a service names a `secret`. Fetched on each request.
    pub secret_store: Option<std::sync::Arc<dyn SecretSource>>,
    /// Separate, opt-in operator write authority, never used for reads.
    pub secret_writer_dir: Option<PathBuf>,
    /// The trust config file, read again on a reload. Without it a reload
    /// is refused.
    pub config_path: Option<PathBuf>,
}

impl OpenOpts {
    pub fn new(origin: impl Into<String>, proxy_label: impl Into<String>) -> Self {
        Self {
            break_glass: false,
            control_directory: None,
            origin: origin.into(),
            approval_wait: Duration::from_secs(180),
            schedule: Default::default(),
            proxy_label: proxy_label.into(),
            metrics_bind: None,
            audit_sinks: Default::default(),
            notifier: None,
            activate: None,
            secret_store: None,
            secret_writer_dir: None,
            config_path: None,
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
    prompt: crate::schedule::Prompt,
    public_label: bool,
    vault: String,
    step_up: Option<crate::passkey::StepUp>,
    two_person: bool,
    first: Option<String>,
    id: String,
    session_id: String,
    session_label: String,
    service: String,
    request: PendingRequest,
    /// The one service and tool this call maps to, if it maps to one.
    target: Option<Target>,
    /// Present only for a permission hold that supports standing approval.
    basis: Option<String>,
    wait: Duration,
    deadline: Instant,
    #[cfg(test)]
    expire_during_vote: bool,
}

// Share the approval queue and its lifecycle, never the release capability.
enum PendingRequest {
    Call(HeldCall),
    Elevation(elevation::Request),
    Ssh(Box<HeldSign>),
}

struct HeldSign {
    ask: ssh::SshAsk,
    job: ssh::SignJob,
    tx: Option<oneshot::Sender<Option<quorum::Proof>>>,
}

pub(super) struct SshHoldNow {
    deadline: Instant,
    approval_id: String,
    rx: oneshot::Receiver<Option<quorum::Proof>>,
}

struct HeldCall {
    method: String,
    host: String,
    path: String,
    query: String,
    body_len: usize,
    body_sha256: String,
    preview: Option<String>,
    evidence: Arc<body::Evidence>,
    tx: Option<oneshot::Sender<Option<quorum::Proof>>>,
}

impl PendingRequest {
    fn disconnected(&self) -> bool {
        match self {
            Self::Call(call) => call.tx.as_ref().is_none_or(|tx| tx.is_closed()),
            Self::Elevation(request) => request.tx.as_ref().is_none_or(|tx| tx.is_closed()),
            Self::Ssh(held) => held.tx.as_ref().is_none_or(|tx| tx.is_closed()),
        }
    }

    fn deny(self) {
        match self {
            Self::Call(call) => {
                if let Some(tx) = call.tx {
                    let _ = tx.send(None);
                }
            }
            Self::Elevation(request) => {
                if let Some(tx) = request.tx {
                    let _ = tx.send(None);
                }
            }
            Self::Ssh(held) => {
                if let Some(tx) = held.tx {
                    let _ = tx.send(None);
                }
            }
        }
    }
}

struct Decided {
    vault: String,
    requires_voter: bool,
    // A membership change strips the details. Only a cancellation may
    // still be shown, and only to members of both audiences.
    previous_approvers: Option<config::Approvers>,
    view: ApprovalView,
}

/// Every send participates in the global pause. Machine sessions also
/// register on the issuing key so revocation drains only its own sends.
struct DispatchGuard {
    _global: tokio::sync::watch::Receiver<()>,
    machine: Option<tokio::sync::watch::Receiver<bool>>,
}

impl DispatchGuard {
    fn revoked(&self) -> bool {
        self.machine.as_ref().is_some_and(|rx| *rx.borrow())
    }
}

impl Inner {
    fn dispatch_guard(&self, session: Option<&Session>) -> Option<DispatchGuard> {
        let machine = match session.and_then(|s| s.machine_id.as_deref()) {
            Some(id) => Some(self.machines.subscribe(id)?),
            None => None,
        };
        Some(DispatchGuard {
            _global: self.dispatches.subscribe(),
            machine,
        })
    }
}

struct Inner {
    switch: crate::kill_switch::State,
    switch_failed: bool,
    /// One channel per running revision. A receiver is a drop-safe permit
    /// covering dispatch up to response headers, not response streaming.
    dispatches: tokio::sync::watch::Sender<()>,
    /// Swapped together with grants and windows under this lock.
    config: Arc<TrustConfig>,
    trust_revision: u64,
    /// Changed under the request lock whenever access can be withdrawn.
    generation: u64,
    sessions: SessionStore,
    mcp: proxy::mcp::Sessions,
    machines: machines::Machines,
    connections: connections::Connections,
    windows: Windows,
    ssh_windows: ssh_windows::SshWindows,
    always: always::Store,
    csrf: HashMap<String, CsrfEntry>,
    reveals: HashMap<String, Reveal>,
    pending: HashMap<String, Pending>,
    // A disconnected waiter loses authority immediately, not its queue charge.
    abandoned: Vec<(String, Instant)>,
    secret_vote: Option<secret_changes::PendingChange>,
    secret_epoch: u64,
    #[cfg(test)]
    commit_hook: Option<quorum::CommitHook>,
    history: Vec<Decided>,
    rates: policy::Rates,
    anomalies: anomalies::Tracker,
    deny_log: HashMap<String, u64>,
}

fn lock<T>(inner: &Mutex<T>) -> MutexGuard<'_, T> {
    inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub struct Console {
    passkeys: Option<crate::passkey::Passkeys>,
    schedule: crate::schedule::Schedule,
    break_glass: Option<break_glass::Verifier>,
    control: crate::kill_switch::Control,
    transition: tokio::sync::Mutex<()>,
    #[cfg(test)]
    before_dispatch: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    #[cfg(test)]
    after_registration: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    inner: Mutex<Inner>,
    reload_lock: Mutex<()>,
    #[cfg(test)]
    after_load: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    config_path: Option<PathBuf>,
    creds: PathBuf,
    origin: String,
    approval_wait: Duration,
    proxy_label: String,
    http: reqwest::Client,
    interception: Option<proxy::Authority>,
    audit: std::sync::Arc<AuditFile>,
    canaries: Option<canary::Response>,
    notifier: Option<std::sync::Arc<dyn Notifier>>,
    secret_store: Option<std::sync::Arc<dyn SecretSource>>,
    writes: secret_changes::Writes,
    oauth: oauth::OAuthState,
    _state_lock: std::os::fd::OwnedFd,
    proxy_up: AtomicBool,
    proxy_slots: std::sync::Arc<tokio::sync::Semaphore>,
    reporter: std::sync::OnceLock<anomalies::Reporter>,
    /// Set when the console serves metrics, so no service may send its token.
    metrics_on: bool,
    metrics: metrics::Metrics,
}

pub struct SessionView {
    pub id: String,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub services: Vec<String>,
    pub ssh_keys: Vec<String>,
    pub grants: Vec<GrantInfo>,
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
    pub two_person: bool,
    pub step_up: bool,
    pub host: String,
    pub scheme: String,
    pub permission: Permission,
    pub tools: Vec<ToolView>,
    pub rules: Vec<String>,
}

pub struct VaultView {
    pub name: String,
    pub services: Vec<ServiceView>,
    /// The vault's own rules, as labels: name and action.
    pub rules: Vec<String>,
}

/// How a person approved a held call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApproveMode {
    /// This call only.
    Once,
    /// This call, and calls to the same session, service and tool for this
    /// many minutes (1 to [`MAX_WINDOW_MINUTES`]).
    Window { minutes: u32 },
    /// This call, and a session grant of always for its service and tool.
    Remember,
}

impl ApproveMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Window { .. } => "window",
            Self::Remember => "remember",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    Waiting,
    Approved,
    Denied,
    TimedOut,
    Cancelled,
}

#[derive(Clone)]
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
    // Display only on the gated waiting page, never on the admin socket.
    preview: Option<String>,
    requested_minutes: Option<u32>,
    /// The tool this call maps to, when it maps to exactly one.
    pub tool: Option<String>,
    /// Approve for N minutes and Approve and remember are offered.
    pub standing: bool,
    pub step_up: bool,
    pub quorum_votes: Option<u8>,
    pub state: ApprovalState,
    /// How it was approved, once it was.
    pub mode: Option<ApproveMode>,
    pub by: String,
    pub secs_left: u64,
}

pub struct WindowView {
    pub session_id: String,
    pub session_label: String,
    pub service: String,
    pub tool: Option<String>,
    pub opened_unix: u64,
    pub until_unix: u64,
    pub by: String,
}

pub struct SshWindowView {
    pub session_id: String,
    pub session_label: String,
    pub key: String,
    pub target: String,
    pub opened_unix: u64,
    pub until_unix: u64,
    pub by: String,
}

pub(crate) struct Stop {
    pub status: u16,
    pub message: String,
    pub retry_after: Option<u64>,
    pub decision: Decision,
}

/// Which forwarded call a response audit line is about. `path` is the
/// client's, as on every other proxy line.
#[derive(Clone, Copy)]
pub(crate) struct ResponseNote<'a> {
    pub session_id: &'a str,
    pub injection: &'a Injection,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
}

pub(crate) struct ForwardNow {
    vault: String,
    pub injection: Injection,
    pub session_id: String,
    generation: u64,
    approval: Option<quorum::Authorization>,
    via_window: bool,
    evidence: Arc<body::Evidence>,
}

struct Dispatch<'a> {
    guard: DispatchGuard,
    alerts: Vec<anomalies::Alert>,
    reservation: Option<spend::Reservation<'a>>,
}

impl Dispatch<'_> {
    fn before_send(mut self) -> Option<Self> {
        if self.guard.revoked() {
            if let Some(reservation) = self.reservation.take() {
                reservation.cancel_unsent();
            }
            None
        } else {
            Some(self)
        }
    }
}

pub(crate) struct HoldNow {
    deadline: Instant,
    pub original: Injection,
    pub approval_id: String,
    rx: oneshot::Receiver<Option<quorum::Proof>>,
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
        let break_glass = opts
            .break_glass
            .then(|| break_glass::Verifier::open(creds, &state_dir))
            .transpose()?;
        check_credentials(&config, creds, opts.secret_store.as_deref())?;
        let writes = secret_changes::Writes::load(opts.secret_writer_dir.as_deref(), creds, state)?;
        check_metrics_token(&config, opts.metrics_bind.is_some())?;
        let metrics = metrics::Metrics::new(&config);
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map_err(|_| "cannot build the HTTP client".to_string())?;
        let interception = config
            .intercept_https
            .then(|| proxy::Authority::open(&state_dir))
            .transpose()?;
        let audit = Arc::new(AuditFile::open(state)?);
        let mut sessions = SessionStore::load(state)?;
        let (control, switch, cleanup) =
            crate::kill_switch::Control::console(state, opts.control_directory.as_deref())?;
        let canaries = opts.notifier.as_ref().map(|notifier| {
            let activate = Some(control.canary_pause(opts.activate));
            canary::Response::new(audit.clone(), notifier.clone(), activate)
        });
        check_canaries(&config, canaries.as_ref())?;
        if cleanup {
            sessions.stop_all(unix_now())?;
        }
        control.applied(&switch)?;
        let changes = sessions.reconcile(&config, None)?;
        let machines = machines::Machines::load(
            state_dir
                .try_clone()
                .map_err(|_| "cannot open machine state")?,
            &sessions,
        )?;
        let (oauth, dropped) = oauth::OAuthState::load(state_dir, creds, &config)?;
        let console = Self {
            break_glass,
            control,
            transition: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            before_dispatch: Mutex::new(None),
            #[cfg(test)]
            after_registration: Mutex::new(None),
            inner: Mutex::new(Inner {
                switch_failed: switch.incomplete,
                switch,
                dispatches: tokio::sync::watch::channel(()).0,
                generation: 0,
                trust_revision: 0,
                sessions,
                mcp: Default::default(),
                machines,
                connections: Default::default(),
                config: Arc::new(config),
                windows: Windows::default(),
                ssh_windows: ssh_windows::SshWindows::default(),
                always: always::Store::load(state)?,
                csrf: HashMap::new(),
                reveals: HashMap::new(),
                pending: HashMap::new(),
                abandoned: Vec::new(),
                secret_vote: None,
                secret_epoch: 0,
                #[cfg(test)]
                commit_hook: None,
                history: Vec::new(),
                rates: policy::Rates::default(),
                anomalies: anomalies::Tracker::default(),
                deny_log: HashMap::new(),
            }),
            reload_lock: Mutex::new(()),
            #[cfg(test)]
            after_load: Mutex::new(None),
            config_path: opts.config_path,
            metrics,
            metrics_on: opts.metrics_bind.is_some(),
            proxy_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(metrics::PROXY_LIMIT)),
            reporter: std::sync::OnceLock::new(),
            creds: creds.to_path_buf(),
            passkeys: crate::passkey::Passkeys::open(state, &opts.origin)?,
            origin: opts.origin,
            approval_wait: opts.schedule.wait(opts.approval_wait),
            schedule: opts.schedule,
            proxy_label: opts.proxy_label,
            http,
            interception,
            audit,
            canaries,
            _state_lock: state_lock,
            notifier: opts.notifier,
            secret_store: opts.secret_store,
            writes,
            oauth,
            proxy_up: AtomicBool::new(false),
        };
        let sinks = opts.audit_sinks.names();
        opts.audit_sinks.start(&console.audit)?;
        for (id, pruned) in changes {
            for (event, grants) in [
                ("grant_revoke", pruned.grants),
                ("grant_limited", pruned.limited),
            ] {
                for grant in grants {
                    console.audit(
                        event,
                        json!({
                            "id": id, "service": grant.service, "tool": grant.tool,
                            "by": "config", "why": "config_changed",
                        }),
                    );
                }
            }
        }
        console.audit.write(
            "start",
            json!({
                "origin": console.origin,
                "proxy": console.proxy_label,
                "metrics": opts.metrics_bind,
                "break_glass": opts.break_glass,
                "sinks": sinks,
            }),
        )?;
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
        self.config().vaults.iter().map(vault_view).collect()
    }

    /// The trust config in force now. A reload swaps it whole.
    pub(crate) fn config(&self) -> Arc<TrustConfig> {
        Arc::clone(&lock(&self.inner).config)
    }

    /// The trust file's top-level rules, as labels: name and action.
    pub fn global_rules(&self) -> Vec<String> {
        self.config().rules.iter().map(rule_label).collect()
    }

    pub fn sessions(&self) -> (Vec<SessionView>, Vec<SessionView>) {
        let now = unix_now();
        let inner = lock(&self.inner);
        let mut open = Vec::new();
        let mut closed = Vec::new();
        for session in inner.sessions.list() {
            let view = session_view(session, &inner.config, now);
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
        let inner = lock(&self.inner);
        inner
            .sessions
            .get(id)
            .map(|s| session_view(s, &inner.config, now))
    }

    /// Without a gate identity only unrestricted held calls are visible.
    /// Requested windows can only be decided on the gated page.
    pub fn approvals(&self) -> Vec<ApprovalView> {
        self.approvals_for("")
            .into_iter()
            .filter(|view| view.requested_minutes.is_none())
            .collect()
    }

    fn approvals_for(&self, by: &str) -> Vec<ApprovalView> {
        let inner = lock(&self.inner);
        let mut views: Vec<ApprovalView> = inner
            .pending
            .values()
            .filter(|pending| !pending.prompt.queued() && pending.visible(&inner.config, by))
            .map(|pending| pending_view(&inner, pending))
            .collect();
        for item in &inner.history {
            if inner
                .config
                .vault(&item.vault)
                .is_some_and(|v| v.approvers.allows(by, item.requires_voter))
                && item.previous_approvers.as_ref().is_none_or(|old| {
                    item.view.state == ApprovalState::Cancelled
                        && old.allows(by, item.requires_voter)
                })
            {
                views.push(item.view.clone());
            }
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

    /// A new session from the admin page. The token is kept for
    /// [`Console::take_reveal`], for the person who created it.
    pub fn create_session(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
    ) -> Result<String, OpError> {
        self.create_limited_session(label, by, vault, services, hours, spend::Limits::default())
    }

    pub fn create_session_with(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        picked: &Picked,
        hours: u64,
    ) -> Result<String, OpError> {
        let mut inner = lock(&self.inner);
        if label.is_empty() || label.chars().count() > 81 {
            return Err(OpError::invalid("the label must be 1 to 80 characters"));
        }
        let (session, token) = sessions::new_session_with_keys(
            &inner.config,
            label,
            by,
            vault,
            picked,
            hours,
            unix_now(),
        )
        .map_err(OpError::invalid)?;
        let (id, token) = self.insert_session(&mut inner, session, token, None)?;
        Ok(Self::save_reveal(&mut inner, by, id, token))
    }

    pub fn set_ssh_keys(&self, id: &str, by: &str, keys: &[String]) -> Result<(), OpError> {
        let listed = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            self.require_running(inner)?;
            quorum::authorize_change(inner, id, by)?;
            let config = Arc::clone(&inner.config);
            let mut listed = Vec::new();
            inner
                .sessions
                .update(id, |session| {
                    sessions::set_ssh_keys(&config, session, keys)?;
                    listed = session.ssh_keys.clone();
                    Ok(())
                })
                .map_err(OpError::invalid)?;
            inner.generation += 1;
            self.cancel_pending(inner, "ssh_keys_changed", |p| {
                p.session_id == id && matches!(p.request, PendingRequest::Ssh(_))
            });
            inner.ssh_windows.close(|session, key, _, _| {
                session == id && !listed.iter().any(|name| name == key)
            });
            listed
        };
        self.audit(
            "session_ssh_keys",
            json!({"id": id, "by": by, "ssh_keys": listed}),
        );
        Ok(())
    }

    pub fn always_listed(&self) -> Vec<always::AlwaysView> {
        let inner = lock(&self.inner);
        always::listed(&inner.config, inner.sessions.list(), &inner.always)
    }

    pub fn revoke_always(
        &self,
        vault: &str,
        kind: &str,
        name: &str,
        target: &str,
        session_id: Option<&str>,
        by: &str,
    ) -> Result<(), OpError> {
        if kind == "grant" {
            let Some(id) = session_id else {
                return Err(OpError::invalid("missing session"));
            };
            let tool = (!target.is_empty()).then_some(target);
            return self.revoke_grant(id, by, name, tool);
        }
        {
            let mut inner = lock(&self.inner);
            self.require_running(&inner)?;
            if inner
                .config
                .vault(vault)
                .is_none_or(|v| !v.approvers.allows(by, false))
            {
                return Err(OpError::invalid("not a vault approver"));
            }
            inner
                .always
                .add(always::Revoke {
                    vault: vault.to_string(),
                    kind: kind.to_string(),
                    name: name.to_string(),
                    target: target.to_string(),
                    by: by.to_string(),
                    unix: unix_now(),
                })
                .map_err(OpError::invalid)?;
            inner.generation += 1;
            let vault = vault.to_string();
            let kind = kind.to_string();
            let name = name.to_string();
            let target = target.to_string();
            self.cancel_pending(&mut inner, "always_revoked", |p| {
                if p.vault != vault {
                    return false;
                }
                match &p.request {
                    PendingRequest::Call(_) => match kind.as_str() {
                        "service" => p.service == name,
                        "tool" => {
                            p.service == name
                                && p.target.as_ref().and_then(|t| t.tool.as_deref())
                                    == Some(target.as_str())
                        }
                        _ => false,
                    },
                    PendingRequest::Ssh(held) => {
                        held.ask.key == name
                            && match (&held.ask.target, kind.as_str()) {
                                (ssh::SshTarget::Login { host, .. }, "ssh_host") => host == &target,
                                (ssh::SshTarget::Git { repo, .. }, "ssh_repo") => {
                                    config::path_matches(&target, repo)
                                        || repo == &target
                                }
                                _ => false,
                            }
                    }
                    PendingRequest::Elevation(_) => false,
                }
            });
        }
        self.audit(
            "always_revoke",
            json!({"vault": vault, "kind": kind, "name": name, "target": target, "by": by}),
        );
        Ok(())
    }

    pub fn ssh_windows(&self) -> Vec<SshWindowView> {
        let inner = lock(&self.inner);
        let now = Instant::now();
        let unix = unix_now();
        inner
            .ssh_windows
            .list()
            .into_iter()
            .filter(|(_, _, _, window)| window.until > now && window.until_unix > unix)
            .map(|(session_id, key, target, window)| SshWindowView {
                session_label: inner
                    .sessions
                    .get(&session_id)
                    .map(|s| s.label.clone())
                    .unwrap_or_default(),
                session_id,
                key,
                target: match target {
                    ssh_windows::SshWindowTarget::Login {
                        host_fingerprint,
                        user,
                    } => format!("{host_fingerprint} as {user}"),
                    ssh_windows::SshWindowTarget::Git { repo } => repo,
                },
                opened_unix: window.opened_unix,
                until_unix: window.until_unix,
                by: window.by,
            })
            .collect()
    }

    pub fn revoke_ssh_window(
        &self,
        session: &str,
        key: &str,
        target: &str,
        by: &str,
    ) -> Result<(), OpError> {
        let closed = {
            let mut inner = lock(&self.inner);
            let closed = inner.ssh_windows.close(|id, have_key, have, _| {
                id == session
                    && have_key == key
                    && match have {
                        ssh_windows::SshWindowTarget::Login {
                            host_fingerprint,
                            user,
                        } => format!("{host_fingerprint} as {user}") == target,
                        ssh_windows::SshWindowTarget::Git { repo } => repo == target,
                    }
            });
            if closed.is_empty() {
                return Err(OpError::invalid("no window is open for that"));
            }
            inner.generation += 1;
            closed
        };
        for (session, key, target, window) in closed {
            self.audit(
                "window_revoke",
                json!({
                    "session": session,
                    "ssh_key": key,
                    "target": match target {
                        ssh_windows::SshWindowTarget::Login { host_fingerprint, user } => {
                            format!("{host_fingerprint} as {user}")
                        }
                        ssh_windows::SshWindowTarget::Git { repo } => repo,
                    },
                    "until": window.until_unix,
                    "approval": window.approval,
                    "by": by,
                    "why": "revoked",
                }),
            );
        }
        Ok(())
    }

    fn create_limited_session(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
        limits: spend::Limits,
    ) -> Result<String, OpError> {
        let mut inner = lock(&self.inner);
        let (id, token) =
            self.new_session(&mut inner, label, by, vault, services, hours, limits)?;
        Ok(Self::save_reveal(&mut inner, by, id, token))
    }

    fn create_template_session(
        &self,
        by: &str,
        vault: &str,
        name: &str,
        revision: u64,
    ) -> Result<String, OpError> {
        let mut inner = lock(&self.inner);
        let config = Arc::clone(&inner.config);
        let template = config
            .vault(vault)
            .filter(|v| revision == inner.trust_revision && v.approvers.allows(by, false))
            .and_then(|v| v.session_templates.iter().find(|t| t.name == name))
            .ok_or_else(|| OpError::invalid("Session template unavailable. Reload the page."))?;
        if self.break_glass.is_some() && template.has_standing_allow() {
            return Err(OpError::invalid(
                "Standing allow grants disabled during break-glass mode.",
            ));
        }
        let (session, token) =
            sessions::from_template(&config, vault, template, by).map_err(OpError::invalid)?;
        let (id, token) = self.insert_session(&mut inner, session, token, Some(template))?;
        Ok(Self::save_reveal(&mut inner, by, id, token))
    }

    fn save_reveal(inner: &mut Inner, by: &str, id: String, token: Zeroizing<String>) -> String {
        inner.reveals.insert(
            id.clone(),
            Reveal {
                token,
                email: by.to_string(),
                issued: Instant::now(),
            },
        );
        id
    }

    /// A new session from the admin CLI. The token is returned once, here,
    /// and is not kept.
    pub fn create_session_with_token(
        &self,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
    ) -> Result<(String, Zeroizing<String>), OpError> {
        self.new_session(
            &mut lock(&self.inner),
            label,
            by,
            vault,
            services,
            hours,
            spend::Limits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_session(
        &self,
        inner: &mut Inner,
        label: &str,
        by: &str,
        vault: &str,
        services: &[String],
        hours: u64,
        limits: spend::Limits,
    ) -> Result<(String, Zeroizing<String>), OpError> {
        if label.is_empty() || label.chars().count() > 81 {
            return Err(OpError::invalid("the label must be 1 to 80 characters"));
        }
        let (mut session, token) =
            sessions::new_session(&inner.config, label, by, vault, services, hours, unix_now())
                .map_err(OpError::invalid)?;
        if !limits.empty() {
            session.spend = limits
                .tighten(inner.config.vault(vault).and_then(|v| v.session_spend))
                .map_err(OpError::invalid)?;
        }
        self.insert_session(inner, session, token, None)
    }

    /// All issuers hold the same lock from authorization through insertion.
    /// Only the web session form adds a token to the reveal cache.
    fn insert_session(
        &self,
        inner: &mut Inner,
        mut session: Session,
        token: String,
        template: Option<&config::SessionTemplate>,
    ) -> Result<(String, Zeroizing<String>), OpError> {
        self.require_running(inner)?;
        if session.spend.is_none() {
            session.spend = inner
                .config
                .vault(&session.vault)
                .and_then(|v| v.session_spend)
                .map(spend::Budget::new);
        }
        let id = session.id.clone();
        let token = Zeroizing::new(token);
        let mut fields = json!({
            "id": id, "label": session.label, "by": session.started_by,
            "machine": session.machine_id, "vault": session.vault,
            "services": session.services, "ssh_keys": session.ssh_keys, "ends_unix": session.ends_unix,
        });
        if let Some(template) = template {
            fields["template"] = json!(template.name);
            fields["grants"] = json!(template.grants);
        }
        // Record authorization before changing state. An unwritable audit log
        // must not leave a new active session or disclose a token.
        self.audit
            .write("session_authorized", fields.clone())
            .map_err(|_| OpError::failed("cannot audit session creation"))?;
        let result = if session.machine_id.is_some() {
            inner.machines.issue(&mut inner.sessions, session)
        } else {
            inner.sessions.insert(session).map_err(OpError::failed)
        };
        if let Err(err) = result {
            self.audit("session_create_failed", json!({"id": id}));
            return Err(err);
        }
        self.audit("session_create", fields);
        Ok((id, token))
    }

    /// The session token, once, for the approver who created it.
    pub fn take_reveal(&self, id: &str, email: &str) -> Option<String> {
        let mut inner = lock(&self.inner);
        self.require_running(&inner).ok()?;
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
            basis: None,
        };
        let closed = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            self.require_running(inner)?;
            quorum::authorize_change(inner, id, by)?;
            let config = Arc::clone(&inner.config);
            inner
                .sessions
                .update(id, |session| sessions::apply_grant(&config, session, grant))
                .map_err(OpError::invalid)?;
            inner.generation += 1;
            self.cancel_partial(inner, id, "grant_changed", |name| name == service);
            close_for_grant(&mut inner.windows, id, service, tool.as_deref())
        };
        self.audit(
            "grant",
            json!({
                "id": id,
                "by": by,
                "service": service,
                "tool": tool,
                "permission": permission_name(permission),
            }),
        );
        self.audit_closed(&closed, "window_revoke", by, "grant");
        Ok(())
    }

    pub fn revoke_grant(
        &self,
        id: &str,
        by: &str,
        service: &str,
        tool: Option<&str>,
    ) -> Result<(), OpError> {
        let closed = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            quorum::authorize_change(inner, id, by)?;
            inner
                .sessions
                .update(id, |session| sessions::revoke_grant(session, service, tool))
                .map_err(OpError::invalid)?;
            inner.generation += 1;
            self.cancel_partial(inner, id, "grant_revoked", |name| name == service);
            close_for_grant(&mut inner.windows, id, service, tool)
        };
        self.audit(
            "grant_revoke",
            json!({"id": id, "by": by, "service": service, "tool": tool}),
        );
        self.audit_closed(&closed, "window_revoke", by, "grant");
        Ok(())
    }

    pub fn set_services(&self, id: &str, by: &str, services: &[String]) -> Result<(), OpError> {
        self.change_services(id, by, |_| Ok(services.to_vec()))
    }

    /// Add services from the session's vault. One already listed is kept.
    pub fn add_services(&self, id: &str, by: &str, services: &[String]) -> Result<(), OpError> {
        self.change_services(id, by, |have| {
            let mut next = have.to_vec();
            next.extend(services.iter().cloned());
            Ok(next)
        })
    }

    /// Take services off the session, with their grants and windows.
    pub fn remove_services(&self, id: &str, by: &str, services: &[String]) -> Result<(), OpError> {
        self.change_services(id, by, |have| {
            if let Some(missing) = services.iter().find(|name| !have.contains(name)) {
                return Err(format!("{missing} is not in this session"));
            }
            Ok(have
                .iter()
                .filter(|name| !services.contains(name))
                .cloned()
                .collect())
        })
    }

    fn change_services(
        &self,
        id: &str,
        by: &str,
        pick: impl FnOnce(&[String]) -> Result<Vec<String>, String>,
    ) -> Result<(), OpError> {
        let (listed, closed) = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            self.require_running(inner)?;
            quorum::authorize_change(inner, id, by)?;
            let config = Arc::clone(&inner.config);
            let mut listed = Vec::new();
            inner
                .sessions
                .update(id, |session| {
                    let next = pick(&session.services)?;
                    sessions::set_services(&config, session, &next)?;
                    listed = session.services.clone();
                    Ok(())
                })
                .map_err(OpError::invalid)?;
            inner.generation += 1;
            let removed = inner.mcp.retain_services(id, &listed);
            // A removal invalidates calls to *other* members of that same
            // approved set, but not calls on unaffected connections.
            if !removed.is_empty() {
                self.cancel_pending(inner, "service_removed", |p| {
                    matches!(p.mcp(), Some(proxy::mcp::Operation::Http { connection }) if removed.contains(connection))
                });
            }
            self.cancel_partial(inner, id, "service_removed", |name| {
                !listed.iter().any(|s| s == name)
            });
            let closed = inner
                .windows
                .close(|session, target, _| session == id && !listed.contains(&target.service));
            (listed, closed)
        };
        self.audit(
            "session_services",
            json!({"id": id, "by": by, "services": listed}),
        );
        self.audit_closed(&closed, "window_revoke", by, "services");
        Ok(())
    }

    pub fn set_hours(&self, id: &str, by: &str, hours: u64) -> Result<(), OpError> {
        let now = unix_now();
        {
            let mut inner = lock(&self.inner);
            self.require_running(&inner)?;
            quorum::authorize_change(&inner, id, by)?;
            let expired = inner.sessions.get(id).is_some_and(|s| !s.is_open(now));
            inner
                .sessions
                .update(id, |session| sessions::set_hours(session, hours, now))
                .map_err(OpError::invalid)?;
            self.cancel_pending(&mut inner, "session_edited", |p| {
                p.session_id == id && p.is_elevation()
            });
            if expired {
                inner.mcp.retain_services(id, &[]);
                self.cancel_pending(&mut inner, "session_ended", |p| {
                    p.session_id == id && (p.step_up.is_some() || p.mcp().is_some())
                });
                // Reopening an expired session before housekeeping must not
                // revive a window after the session was shortened.
                let closed = inner.windows.close(|session, _, _| session == id);
                self.audit_closed(&closed, "window_end", by, "session_expired");
                inner.anomalies.remove(id);
            }
            inner.generation += 1;
        }
        self.audit(
            "session_expiry",
            json!({"id": id, "by": by, "hours": hours}),
        );
        Ok(())
    }

    pub fn stop_session(&self, id: &str, by: &str) -> Result<(), OpError> {
        self.stop_locked(&mut lock(&self.inner), id, by)
    }

    // Only a run's own token can end it on the issuer listener. The machine
    // link and source are set together by issue_machine, never by the caller.
    fn end_run(&self, token: &str) -> Result<(), OpError> {
        let mut inner = lock(&self.inner);
        let session = inner
            .sessions
            .find_token(token)
            .filter(|s| {
                s.machine_id
                    .as_ref()
                    .is_some_and(|id| s.started_by == format!("run:{id}"))
            })
            .ok_or_else(|| OpError::invalid("run session refused"))?;
        if session.stopped {
            return Ok(());
        }
        let id = session.id.clone();
        self.stop_locked(&mut inner, &id, "run")
    }

    fn stop_locked(&self, inner: &mut Inner, id: &str, by: &str) -> Result<(), OpError> {
        inner
            .sessions
            .update(id, |session| sessions::stop(session, unix_now()))
            .map_err(OpError::invalid)?;
        self.cancel_pending(inner, "session_ended", |p| p.session_id == id);
        let closed = self.close_session_access(inner, id);
        self.audit("session_end", json!({"id": id, "by": by}));
        self.audit_closed(&closed, "window_revoke", by, "session_end");
        Ok(())
    }

    fn close_session_access(&self, inner: &mut Inner, id: &str) -> Vec<Closed> {
        inner.generation += 1;
        inner.mcp.retain_services(id, &[]);
        inner.anomalies.remove(id);
        inner.ssh_windows.close(|session, _, _, _| session == id);
        inner.windows.close(|session, _, _| session == id)
    }

    /// Open approval windows, the one that ends first first.
    pub fn windows(&self) -> Vec<WindowView> {
        let inner = lock(&self.inner);
        let now = Instant::now();
        let unix = unix_now();
        inner
            .windows
            .list()
            .into_iter()
            .filter(|(_, _, window)| window.until > now && window.until_unix > unix)
            .map(|(session_id, target, window)| WindowView {
                session_label: inner
                    .sessions
                    .get(&session_id)
                    .map(|s| s.label.clone())
                    .unwrap_or_default(),
                session_id,
                service: target.service,
                tool: target.tool,
                opened_unix: window.opened_unix,
                until_unix: window.until_unix,
                by: window.by,
            })
            .collect()
    }

    /// Tests: let every approval window run out now.
    #[cfg(test)]
    pub(crate) fn end_windows_now(&self) {
        lock(&self.inner).windows.end_all_now();
    }

    /// Close one approval window before it ends.
    pub fn revoke_window(&self, session: &str, target: &Target, by: &str) -> Result<(), OpError> {
        let closed = {
            let mut inner = lock(&self.inner);
            let closed = inner
                .windows
                .close(|id, have, _| id == session && have == target);
            if closed.is_empty() {
                return Err(OpError::invalid("no window is open for that"));
            }
            inner.generation += 1;
            closed
        };
        self.audit_closed(&closed, "window_revoke", by, "revoked");
        Ok(())
    }

    fn audit_closed(&self, closed: &[Closed], event: &str, by: &str, why: &str) {
        for item in closed {
            self.audit(
                event,
                json!({
                    "session": item.session,
                    "service": item.target.service,
                    "tool": item.target.tool,
                    "until": item.window.until_unix,
                    "approval": item.window.approval,
                    "by": by,
                    "why": why,
                }),
            );
        }
    }

    /// Approve once (`allow`) or deny. See [`Console::approve`] for the
    /// other ways to approve.
    pub fn decide_approval(&self, id: &str, by: &str, allow: bool) -> Result<(), OpError> {
        if allow {
            self.approve(id, by, ApproveMode::Once)
        } else {
            self.deny(id, by)
        }
    }

    fn count_outcome(&self, pending: &Pending, outcome: &str) {
        use crate::schedule::Outcome;
        self.schedule.record(
            match outcome {
                "approved" => Outcome::Approved,
                "denied" => Outcome::Denied,
                _ => Outcome::Expired,
            },
            pending.public_label.then_some(&pending.service),
        );
        self.metrics
            .settled(&pending.deadline, pending.wait, outcome);
    }

    pub fn deny(&self, id: &str, by: &str) -> Result<(), OpError> {
        let mut inner = lock(&self.inner);
        self.check_live(&mut inner, id, by)?;
        let pending = inner.pending.remove(id).expect("checked under lock");
        let logged = self.audit_required("deny", decision_fields(id, by, &pending));
        // Even an audit failure must not leave a denied call approvable.
        self.count_outcome(&pending, "denied");
        record(&mut inner, &pending, ApprovalState::Denied, None, by);
        pending.request.deny();
        logged
    }

    /// Release a held call. A window or a remembered grant also covers
    /// later calls from the session to the same service and tool, and is
    /// offered only when the call maps to one (`standing`).
    pub fn approve(&self, id: &str, by: &str, mode: ApproveMode) -> Result<(), OpError> {
        self.approve_with(id, by, mode, None)
    }

    fn approve_with(
        &self,
        id: &str,
        by: &str,
        mode: ApproveMode,
        answer: Option<crate::passkey::Answer<'_>>,
    ) -> Result<(), OpError> {
        if let ApproveMode::Window { minutes } = mode
            && !(1..=windows::MAX_MINUTES).contains(&minutes)
        {
            return Err(OpError::invalid(format!(
                "minutes must be 1 to {}",
                windows::MAX_MINUTES
            )));
        }
        let (session, opened, remembered, closed, ssh_opened) = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            self.require_running(inner)?;
            let mut window = None;
            let mut remember = None;
            let mut closed = Vec::new();
            self.check_live(inner, id, by)?;
            let ssh_hold = matches!(inner.pending[id].request, PendingRequest::Ssh(_));
            if ssh_hold && mode == ApproveMode::Remember {
                return Err(OpError::invalid(
                    "SSH signatures cannot be remembered as an always grant",
                ));
            }
            let call_fields = match &inner.pending[id].request {
                PendingRequest::Call(call) => {
                    Some((call.method.clone(), call.host.clone(), call.path.clone(), Arc::clone(&call.evidence)))
                }
                PendingRequest::Ssh(_) => None,
                PendingRequest::Elevation(_) => {
                    return Err(OpError::invalid(
                        "use the requested duration on the approval page",
                    ));
                }
            };
            let standing = if mode == ApproveMode::Once {
                None
            } else if ssh_hold {
                let Some(pending) = inner.pending.get(id) else {
                    return Err(OpError::invalid("unknown approval"));
                };
                let Some(basis) = pending.basis.clone() else {
                    return Err(OpError::invalid(
                        "this signature can only be approved once",
                    ));
                };
                Some((pending.session_id.clone(), None, basis))
            } else {
                let Some(pending) = inner.pending.get(id) else {
                    return Err(OpError::invalid("unknown approval"));
                };
                let session_id = pending.session_id.clone();
                let (target, basis) = match (&pending.target, &pending.basis) {
                    (Some(target), Some(basis)) => (target.clone(), basis.clone()),
                    _ => {
                        return Err(OpError::invalid(
                            "this call can only be approved once: an approval rule holds it, or it does not map to one tool",
                        ));
                    }
                };
                let (method, host, path, evidence) = call_fields.clone().expect("call");
                // Recheck the session too: a later grant of never must not
                // be overwritten by remembering an older prompt.
                let fits = inner.sessions.get(&session_id).is_some_and(|session| {
                    let (_, _, held) = decide_now(
                        inner,
                        session,
                        &method,
                        &host,
                        &path,
                        Some(&evidence),
                        unix_now(),
                    );
                    held.is_some_and(|h| {
                        h.target.as_ref() == Some(&target) && h.basis.as_ref() == Some(&basis)
                    })
                });
                if !fits {
                    return Err(OpError::invalid(
                        "the trust config changed since this call arrived; approve it once",
                    ));
                }
                Some((session_id, Some(target), basis))
            };
            let Some(fields) = self.vote(inner, id, by, mode, answer)? else {
                return Ok(());
            };
            let mut ssh_window = None;
            if let Some((session_id, target, basis)) = standing {
                match mode {
                    ApproveMode::Window { minutes } => {
                        let now_unix = unix_now();
                        let secs = u64::from(minutes) * 60;
                        let candidate = Window {
                            approval: id.to_owned(),
                            basis,
                            until: Instant::now() + Duration::from_secs(secs),
                            until_unix: now_unix.saturating_add(secs),
                            opened_unix: now_unix,
                            by: by.to_string(),
                        };
                        if let Some(target) = target {
                            window = Some((target, candidate, minutes));
                        } else if let PendingRequest::Ssh(held) = &inner.pending[id].request {
                            ssh_window = Some((
                                session_id,
                                held.ask.key.clone(),
                                ssh::window_target(&held.ask),
                                candidate,
                                minutes,
                            ));
                        }
                    }
                    ApproveMode::Remember => {
                        let Some(target) = target else {
                            return Err(OpError::invalid(
                                "SSH signatures cannot be remembered as an always grant",
                            ));
                        };
                        let grant = Grant {
                            service: target.service.clone(),
                            tool: target.tool.clone(),
                            permission: Permission::Always,
                            basis: None,
                        };
                        let Ok(candidate) =
                            inner
                                .sessions
                                .prepare_remember(&inner.config, &session_id, grant)
                        else {
                            self.cancel_pending(inner, "remember_save_failed", |p| p.id == id);
                            return Err(OpError::failed("could not save the remembered grant"));
                        };
                        remember = Some((target, candidate));
                    }
                    ApproveMode::Once => {}
                }
            }
            self.check_commit(inner, id, quorum::Stage::Prepared)?;
            if let Err(err) = self.audit_required("approve", fields) {
                self.cancel_pending(inner, "completion_audit_failed", |p| p.id == id);
                return Err(err);
            }
            self.check_commit(inner, id, quorum::Stage::Audited)?;
            if let Some((_, candidate)) = &mut remember {
                if candidate.install().is_err() {
                    self.cancel_pending(inner, "remember_publish_failed", |p| p.id == id);
                    return Err(OpError::failed("could not publish the remembered grant"));
                }
                self.check_commit(inner, id, quorum::Stage::Installed)?;
            }

            // Commit under the same lock the proxy needs to redeem the proof.
            // No blocking I/O between the final check and publication. A lost
            // waiter leaves the staged grant uncommitted and rolls it back.
            let pending = inner.pending.get_mut(id).expect("checked under lock");
            let proof = match &pending.request {
                PendingRequest::Call(call) => quorum::Proof {
                    vault: pending.vault.clone(),
                    evidence: Arc::clone(&call.evidence),
                    id: pending.id.clone(),
                    session_id: pending.session_id.clone(),
                    method: call.method.clone(),
                    host: call.host.clone(),
                    path: call.path.clone(),
                    revision: inner.trust_revision,
                    deadline: pending.deadline,
                },
                PendingRequest::Ssh(held) => quorum::Proof {
                    vault: pending.vault.clone(),
                    evidence: Arc::new(body::Evidence::default()),
                    id: pending.id.clone(),
                    session_id: pending.session_id.clone(),
                    method: held.ask.target.method().to_string(),
                    host: held.ask.target.host().to_string(),
                    path: held.ask.target.path().to_string(),
                    revision: inner.trust_revision,
                    deadline: pending.deadline,
                },
                PendingRequest::Elevation(_) => unreachable!("checked under lock"),
            };
            let sent = match &mut pending.request {
                PendingRequest::Call(call) => call.tx.take().expect("live waiter").send(Some(proof)),
                PendingRequest::Ssh(held) => held.tx.take().expect("live waiter").send(Some(proof)),
                PendingRequest::Elevation(_) => unreachable!("checked under lock"),
            };
            if sent.is_err() {
                self.cancel_pending(inner, "request_ended", |p| p.id == id);
                return Err(OpError::invalid("approval no longer live"));
            }
            let pending = inner.pending.remove(id).expect("checked under lock");
            let session = pending.session_id.clone();
            let ssh_opened = if let Some((session_id, key, target, window, minutes)) = ssh_window {
                let label = match &target {
                    ssh_windows::SshWindowTarget::Login {
                        host_fingerprint,
                        user,
                    } => format!("{host_fingerprint} as {user}"),
                    ssh_windows::SshWindowTarget::Git { repo } => repo.clone(),
                };
                let until = window.until_unix;
                inner.ssh_windows.open(&session_id, &key, target, window);
                Some((session_id, key, label, until, minutes))
            } else {
                None
            };
            let opened = window.map(|(target, window, minutes)| {
                let until = window.until_unix;
                self.cancel_elevations(inner, &session, &target);
                closed.extend(inner.windows.open(&session, target.clone(), window));
                (target, until, minutes)
            });
            if let Some((target, candidate)) = &mut remember {
                candidate.commit(&mut inner.sessions);
                inner.generation += 1;
                self.cancel_elevations(inner, &session, target);
                closed = close_for_grant(
                    &mut inner.windows,
                    &session,
                    &target.service,
                    target.tool.as_deref(),
                );
            }
            self.count_outcome(&pending, "approved");
            record(inner, &pending, ApprovalState::Approved, Some(mode), by);
            // The decision has committed. Serialize the unlink, directory
            // sync and directory-lock release with every later session writer.
            let remembered = remember
                .map(|(target, candidate)| (target, candidate.retire(&mut inner.sessions, id)));
            (session, opened, remembered, closed, ssh_opened)
        };
        if let Some((target, until, minutes)) = opened {
            self.audit(
                "window_open",
                json!({
                    "session": session,
                    "service": target.service,
                    "tool": target.tool,
                    "minutes": minutes,
                    "until": until,
                    "by": by,
                    "approval": id,
                }),
            );
        }
        if let Some((session_id, key, target, until, minutes)) = ssh_opened {
            self.audit(
                "window_open",
                json!({
                    "session": session_id,
                    "ssh_key": key,
                    "target": target,
                    "minutes": minutes,
                    "until": until,
                    "by": by,
                    "approval": id,
                }),
            );
        }
        if let Some((target, cleanup)) = remembered {
            if let Err(failure) = cleanup {
                let reason = failure.reason();
                eprintln!(
                    "boopie: session writes paused after approval {id} ({reason}); check storage and restart the console"
                );
                self.audit(
                    "remember_cleanup_failed",
                    json!({"id": id, "reason": reason}),
                );
            }
            self.audit(
                "grant",
                json!({
                    "id": session,
                    "by": by,
                    "service": target.service,
                    "tool": target.tool,
                    "permission": "always",
                    "approval": id,
                }),
            );
        }
        self.audit_closed(
            &closed,
            "window_revoke",
            by,
            if matches!(mode, ApproveMode::Window { .. }) {
                "replaced"
            } else {
                "grant"
            },
        );
        Ok(())
    }

    pub(crate) fn note_timeout(&self, id: &str) {
        self.timeout_locked(&mut lock(&self.inner), id);
    }

    fn timeout_locked(&self, inner: &mut Inner, id: &str) {
        let Some(pending) = inner.pending.remove(id) else {
            return;
        };
        self.count_outcome(&pending, "timed out");
        record(inner, &pending, ApprovalState::TimedOut, None, "");
        self.audit("approval_timeout", decision_fields(id, "", &pending));
    }

    fn check_live(&self, inner: &mut Inner, id: &str, by: &str) -> Result<(), OpError> {
        let Some(pending) = inner
            .pending
            .get(id)
            .filter(|p| !p.prompt.queued() && p.visible(&inner.config, by))
        else {
            return Err(OpError::invalid("unknown approval"));
        };
        if pending.deadline <= Instant::now() {
            self.timeout_locked(inner, id);
            return Err(OpError::invalid("approval expired"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn start_request(
        &self,
        token: &str,
        method: &str,
        host: &str,
        path: &str,
        client_query: &str,
        body: &[u8],
    ) -> Start {
        let mut matched = None;
        let body = preview::Body {
            bytes: body,
            headers: &[("content-type".into(), "application/json".into())],
        };
        self.start_inner(
            token,
            false,
            method,
            host,
            path,
            client_query,
            body,
            None,
            None,
            &mut matched,
        )
    }

    /// [`Console::start_request`], and the series the call's outcome is
    /// counted in: its vault and service, once the policy names one.
    fn start_metered(&self, call: &proxy::Request) -> (Start, &metrics::ServiceMetrics) {
        let mut matched = None;
        let start = self.start_inner(
            &call.token,
            call.process_bound,
            &call.method,
            &call.host,
            &call.path,
            &call.query,
            preview::Body {
                bytes: &call.body,
                headers: &call.headers,
            },
            call.binding.as_ref(),
            call.mcp.as_ref(),
            &mut matched,
        );
        let series = match &matched {
            Some((vault, service)) => self.metrics.matched(vault, service.as_deref()),
            None => &self.metrics.unmatched,
        };
        (start, series)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        &self,
        token: &str,
        process_bound: bool,
        method: &str,
        host: &str,
        path: &str,
        client_query: &str,
        body: preview::Body<'_>,
        binding: Option<&Arc<TrustConfig>>,
        mcp: Option<&proxy::mcp::Exchange>,
        matched: &mut Option<(String, Option<String>)>,
    ) -> Start {
        let input = body::Input {
            bytes: body.bytes,
            json: proxy::json_representation(body.headers),
            has_query: !client_query.is_empty(),
        };
        let call = policy::Query {
            method,
            host,
            path,
            now: unix_now(),
            approved: false,
            standing: false,
            evidence: None,
        };
        let snapshot = if input.json && !input.bytes.is_empty() {
            let inner = lock(&self.inner);
            inner
                .sessions
                .find_proxy(token, process_bound)
                .map(|s| (Arc::clone(&inner.config), s.clone()))
        } else {
            None
        };
        let metered_request = snapshot.as_ref().is_some_and(|(config, session)| {
            config.vault(&session.vault).is_some_and(|v| {
                v.services
                    .iter()
                    .any(|s| s.host == host && s.spend.is_some())
            }) && spend::supported(method, client_query, &body)
        });
        let mut evidence = snapshot.map_or_else(body::Evidence::default, |(config, session)| {
            policy::inspect(&config, &session, call, input)
        });
        evidence.mcp = mcp.map(|rpc| rpc.operation.clone());
        let evidence = Arc::new(evidence);
        // Reauthenticate and use current policy after unlocked inspection.
        let mut inner = lock(&self.inner);
        if self.require_running(&inner).is_err() {
            return Start::Stop(deny_stop(403, "releases paused".into()));
        }
        let Some(session) = inner.sessions.find_proxy(token, process_bound).cloned() else {
            drop(inner);
            self.audit_throttled(
                "proxy_deny",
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
        // A CONNECT authorized a specific service and scheme. Never apply a
        // new definition to that connection, even after waiting for approval.
        let query = policy::Query {
            evidence: Some(&evidence),
            now: unix_now(),
            ..call
        };
        if binding.is_some_and(|config| !Arc::ptr_eq(config, &inner.config)) {
            drop(inner);
            return Start::Stop(self.refusal(
                &session.id,
                &session.vault,
                query,
                None,
                None,
                deny_stop(403, "service configuration changed".into()),
            ));
        }
        let config = Arc::clone(&inner.config);
        let (verdict, why, held) = decide_with_windows(&inner, &session, query, Some(&inner.rates));
        *matched = Some((session.vault.clone(), why.service.clone()));
        if let (Some(op), Some(service)) = (&evidence.mcp, &why.service)
            && !inner.mcp.permits(op, &session.id, service)
        {
            return Start::Stop(deny_stop(403, "MCP session unavailable".into()));
        }
        if let Verdict::Hold(injection) | Verdict::Forward(injection) = &verdict
            && injection.spend.is_some()
            && !metered_request
        {
            drop(inner);
            return Start::Stop(self.refusal(
                &session.id,
                &session.vault,
                query,
                Some(&why),
                None,
                Stop {
                    status: 400,
                    message: "metered calls require non-streaming JSON POST without a query".into(),
                    retry_after: None,
                    decision: Decision::BadRequest,
                },
            ));
        }
        let window_until = match (&verdict, &held) {
            (Verdict::Forward(_), Some(held)) => held.window_until,
            _ => None,
        };
        match verdict {
            Verdict::Forward(injection) => {
                if let Some(limit) = policy::commit(&config, &session, query, &mut inner.rates) {
                    drop(inner);
                    let why = why.rate_limited(&limit);
                    return Start::Stop(self.refusal(
                        &session.id,
                        &session.vault,
                        query,
                        Some(&why),
                        None,
                        rate_stop(limit),
                    ));
                }
                let generation = inner.generation;
                let session_id = session.id.clone();
                let service = injection.service.clone();
                drop(inner);
                let mut fields = json!({
                    "session": session_id, "vault": session.vault,
                    "service": service,
                    "method": method,
                    "host": host,
                    "path": path,
                });
                if let Some(until) = window_until {
                    fields["window_until"] = json!(until);
                }
                if let Some(proxy::mcp::Operation::Call { tool, .. }) = &evidence.mcp {
                    fields["tool"] = json!(tool);
                }
                self.audit("proxy_forward", fields);
                Start::Forward(ForwardNow {
                    vault: session.vault,
                    injection,
                    session_id,
                    generation,
                    approval: None,
                    via_window: window_until.is_some(),
                    evidence,
                })
            }
            Verdict::Hold(injection) => {
                let Some(prompt) = self.schedule.start() else {
                    drop(inner);
                    self.schedule.record(crate::schedule::Outcome::Denied, None);
                    self.metrics.denied.inc();
                    self.audit_throttled("proxy_deny", &format!("{session_id}\tquiet", session_id = session.id),
                        json!({"session":session.id, "vault":session.vault, "message":"quiet hours"}));
                    return Start::Stop(deny_stop(403, "quiet hours".into()));
                };
                if let Err(stop) = inner.check_capacity(&session.id) {
                    return Start::Stop(stop);
                }
                let (target, basis) = held.map_or((None, None), |h| (h.target, h.basis));
                let (tx, rx) = oneshot::channel();
                let id = random_hex(16);
                let body_len = body.bytes.len();
                let body_sha256 = body_sha256(body.bytes);
                let preview = match mcp {
                    Some(rpc) => Some(rpc.preview.clone()),
                    None => body.preview(),
                };
                let summary = preview
                    .as_deref()
                    .map(|s| format!("\n{}", preview::shorten(s, 200)))
                    .unwrap_or_default();
                let query = placement::client_query(&injection.credential.placement, client_query);
                let query = query.as_ref();
                let service = config
                    .service(&session.vault, &injection.service)
                    .expect("matched service");
                // A single connection prompt must meet every included
                // service's requirements, not just the displayed anchor's.
                let mut two_person = service.two_person;
                let mut step_up = service.step_up;
                if let Some(proxy::mcp::Operation::HttpConnect(names)) = &evidence.mcp {
                    for name in names {
                        let member = config.service(&session.vault, name).expect("checked scope");
                        two_person |= member.two_person;
                        step_up |= member.step_up;
                    }
                }
                let wait = Instant::now() + self.approval_wait;
                let deadline = evidence
                    .mcp
                    .as_ref()
                    .map_or(wait, |op| inner.mcp.deadline(op, wait));
                let mut pending = Pending {
                    prompt,
                    public_label: false,
                    vault: session.vault.clone(),
                    two_person,
                    step_up: step_up.then(crate::passkey::StepUp::default),
                    first: None,
                    id: id.clone(),
                    session_id: session.id.clone(),
                    session_label: session.label.clone(),
                    service: injection.service.clone(),
                    request: PendingRequest::Call(HeldCall {
                        method: method.to_string(),
                        host: host.to_string(),
                        path: path.to_string(),
                        query: query.to_string(),
                        body_len,
                        body_sha256: body_sha256.clone(),
                        preview,
                        evidence: Arc::clone(&evidence),
                        tx: Some(tx),
                    }),
                    target,
                    basis,
                    wait: self.approval_wait,
                    deadline,
                    #[cfg(test)]
                    expire_during_vote: false,
                };
                let session_id = session.id.clone();
                let protected = pending.protected(&config);
                pending.public_label = !protected;
                inner.pending.insert(id.clone(), pending);
                self.metrics.requested.inc();
                if !prompt.queued()
                    && let Some(notifier) = &self.notifier
                {
                    // The notifier may be shared across vaults. Keep protected
                    // request details on the gate-authorized page only.
                    let body = if protected {
                        "Open the approval page to review the request.".into()
                    } else {
                        let mut shown = redact_url_text(path);
                        if !query.is_empty() {
                            shown.push('?');
                            shown.push_str(&redact_url_text(query));
                        }
                        format!(
                            "{} wants {method} {host}{shown} ({}), body {body_len} bytes, sha256 {body_sha256}{summary}",
                            session.label, injection.service
                        )
                    };
                    notifier.send(Push {
                        title: "boopie: approval needed".into(),
                        body,
                        priority: Priority::High,
                        click: Some(format!("{}/approvals/{id}", self.origin)),
                    });
                }
                drop(inner);
                self.audit(
                    "approval_request",
                    json!({
                        "id": id,
                        "session": session_id, "vault": session.vault,
                        "service": injection.service,
                        "method": method,
                        "host": host,
                        "path": path,
                    }),
                );
                Start::Hold(HoldNow {
                    deadline,
                    original: injection,
                    approval_id: id,
                    rx,
                })
            }
            Verdict::Deny { status, message } => {
                drop(inner);
                // The canary event replaces the usual refusal audit, which
                // would include the caller's URL and throttle repeat hits.
                if let Some(action) = why.canary {
                    if let (Some(response), Some(service)) = (&self.canaries, &why.service) {
                        response.fire(
                            action,
                            Hit::Service {
                                session: &session.id,
                                service,
                            },
                        );
                    }
                    return Start::Stop(deny_stop(status, message));
                }
                Start::Stop(self.refusal(
                    &session.id,
                    &session.vault,
                    query,
                    Some(&why),
                    None,
                    deny_stop(status, message),
                ))
            }
            Verdict::RateLimited(limit) => {
                drop(inner);
                Start::Stop(self.refusal(
                    &session.id,
                    &session.vault,
                    query,
                    Some(&why),
                    None,
                    rate_stop(limit),
                ))
            }
        }
    }

    #[cfg(test)]
    fn release_request(&self, id: &str, proof: quorum::Proof) -> Result<ForwardNow, Stop> {
        self.release_bound(id, proof, None, None)
    }

    /// Consume the unique result of this call's approval, then recheck all denials.
    fn release_bound(
        &self,
        id: &str,
        proof: quorum::Proof,
        binding: Option<&Arc<TrustConfig>>,
        original: Option<&Injection>,
    ) -> Result<ForwardNow, Stop> {
        let evidence = proof.evidence;
        let session_id = proof.session_id.as_str();
        let method = proof.method.as_str();
        let host = proof.host.as_str();
        let path = proof.path.as_str();
        let query = policy::Query {
            evidence: Some(&evidence),
            method,
            host,
            path,
            now: unix_now(),
            approved: true,
            standing: false,
        };
        let mut inner = lock(&self.inner);
        let invalid = if self.require_running(&inner).is_err() {
            Some("releases_paused")
        } else if proof.id != id {
            Some("approval_mismatch")
        } else if proof.revision != inner.trust_revision {
            Some("approval_superseded")
        } else if Instant::now() >= proof.deadline {
            Some("approval_expired")
        } else {
            None
        };
        if let Some(reason) = invalid {
            // The approval itself was counted once. Its proof was consumed
            // without a forward; update that row, never the caller's other ID.
            inner.cancel_history(&proof.id);
            drop(inner);
            return Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                None,
                Some((&proof.id, reason)),
                deny_stop(403, "approval no longer valid".into()),
            ));
        }
        let Some(session) = inner.sessions.get(session_id).cloned() else {
            drop(inner);
            return Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                None,
                Some((id, "session_ended")),
                deny_stop(403, "session ended".into()),
            ));
        };
        if binding.is_some_and(|config| !Arc::ptr_eq(config, &inner.config)) {
            drop(inner);
            return Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                None,
                Some((id, "service_changed")),
                deny_stop(403, "service configuration changed".into()),
            ));
        }
        if let Some(op) = &evidence.mcp
            && original.is_none_or(|i| !inner.mcp.permits(op, session_id, &i.service))
        {
            inner.cancel_history(id);
            return Err(deny_stop(403, "MCP session unavailable".into()));
        }
        let config = Arc::clone(&inner.config);
        let (verdict, why) = policy::decide_and_count(&config, &session, query, &mut inner.rates);
        let generation = inner.generation;
        drop(inner);
        match verdict {
            // A one-shot approval must not be repurposed for a different
            // issuer (including a switch to or from a scalar credential).
            Verdict::Forward(ref injection)
                if original != Some(injection)
                    && (matches!(injection.credential.source, Source::Mint(_))
                        || original.is_some_and(|old| {
                            matches!(old.credential.source, Source::Mint(_))
                        })) =>
            {
                Err(self.refusal(
                    session_id,
                    &proof.vault,
                    query,
                    Some(&why),
                    Some((id, "issuer_changed")),
                    deny_stop(403, "credential issuer changed during approval".into()),
                ))
            }
            Verdict::Forward(injection) => {
                let service = injection.service.clone();
                let mut fields = json!({
                    "session": session_id, "vault": session.vault,
                    "service": service,
                    "method": method,
                    "host": host,
                    "path": path,
                    "approved": true,
                    "id": id,
                });
                if let Some(proxy::mcp::Operation::Call { tool, .. }) = &evidence.mcp {
                    fields["tool"] = json!(tool);
                }
                self.audit("proxy_forward", fields);
                Ok(ForwardNow {
                    vault: session.vault,
                    injection,
                    session_id: session_id.to_string(),
                    generation,
                    approval: Some(quorum::Authorization {
                        id: proof.id,
                        revision: proof.revision,
                        deadline: proof.deadline,
                    }),
                    via_window: false,
                    evidence,
                })
            }
            // A reload can turn a pending request's service into a decoy.
            // Refuse the recheck without reporting a new live attempt.
            Verdict::Deny { status, message } if why.canary.is_some() => {
                Err(deny_stop(status, message))
            }
            Verdict::Deny { status, message } => Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                Some(&why),
                Some((id, why.reason)),
                deny_stop(status, message),
            )),
            Verdict::RateLimited(limit) => Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                Some(&why),
                Some((id, why.reason)),
                rate_stop(limit),
            )),
            // An approved call should never be held again. Do not forward if it is.
            Verdict::Hold(_) => Err(self.refusal(
                session_id,
                &proof.vault,
                query,
                Some(&why),
                Some((id, "approval_required")),
                deny_stop(403, "approval required".into()),
            )),
        }
    }

    /// The pre-fetch probe does not reserve a future send.
    fn fence(&self, forward: &ForwardNow, method: &str, path: &str) -> bool {
        self.dispatch_permit(forward, method, path).is_some()
    }

    /// Authorization and registration are inseparable under the request lock.
    /// Windows can expire even if housekeeping hasn't changed the generation.
    fn dispatch_permit(
        &self,
        forward: &ForwardNow,
        method: &str,
        path: &str,
    ) -> Option<DispatchGuard> {
        self.register_dispatch(forward, method, path, None)
            .map(|dispatch| dispatch.guard)
    }

    // Observe only a final send, never the pre-fetch or issuance probes.
    fn register_dispatch<'a>(
        &'a self,
        forward: &'a ForwardNow,
        method: &str,
        path: &str,
        expires: Option<u64>,
    ) -> Option<Dispatch<'a>> {
        let permit = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            let allowed = |inner: &Inner| {
                let Some(session) = inner.sessions.get(&forward.session_id) else {
                    return false;
                };
                let now = unix_now();
                if expires.is_some_and(|end| end <= now)
                    || !session.is_open(now)
                    || self.require_running(inner).is_err()
                    || forward.approval.as_ref().is_some_and(|approval| {
                        approval.revision != inner.trust_revision
                            || Instant::now() >= approval.deadline
                    })
                {
                    return false;
                }
                if let Some(op) = &forward.evidence.mcp
                    && !inner
                        .mcp
                        .permits(op, &session.id, &forward.injection.service)
                {
                    return false;
                }
                if !forward.via_window && inner.generation == forward.generation {
                    return true;
                }
                let query = policy::Query {
                    method,
                    host: &forward.injection.host,
                    path,
                    now,
                    approved: forward.approval.is_some(),
                    evidence: Some(&forward.evidence),
                    standing: false,
                };
                let (verdict, _, _) = decide_with_windows(inner, session, query, None);
                matches!(verdict, Verdict::Forward(current) if current == forward.injection)
            };
            let permit = (|| {
                if !allowed(inner) {
                    return None;
                }
                // Acquire the revocation guard before reserving. Dropping an
                // unsettled reservation would re-enter the request lock.
                let guard = inner.dispatch_guard(inner.sessions.get(&forward.session_id))?;
                let mut reservation = None;
                if let Some(&meter) = forward.injection.spend.as_deref() {
                    let session = inner.sessions.get(&forward.session_id)?;
                    if !inner
                        .sessions
                        .spend_available(session, &forward.injection.service, meter)
                    {
                        return None;
                    }
                    if expires.is_some() {
                        reservation = Some(spend::Reservation::reserve(
                            self, inner, forward, meter, allowed,
                        )?);
                    }
                }
                let alerts = if expires.is_some() {
                    inner.anomalies.observe(
                        &inner.config,
                        &forward.session_id,
                        &forward.vault,
                        &forward.injection.service,
                        &forward.injection.host,
                        unix_now(),
                    )
                } else {
                    Vec::new()
                };
                Some(Dispatch {
                    guard,
                    alerts,
                    reservation,
                })
            })();
            if permit.is_none()
                && let Some(approval) = &forward.approval
            {
                inner.cancel_history(&approval.id);
            }
            permit
        };
        if permit.is_none() {
            let mut fields = json!({
                "session": forward.session_id, "vault": forward.vault, "service": forward.injection.service,
                "method": method, "path": path, "reason": "changed_before_send",
            });
            if let Some(approval) = &forward.approval {
                fields["id"] = json!(approval.id);
                fields["approved"] = json!(true);
                self.audit("proxy_deny", fields);
            } else {
                self.audit_throttled(
                    "proxy_deny",
                    &format!("{}\tchanged_before_send", forward.session_id),
                    fields,
                );
            }
        }
        permit
    }

    /// A scalar for ordinary placement: the file is read again, or the secret is
    /// fetched from the secret store again. Neither is cached. An OAuth
    /// access token is kept in memory until shortly before it expires, then
    /// minted again. An error never includes the value.
    async fn scalar_value(
        &self,
        credential: &Credential,
        session: &str,
    ) -> Result<std::sync::Arc<Zeroizing<String>>, String> {
        let value = match &credential.source {
            Source::File(name) => {
                let _timer = self.metrics.file.timer();
                read_credential(&self.creds, name)
            }
            Source::SecretStore(name) => {
                let _timer = self.metrics.store.timer();
                let Some(store) = &self.secret_store else {
                    return Err("no secret store is configured".into());
                };
                let value = store.fetch(name).await?;
                placement::check_value(value).map_err(str::to_string)
            }
            Source::OAuth(app) => {
                let _timer = self.metrics.oauth.timer();
                return self.oauth_access(app, session).await;
            }
            Source::Mint(_) => return Err("issued credentials have no scalar value".into()),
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

    /// The service's response held the injected value or a known token
    /// format. Only allowlisted field names come through; other changed
    /// fields and fields dropped for a matching name are counted separately.
    pub(crate) fn note_scrubbed(&self, response: ResponseNote<'_>, found: &scrub::Redactions) {
        self.audit(
            "response_scrubbed",
            json!({
                "session": response.session_id,
                "service": response.injection.service,
                "method": response.method,
                "host": response.injection.host,
                "path": response.path,
                "status": response.status,
                "redacted": found.counts(),
                "headers": found.headers,
                "other_headers": found.other_headers,
                "dropped_headers": found.dropped_headers,
            }),
        );
    }

    /// The service's response was not passed on, because boopie could not
    /// check it for the value (a compressed body, say).
    pub(crate) fn note_response_refused(&self, response: ResponseNote<'_>, reason: &str) {
        self.audit(
            "response_refused",
            json!({
                "session": response.session_id,
                "service": response.injection.service,
                "method": response.method,
                "host": response.injection.host,
                "path": response.path,
                "status": response.status,
                "reason": reason,
            }),
        );
    }

    pub fn housekeeping(&self) {
        let now = unix_now();
        let ended = {
            let mut guard = lock(&self.inner);
            let inner = &mut *guard;
            inner
                .reveals
                .retain(|_, reveal| reveal.issued.elapsed() < Duration::from_secs(5 * 60));
            inner.rates.prune(now);
            self.expire_connections(&mut inner.connections);
            inner
                .deny_log
                .retain(|_, last| now.saturating_sub(*last) < 60);
            inner.mcp.prune();
            let _ = inner.sessions.purge(now);
            inner.anomalies.prune(&inner.sessions, now);
            let at = Instant::now();
            let sessions = &inner.sessions;
            inner.ssh_windows.close(|id, _, _, window| {
                window.until <= at
                    || window.until_unix <= now
                    || !sessions.get(id).is_some_and(|s| s.is_open(now))
            });
            let closed = inner.windows.close(|id, _, window| {
                window.until <= at
                    || window.until_unix <= now
                    || !sessions.get(id).is_some_and(|s| s.is_open(now))
            });
            if !closed.is_empty() {
                inner.generation += 1;
            }
            closed
        };
        for item in ended {
            self.audit(
                "window_end",
                json!({
                    "session": item.session,
                    "service": item.target.service,
                    "tool": item.target.tool,
                    "until": item.window.until_unix,
                    "approval": item.window.approval,
                }),
            );
        }
        self.oauth.housekeeping();
        self.retry_oauth_save();
        self.remind_secret_ages(now);
    }

    fn audit(&self, event: &str, fields: Value) {
        let _ = self.audit_required(event, fields);
    }

    fn audit_required(&self, event: &str, mut fields: Value) -> Result<(), OpError> {
        // All console events pass this boundary, including anonymous refusals.
        if let Some(path) = fields.get("path").and_then(Value::as_str) {
            let safe = redact_url_text(path);
            if safe != path {
                fields["path"] = Value::String(safe);
                fields["path_redacted"] = Value::Bool(true);
            }
        }
        if matches!(
            event,
            "approve" | "approval_vote" | "break_glass" | "ssh_sign"
        ) {
            self.audit.write_durable(event, fields)
        } else if let Some(reporter) = self.reporter.get()
            && let Some(summary) = reporter.take_summary()
        {
            let optional = Some(("proxy_anomalies", summary.fields()));
            let result = self.audit.write_with_optional(event, fields, optional);
            if !matches!(result, Ok(true)) {
                reporter.count_omitted(summary);
            }
            result.map(|_| ())
        } else {
            self.audit.write(event, fields)
        }
        .map_err(|_| OpError::failed("could not record decision"))
    }

    fn refusal(
        &self,
        session: &str,
        vault: &str,
        query: policy::Query<'_>,
        why: Option<&policy::Why>,
        approval: Option<(&str, &'static str)>,
        stop: Stop,
    ) -> Stop {
        let event = if stop.decision == Decision::RateLimited {
            "proxy_rate_limited"
        } else {
            "proxy_deny"
        };
        let mut fields = json!({
            "session": session,
            "vault": vault,
            "method": query.method,
            "host": query.host,
            "path": query.path,
            "message": stop.message,
        });
        if let Some(proxy::mcp::Operation::Call { tool, .. }) =
            query.evidence.and_then(|e| e.mcp.as_ref())
        {
            fields["tool"] = json!(tool);
        }
        if let Some(service) = why.and_then(|why| why.service.as_deref()) {
            fields["service"] = json!(service);
        }
        // A session belongs to one vault. Only service rules need the service
        // in the key; a global or vault rule spans all services in the session.
        let key = if let Some(why) = why
            && let (Some(scope), Some(rule)) = (why.scope, &why.rule)
        {
            fields["rule_scope"] = json!(scope.as_str());
            fields["rule"] = json!(rule);
            let service = if scope == config::RuleScope::Service {
                why.service.as_deref().unwrap_or_default()
            } else {
                ""
            };
            format!("{session}\t{}\t{service}\t{rule}", scope.as_str())
        } else {
            format!("{session}\t{}", stop.message)
        };
        if let Some((id, reason)) = approval {
            // Never hide the outcome of a human approval behind a recent denial.
            fields["id"] = json!(id);
            fields["reason"] = json!(reason);
            fields["approved"] = Value::Bool(true);
            self.audit(event, fields);
        } else {
            self.audit_throttled(event, &key, fields);
        }
        stop
    }

    /// At most one line a minute per key.
    pub(crate) fn audit_throttled(&self, event: &str, key: &str, fields: Value) {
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

fn deny_stop(status: u16, message: String) -> Stop {
    Stop {
        status,
        message,
        retry_after: None,
        decision: Decision::Denied,
    }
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
            limit.scope.label(&limit.rule),
            limit.max_requests,
            policy::window_name(limit.window_secs)
        ),
        retry_after: Some(limit.retry_after),
        decision: Decision::RateLimited,
    }
}

/// What one call needs from the policy now: the verdict, the step that
/// decided it, and, for a hold, what a standing approval would cover.
struct Held {
    pub target: Option<Target>,
    /// The service definition a standing approval would cover, if offered.
    pub basis: Option<String>,
    /// Set when an open window let the call through.
    pub window_until: Option<u64>,
}

/// The policy for one call, with approval windows applied. A hold that an
/// open window covers comes back as a forward, with `window_until` set.
/// Nothing is counted or held here.
fn decide_now(
    inner: &Inner,
    session: &Session,
    method: &str,
    host: &str,
    path: &str,
    evidence: Option<&body::Evidence>,
    now: u64,
) -> (Verdict, policy::Why, Option<Held>) {
    let query = policy::Query {
        evidence,
        method,
        host,
        path,
        now,
        approved: false,
        standing: false,
    };
    decide_with_windows(inner, session, query, Some(&inner.rates))
}

fn decide_with_windows(
    inner: &Inner,
    session: &Session,
    query: policy::Query<'_>,
    rates: Option<&policy::Rates>,
) -> (Verdict, policy::Why, Option<Held>) {
    let config = &inner.config;
    let (verdict, mut why) = policy::decide(config, session, query, rates);
    // Live requests and dry runs check availability. Final dispatch checks
    // separately so that its post-sync recheck can see its own reservation.
    if rates.is_some()
        && let Verdict::Forward(injection) | Verdict::Hold(injection) = &verdict
        && let Some(&meter) = injection.spend.as_deref()
        && !inner
            .sessions
            .spend_available(session, &injection.service, meter)
    {
        why.reason = "spend_unavailable";
        return (
            Verdict::Deny {
                status: 403,
                message: "spend budget unavailable".into(),
            },
            why,
            None,
        );
    }
    let (verdict, why) = revoke_always_forward(inner, session, verdict, why);
    let Verdict::Hold(injection) = verdict else {
        return (verdict, why, None);
    };
    let target = policy::hold_target(config, session, &why);
    let basis = target.as_ref().and_then(|target| {
        // Consent for a connection or an exact RPC is always one-shot.
        if query.evidence.is_some_and(|e| e.mcp.is_some()) {
            return None;
        }
        let standing = policy::Query {
            standing: true,
            ..query
        };
        match policy::decide(config, session, standing, rates).0 {
            Verdict::Forward(_) => target.basis(config, session),
            _ => None,
        }
    });
    let window_until = target
        .as_ref()
        .zip(basis.as_deref())
        .and_then(|(target, basis)| {
            inner
                .windows
                .covering(&session.id, target, basis, Instant::now())
        })
        .filter(|window| window.until_unix > query.now)
        .map(|window| window.until_unix);
    let held = Held {
        target,
        basis,
        window_until,
    };
    if window_until.is_some() {
        (Verdict::Forward(injection), why, Some(held))
    } else {
        (Verdict::Hold(injection), why, Some(held))
    }
}

fn revoke_always_forward(
    inner: &Inner,
    session: &Session,
    verdict: Verdict,
    why: policy::Why,
) -> (Verdict, policy::Why) {
    let Verdict::Forward(injection) = verdict else {
        return (verdict, why);
    };
    if !matches!(why.reason, "service_permission" | "tool_permission" | "grant")
        || why.permission != Some(Permission::Always)
    {
        return (Verdict::Forward(injection), why);
    }
    let tool = why.tools.first().map(String::as_str).unwrap_or("");
    let kind = if why.reason == "grant" {
        return (Verdict::Forward(injection), why);
    } else if why.reason == "tool_permission" {
        "tool"
    } else {
        "service"
    };
    let target = if kind == "tool" { tool } else { "" };
    if inner
        .always
        .revoked(&session.vault, kind, &injection.service, target)
    {
        (Verdict::Hold(injection), why)
    } else {
        (Verdict::Forward(injection), why)
    }
}

fn check_canaries(config: &TrustConfig, response: Option<&canary::Response>) -> Result<(), String> {
    let actions = config
        .vaults
        .iter()
        .flat_map(|vault| &vault.services)
        .filter_map(|service| match service.auth {
            config::ServiceAuth::Canary(action) => Some(action),
            config::ServiceAuth::Credential(_) => None,
        });
    canary::Response::check(response, actions)
}

/// Every `value_file` can be read, and a `secret` has a store to come from.
fn check_credentials(
    config: &TrustConfig,
    creds: &Path,
    store: Option<&dyn SecretSource>,
) -> Result<(), String> {
    let check_mapping = |name: &str| {
        if store.is_some_and(|reader| !reader.supports(name)) {
            return Err("credential has no secret-store mapping".to_string());
        }
        Ok(())
    };
    for vault in &config.vaults {
        for service in &vault.services {
            let Some(credential) = service.credential() else {
                continue;
            };
            match &credential.source {
                Source::File(name) => {
                    let _ = read_credential(creds, name)?;
                }
                Source::SecretStore(_) if store.is_none() => {
                    return Err(format!(
                        "{}/{}: the credential names a secret, and no secret store is configured",
                        vault.name, service.name
                    ));
                }
                Source::SecretStore(name) => check_mapping(name)?,
                Source::OAuth(_) => {}
                Source::Mint(issuer) => {
                    issuer.check_key(creds, store.is_some())?;
                    if let issuer::Key::Secret(name) = issuer.key() {
                        check_mapping(name)?;
                    }
                }
            }
        }
    }
    for vault in &config.vaults {
        for key in &vault.ssh_keys {
            match &key.source {
                Source::File(name) => {
                    let text = read_ssh_key(creds, name)?;
                    let private = crate::ssh::PrivateKey::parse_openssh(&text)
                        .map_err(|e| format!("{}/{name}: {e}", vault.name))?;
                    if private.public() != key.public {
                        return Err(format!(
                            "{}/{name}: the private key is not the one public_key names",
                            vault.name
                        ));
                    }
                }
                Source::SecretStore(_) if store.is_none() => {
                    return Err(format!(
                        "{}/{}: the SSH key names a secret, and no secret store is configured",
                        vault.name, key.name
                    ));
                }
                Source::SecretStore(name) => check_mapping(name)?,
                Source::OAuth(_) | Source::Mint(_) => {
                    return Err(format!("{}/{}: SSH keys cannot use that source", vault.name, key.name));
                }
            }
        }
    }
    for app in &config.oauth_apps {
        match &app.client_secret {
            Some(Source::File(name)) => {
                let _ = read_credential(creds, name)?;
            }
            Some(Source::SecretStore(_)) if store.is_none() => {
                return Err(format!(
                    "OAuth app {}: the client secret names a secret, and no secret store is configured",
                    app.name
                ));
            }
            Some(Source::SecretStore(name)) => check_mapping(name)?,
            _ => {}
        }
    }
    Ok(())
}

/// `metrics_token` is the scrape credential. It cannot also be sent upstream.
fn check_metrics_token(config: &TrustConfig, metrics_on: bool) -> Result<(), String> {
    let named = |source: &Source| matches!(source, Source::File(name) if name == "metrics_token");
    let used = config
        .vaults
        .iter()
        .flat_map(|vault| &vault.services)
        .filter_map(config::Service::credential)
        .any(|credential| named(&credential.source))
        || config
            .oauth_apps
            .iter()
            .any(|app| app.client_secret.as_ref().is_some_and(named));
    if metrics_on && used {
        return Err("metrics_token cannot also be a service credential".into());
    }
    Ok(())
}

/// A grant change on a service or tool closes the windows it touches, so
/// the newest decision is the one in force. A grant for the whole service
/// touches every tool's window.
fn close_for_grant(
    windows: &mut Windows,
    session: &str,
    service: &str,
    tool: Option<&str>,
) -> Vec<Closed> {
    windows.close(|id, target, _| {
        id == session
            && target.service == service
            && (tool.is_none() || target.tool.as_deref() == tool)
    })
}

fn decision_fields(id: &str, by: &str, pending: &Pending) -> Value {
    let mut fields = json!({
        "id": id,
        "by": by,
        "vault": pending.vault,
        "session": pending.session_id,
        "service": pending.service,
        "tool": pending.target.as_ref().and_then(|t| t.tool.clone()),
    });
    match &pending.request {
        PendingRequest::Call(call) => {
            fields["method"] = json!(call.method);
            fields["host"] = json!(call.host);
            fields["path"] = json!(call.path);
            if let Some(proxy::mcp::Operation::HttpConnect(names)) = &call.evidence.mcp {
                fields["services"] = json!(names);
            }
        }
        PendingRequest::Elevation(request) => {
            fields["mode"] = json!("request");
            fields["minutes"] = json!(request.minutes);
        }
        PendingRequest::Ssh(held) => {
            fields["method"] = json!(held.ask.target.method());
            fields["host"] = json!(held.ask.target.host());
            fields["path"] = json!(held.ask.target.path());
            fields["ssh_key"] = json!(held.ask.key);
            fields["fingerprint"] = json!(held.ask.key_fingerprint);
            match &held.ask.target {
                ssh::SshTarget::Login {
                    host,
                    host_fingerprint,
                    user,
                    via,
                } => {
                    fields["ssh_host"] = json!(host);
                    fields["host_fingerprint"] = json!(host_fingerprint);
                    fields["user"] = json!(user);
                    if !via.is_empty() {
                        fields["via"] = json!(via);
                    }
                }
                ssh::SshTarget::Git { repo, object, .. } => {
                    fields["repo"] = json!(repo);
                    fields["object"] = json!(object);
                }
            }
        }
    }
    fields
}

fn record(
    inner: &mut Inner,
    pending: &Pending,
    state: ApprovalState,
    mode: Option<ApproveMode>,
    by: &str,
) {
    let mut view = if state == ApprovalState::Cancelled {
        ApprovalView::status_only(&pending.id, state)
    } else {
        request_view(pending)
    };
    view.preview = None;
    view.state = state;
    view.mode = mode;
    view.by = by.to_owned();
    inner.history.insert(
        0,
        Decided {
            vault: pending.vault.clone(),
            requires_voter: pending.two_person || pending.step_up.is_some(),
            previous_approvers: None,
            view,
        },
    );
    inner.history.truncate(64);
}

fn request_view(pending: &Pending) -> ApprovalView {
    let mut view = ApprovalView {
        session_id: pending.session_id.clone(),
        session_label: pending.session_label.clone(),
        // The admin socket does not carry the page preview. Show every
        // service covered by connection consent on both approval surfaces.
        service: match pending.mcp() {
            Some(proxy::mcp::Operation::HttpConnect(names)) => names.join(", "),
            _ => pending.service.clone(),
        },
        tool: pending.target.as_ref().and_then(|t| t.tool.clone()),
        ..ApprovalView::status_only(&pending.id, ApprovalState::Waiting)
    };
    match &pending.request {
        PendingRequest::Call(call) => {
            view.method = call.method.clone();
            view.host = call.host.clone();
            view.path = call.path.clone();
            view.query = call.query.clone();
            view.body_len = call.body_len;
            view.body_sha256 = call.body_sha256.clone();
            view.preview = call.preview.clone();
        }
        PendingRequest::Elevation(request) => {
            view.requested_minutes = Some(request.minutes);
            view.method = "Approval window".into();
        }
        PendingRequest::Ssh(held) => {
            view.method = held.ask.target.method().into();
            view.host = held.ask.target.host().into();
            view.path = held.ask.target.path().into();
            view.preview = Some(ssh::push_text(&held.ask));
        }
    }
    view
}

fn pending_view(inner: &Inner, pending: &Pending) -> ApprovalView {
    let mut view = request_view(pending);
    if let PendingRequest::Elevation(request) = &pending.request {
        view.preview = Some(request.reason.clone());
    }
    view.standing = if matches!(pending.request, PendingRequest::Ssh(_)) {
        pending.basis.is_some() && pending.step_up.is_none() && !pending.two_person
    } else {
        !pending.is_elevation()
            && pending.basis.as_ref().is_some_and(|basis| {
                inner
                    .sessions
                    .get(&pending.session_id)
                    .filter(|session| session.is_open(unix_now()))
                    .and_then(|session| pending.target.as_ref()?.basis(&inner.config, session))
                    .as_ref()
                    == Some(basis)
            })
    };
    view.step_up = pending.step_up.is_some();
    view.quorum_votes = pending
        .two_person
        .then_some(u8::from(pending.first.is_some()));
    view.secs_left = pending
        .deadline
        .saturating_duration_since(Instant::now())
        .as_secs();
    view
}

impl ApprovalView {
    fn status_only(id: &str, state: ApprovalState) -> Self {
        Self {
            id: id.to_owned(),
            state,
            session_id: String::new(),
            session_label: String::new(),
            service: String::new(),
            method: String::new(),
            host: String::new(),
            path: String::new(),
            query: String::new(),
            body_len: 0,
            body_sha256: String::new(),
            preview: None,
            requested_minutes: None,
            tool: None,
            standing: false,
            step_up: false,
            quorum_votes: None,
            mode: None,
            by: String::new(),
            secs_left: 0,
        }
    }
}

fn session_view(session: &Session, config: &TrustConfig, now: u64) -> SessionView {
    SessionView {
        id: session.id.clone(),
        label: session.label.clone(),
        started_by: session.started_by.clone(),
        vault: session.vault.clone(),
        services: session.services.clone(),
        ssh_keys: session.ssh_keys.clone(),
        grants: session
            .grants
            .iter()
            .map(|grant| GrantInfo {
                service: grant.service.clone(),
                tool: grant.tool.clone(),
                permission: grant.permission,
                stale: !config
                    .service(&session.vault, &grant.service)
                    .is_some_and(|s| grant.bound_to(s)),
            })
            .collect(),
        ends_unix: session.ends_unix,
        open: session.is_open(now),
        stopped: session.stopped,
    }
}

fn vault_view(vault: &config::Vault) -> VaultView {
    VaultView {
        name: vault.name.clone(),
        services: vault.services.iter().map(service_view).collect(),
        rules: vault.rules.iter().map(rule_label).collect(),
    }
}

fn service_view(service: &config::Service) -> ServiceView {
    ServiceView {
        name: service.name.clone(),
        host: service.host.clone(),
        scheme: service.scheme.clone(),
        two_person: service.two_person,
        step_up: service.step_up,
        permission: service.effective_permission(service.permission),
        tools: service
            .tools
            .iter()
            .map(|tool| ToolView {
                name: tool.name.clone(),
                permission: service.effective_permission(tool.permission),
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
    let condition = if rule.needs_body() {
        ", body condition"
    } else {
        ""
    };
    format!("{} ({action}{condition})", rule.name)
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

/// Optional pushes for approval requests, to each notifier in `settings`
/// (see [`NotifierSettings`]). Only listed credentials are read. No notifier
/// means the console stays quiet. Call from inside a Tokio runtime.
pub fn notifier(
    creds: &Path,
    settings: &NotifierSettings,
) -> Result<Option<std::sync::Arc<dyn Notifier>>, String> {
    if settings.is_empty() {
        return Ok(None);
    }
    let built = settings.build(|name| match name {
        crate::secrets::NTFY_TOKEN_FILE | crate::secrets::SLACK_WEBHOOK_FILE => {
            read_credential(creds, name)
        }
        _ => crate::secrets::load_notifier(creds, name),
    })?;
    Ok(Some(std::sync::Arc::new(FanOut::new(built))))
}

/// A credential file: `<name>`, or `<name>.sealed` opened with `seal_key`.
/// Read again on each call. Both are held to the same text rules.
pub(crate) fn read_credential(dir: &Path, name: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !crate::secrets::valid_name(name)
        || matches!(name, crate::sealed::KEY_FILE | break_glass::SEED)
        || crate::secret_store::reserved(name)
    {
        return Err(format!("{name}: not a credential file name"));
    }
    let bytes = match crate::sealed::read_if_sealed(dir, name)? {
        Some(bytes) => bytes,
        None => {
            // Plain credentials can be symlinks. Check the file we will
            // actually read, not just the name in the trust config.
            use rustix::fs::{Mode, OFlags, open};
            let file = open(
                dir.join(name),
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map(std::fs::File::from)
            .map_err(|_| format!("{name}: cannot open credential"))?;
            let meta = file
                .metadata()
                .map_err(|e| format!("{name}: cannot stat ({})", e.kind()))?;
            if std::fs::metadata(dir.join(break_glass::SEED))
                .is_ok_and(|seed| (seed.dev(), seed.ino()) == (meta.dev(), meta.ino()))
            {
                return Err(format!("{name}: reserved for operator approvals"));
            }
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
            let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
            file.take(4097)
                .read_to_end(&mut bytes)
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

/// An OpenSSH private key file. Newlines are part of the key text.
pub(crate) fn read_ssh_key(dir: &Path, name: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !crate::secrets::valid_name(name)
        || matches!(name, crate::sealed::KEY_FILE | break_glass::SEED)
        || crate::secret_store::reserved(name)
    {
        return Err(format!("{name}: not a credential file name"));
    }
    let bytes = match crate::sealed::read_if_sealed(dir, name)? {
        Some(bytes) => bytes,
        None => {
            use rustix::fs::{Mode, OFlags, open};
            let file = open(
                dir.join(name),
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map(std::fs::File::from)
            .map_err(|_| format!("{name}: cannot open credential"))?;
            let meta = file
                .metadata()
                .map_err(|e| format!("{name}: cannot stat ({})", e.kind()))?;
            if std::fs::metadata(dir.join(break_glass::SEED))
                .is_ok_and(|seed| (seed.dev(), seed.ino()) == (meta.dev(), meta.ino()))
            {
                return Err(format!("{name}: reserved for operator approvals"));
            }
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
            if meta.len() == 0 || meta.len() > crate::ssh::MAX_PRIVATE_KEY_TEXT as u64 {
                return Err(format!(
                    "{name}: must be 1 to {} bytes",
                    crate::ssh::MAX_PRIVATE_KEY_TEXT
                ));
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
            file.take(crate::ssh::MAX_PRIVATE_KEY_TEXT as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("{name}: cannot read ({})", e.kind()))?;
            crate::sealed::refuse_sealed_text(name, &bytes)?;
            bytes
        }
    };
    if bytes.is_empty() || bytes.len() > crate::ssh::MAX_PRIVATE_KEY_TEXT {
        return Err(format!(
            "{name}: must be 1 to {} bytes",
            crate::ssh::MAX_PRIVATE_KEY_TEXT
        ));
    }
    let text = Zeroizing::new(
        String::from_utf8(bytes.to_vec()).map_err(|_| format!("{name}: must be text"))?,
    );
    Ok(text)
}
