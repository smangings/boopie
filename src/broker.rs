//! Request handling: correlation, replay and deny-list checks, approval
//! windows, expiry, and the decisions the page makes.
//!
//! # How a request is matched to its `request_id`
//!
//! `ap-client` gives the app a `CredentialRequest` without the protocol's
//! `request_id`; the ID only reaches the `AuditLog` hook. Both come from the
//! SDK's event loop, a single task that handles one incoming message at a time.
//! For each request it first awaits `AuditLog::write(CredentialRequested)` and
//! then sends `UserClientRequest::CredentialRequest` on a FIFO channel, with no
//! other request in between. [`Broker::on_requested`] (the hook) appends to a
//! FIFO queue and [`Broker::on_request`] (the consumer) pops one entry per
//! request, so the n-th entry belongs to the n-th request. As a check, the
//! entry's fingerprint and query must equal the request's; if they don't, or
//! the queue is empty, the request is denied and the queue cleared. The queue
//! is also cleared whenever a new SDK client starts (see `relay.rs`).
//!
//! # Who a request is from
//!
//! The fingerprint is the relay's word; the PSK name is not: it names the
//! PSK the request decrypted under. Windows are keyed by both, so a second
//! PSK holder sending under another requester's fingerprint can't ride its
//! window, and a fingerprint that turns up under a different PSK name is
//! denied at once and its windows closed. The deny-list holds fingerprints
//! and PSK names, so a deny-listed requester can't come back under a new
//! fingerprint without a new PSK.

mod metrics;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use ap_client::{
    AuditEvent, AuditLog, CredentialQuery, CredentialRequestReply, IdentityFingerprint,
};
use async_trait::async_trait;
use serde_json::json;
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant};

use crate::audit::{AuditFile, Throttle, Verdict};
use crate::config::Settings;
use crate::persist::{DenyEntry, DenyList, DenyName, Observed, Pairings, ReplayCheck, ReplaySet};
use crate::push::{Notifier, Priority, Push};
use crate::secret_grant::RequestOrigin;
use crate::schedule::{Audience, Outcome, Prompt, recheck};
use crate::secret_protocol;
use crate::secrets::Item;
use crate::util::{clean_text, fp_grouped, fp_hex, fp_short, hhmm_utc, random_hex, unix_now};

const MAX_REASON: usize = 200;
const MAX_KEPT_REQUESTS: usize = 500;
const MAX_CSRF: usize = 2_000;
/// At the cap, tokens are evicted down to this many.
const CSRF_EVICT_TO: usize = MAX_CSRF * 9 / 10;
/// Refusals and listings: at most one per (fingerprint, reason) per period.
/// Past `THROTTLE_KEYS` keys (a requester minting fingerprints), they share
/// one key per reason, so a fingerprint-rotating flood is bounded too.
const THROTTLE_PERIOD: Duration = Duration::from_secs(60);
const THROTTLE_KEYS: usize = 64;
const RENAMED: &str = "fingerprint's PSK name changed";

type Reply = oneshot::Sender<CredentialRequestReply>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn deny_reply() -> CredentialRequestReply {
    CredentialRequestReply {
        approved: false,
        credential: None,
        credential_id: None,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct QueryKey(u8, String);

impl From<&CredentialQuery> for QueryKey {
    fn from(q: &CredentialQuery) -> Self {
        match q {
            CredentialQuery::Domain(s) => QueryKey(0, s.clone()),
            CredentialQuery::Id(s) => QueryKey(1, s.clone()),
            CredentialQuery::Search(s) => QueryKey(2, s.clone()),
        }
    }
}

/// What the hook saw for one request.
struct Seen {
    revision: u64,
    request_id: String,
    fp: IdentityFingerprint,
    query: QueryKey,
    at: Instant,
    unix: u64,
    replay: ReplayCheck,
    name: Option<String>,
}

enum State {
    Waiting(Reply, Prompt),
    Approved { by: String, minutes: Option<u32> },
    AutoReleased { until_unix: u64 },
    Denied { by: String, why: String },
    Expired,
}

/// One request as the page shows it.
pub struct Request {
    pub id: String,
    pub request_id: String,
    pub fp: IdentityFingerprint,
    pub requester: String,
    pub item_id: String,
    pub item_label: String,
    pub reason: String,
    pub received_unix: u64,
    /// The PSK the request decrypted under; `None` if the handshake wasn't seen.
    psk: Option<String>,
    received_at: Instant,
    deadline: Instant,
    state: Mutex<State>,
}

impl Request {
    fn is_waiting(&self) -> bool {
        matches!(*lock(&self.state), State::Waiting(..))
    }

    fn queued(&self) -> bool {
        matches!(*lock(&self.state), State::Waiting(_, Prompt::Queued))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Waiting,
    Approved { by: String, minutes: Option<u32> },
    AutoReleased { until_unix: u64 },
    Denied { by: String, why: String },
    Expired,
}

#[derive(Clone, Debug)]
pub struct RequestView {
    pub id: String,
    pub requester: String,
    pub fp_hex: String,
    pub item_label: String,
    pub reason: String,
    pub received_unix: u64,
    pub expires_unix: u64,
    pub secs_left: u64,
    pub status: Status,
}

struct Window {
    until: Instant,
    until_unix: u64,
    requester: String,
    by: String,
}

#[derive(Clone, Debug)]
pub struct WindowView {
    pub fp_hex: String,
    pub requester: String,
    pub item_id: String,
    pub item_label: String,
    pub until_unix: u64,
    pub by: String,
}

#[derive(Clone, Debug)]
pub struct PairingView {
    pub fp_hex: String,
    pub name: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub secret_identity: bool,
    pub deny_listed: bool,
    pub fingerprint_revoked: bool,
}

/// Bind the action to the displayed row, including the absence of a row
/// when allowing a fingerprint whose pairing has fallen out of history.
pub(crate) fn pairing_binding(add: bool, hex: &str, name: Option<&str>) -> String {
    let action = if add { "deny" } else { "allow" };
    match name {
        Some(name) => format!("{action}:{hex}:{name}"),
        None => format!("{action}:{hex}"),
    }
}

pub struct Overview {
    pub relay_up: bool,
    pub own_fp: String,
    pub requests: Vec<RequestView>,
    pub windows: Vec<WindowView>,
    pub pairings: Vec<PairingView>,
    pub deny_list: Vec<DenyEntry>,
    pub deny_psks: Vec<DenyName>,
    pub psk_names: Vec<String>,
}

/// Result of a tap on the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Done,
    Expired,
    AlreadyDecided,
    NotFound,
    Failed,
}

struct CsrfEntry {
    binding: String,
    email: String,
    issued: Instant,
}

/// (fingerprint, PSK name, item).
type WindowKey = (IdentityFingerprint, String, String);
/// Keep the event for summaries written later by housekeeping.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ThrottleKey {
    fp: Option<IdentityFingerprint>, // None for shared overflow
    why: &'static str,
    event: &'static str,
}

struct Inner {
    revision: u64,
    retired: bool,
    queue: VecDeque<Seen>,
    session_names: HashMap<IdentityFingerprint, String>,
    replay: ReplaySet,
    deny: DenyList,
    pairings: Pairings,
    requests: HashMap<String, Arc<Request>>,
    windows: HashMap<WindowKey, Window>,
    csrf: HashMap<String, CsrfEntry>,
    throttle: Throttle<ThrottleKey>,
}

impl Inner {
    fn denied(&self, fp: &IdentityFingerprint, psk: Option<&str>) -> Option<&'static str> {
        if self.deny.contains(&fp_hex(fp)) {
            Some("deny-listed fingerprint")
        } else if psk.is_some_and(|n| self.deny.contains_psk(n)) {
            Some("deny-listed PSK name")
        } else {
            None
        }
    }

    /// Close every window `pred` picks; returns (fingerprint, requester, item).
    fn close_windows(
        &mut self,
        pred: impl Fn(&WindowKey) -> bool,
    ) -> Vec<(IdentityFingerprint, String, String)> {
        let mut closed = Vec::new();
        self.windows.retain(|key, w| {
            if pred(key) {
                closed.push((key.0, w.requester.clone(), key.2.clone()));
                false
            } else {
                true
            }
        });
        closed
    }
}

pub struct Broker {
    control: Option<crate::kill_switch::Control>,
    metrics: metrics::Metrics,
    settings: Settings,
    item: Item,
    psk_names: Vec<String>,
    own_fp: String,
    audit: Arc<AuditFile>,
    push: Arc<dyn Notifier>,
    relay_up: AtomicBool,
    inner: Mutex<Inner>,
    secrets: Mutex<Option<Arc<crate::secret_grant::SecretService>>>,
    /// PSK names that authenticate `boopie run --secret`. They are not
    /// requesters for the broker item.
    identity_names: Mutex<HashSet<String>>,
    /// Exclusive `flock` on `broker.lock`. The file stays open so the lock
    /// lasts until this broker is dropped. Nothing else reads it.
    #[allow(dead_code)]
    state_lock: File,
    /// Tests pause at a named point to race a revoke against a release.
    #[cfg(test)]
    race_hook: Mutex<Option<RaceHook>>,
}

#[cfg(test)]
type RaceHook = Arc<dyn Fn(&'static str) + Send + Sync>;

/// Why a request was refused before anyone saw it.
struct Refusal {
    why: &'static str,
    item: String,
    reason: String,
}

enum Next {
    Refuse(Refusal, Reply),
    /// Released under a window: the line is written and the credential sent.
    Released(String, u64),
    /// The reply has gone out and there is nothing more to do.
    Settled,
}

fn parse_query(query: &CredentialQuery, item_id: &str) -> Result<String, Refusal> {
    let s = match query {
        CredentialQuery::Id(s) => s,
        CredentialQuery::Domain(s) | CredentialQuery::Search(s) => {
            return Err(Refusal {
                why: "only --id requests are served",
                item: clean_text(s, 64),
                reason: String::new(),
            });
        }
    };
    let (item, reason) = match s.split_once("::") {
        Some((item, reason)) => (item, clean_text(reason, MAX_REASON)),
        None => (s.as_str(), String::new()),
    };
    if item != item_id {
        return Err(Refusal {
            why: "unknown item",
            item: clean_text(item, 64),
            reason,
        });
    }
    if reason.is_empty() {
        return Err(Refusal {
            why: "no reason given",
            item: item.to_owned(),
            reason,
        });
    }
    Ok(reason)
}

pub(crate) const LOCK_FILE: &str = "broker.lock";

impl Broker {
    pub fn new(
        settings: Settings,
        item: Item,
        psk_names: Vec<String>,
        own_fp: &IdentityFingerprint,
        state_dir: &Path,
        push: Arc<dyn Notifier>,
    ) -> Result<Arc<Self>, String> {
        // Before any state is read, so two processes cannot load and write it
        // at the same time. The lock lives in the returned broker.
        let state_lock = crate::safe_file::lock_state(state_dir, LOCK_FILE)?;
        let control =
            crate::kill_switch::Control::broker(state_dir, settings.control_directory.as_deref())?;
        let mut settings = settings;
        settings.expiry = settings.schedule.wait(settings.expiry);
        let inner = Inner {
            revision: 0,
            retired: false,
            queue: VecDeque::new(),
            session_names: HashMap::new(),
            replay: ReplaySet::load(state_dir, settings.replay_window_secs)?,
            deny: DenyList::load(state_dir)?,
            pairings: Pairings::load(state_dir)?,
            requests: HashMap::new(),
            windows: HashMap::new(),
            csrf: HashMap::new(),
            throttle: Throttle::new(THROTTLE_PERIOD, THROTTLE_KEYS),
        };
        Ok(Arc::new(Self {
            control,
            metrics: metrics::Metrics::new(),
            audit: Arc::new(AuditFile::open(state_dir)?),
            settings,
            item,
            psk_names,
            own_fp: fp_hex(own_fp),
            push,
            relay_up: AtomicBool::new(false),
            inner: Mutex::new(inner),
            secrets: Mutex::new(None),
            identity_names: Mutex::new(HashSet::new()),
            state_lock,
            #[cfg(test)]
            race_hook: Mutex::new(None),
        }))
    }

    /// Reuse the broker's writer (and its audit chain) for grant alerts.
    pub fn canary_response(
        &self,
        activate: Option<crate::canary::Activate>,
    ) -> crate::canary::Response {
        let activate = match &self.control {
            Some(control) => Some(control.canary_pause(activate)),
            None => activate,
        };
        crate::canary::Response::new(self.audit.clone(), self.push.clone(), activate)
    }

    pub fn set_secret_service(self: &Arc<Self>, svc: Arc<crate::secret_grant::SecretService>) {
        svc.set_schedule(self.settings.schedule.clone());
        svc.set_release_gate(self.release_gate());
        *lock(&self.secrets) = Some(svc);
    }

    pub fn secret_service(&self) -> Option<Arc<crate::secret_grant::SecretService>> {
        lock(&self.secrets).clone()
    }

    /// Names whose pairing key is an identity credential, not a requester PSK.
    pub fn set_identity_names(&self, names: impl IntoIterator<Item = String>) {
        *lock(&self.identity_names) = names.into_iter().collect();
    }

    fn is_identity(&self, name: &str) -> bool {
        !name.is_empty() && lock(&self.identity_names).contains(name)
    }

    /// Run `release` unless PSK name `name` is on the deny-list, under the
    /// lock `deny_list_add` takes: a revoke is either fully before the release
    /// (nothing runs and this returns false) or fully after it. Relay grants
    /// additionally require their original fingerprint and switch revision.
    pub fn release_unless_psk_denied(&self, name: &str, release: &mut dyn FnMut()) -> bool {
        self.release_at(None, name, release)
    }

    fn release_at(
        &self,
        origin: Option<RequestOrigin>,
        name: &str,
        release: &mut dyn FnMut(),
    ) -> bool {
        let inner = lock(&self.inner);
        let Ok(_permit) = self.permit(&inner) else {
            return false;
        };
        let denied = match origin {
            Some(request) => {
                request.revision != inner.revision
                    || inner.denied(&request.fp, Some(name)).is_some()
            }
            None => inner.deny.contains_psk(name),
        };
        if denied {
            return false;
        }
        release();
        drop(inner);
        true
    }

    /// The gate secret grants send through. It holds the broker weakly; once
    /// the broker is gone, nothing is released.
    pub fn release_gate(self: &Arc<Self>) -> crate::secret_grant::ReleaseGate {
        let weak = Arc::downgrade(self);
        Arc::new(move |origin, name: &str, release: &mut dyn FnMut()| {
            origin.is_some()
                && weak
                    .upgrade()
                    .is_some_and(|b| b.release_at(origin, name, release))
        })
    }

    /// Tests pause here to race a revoke against a release.
    #[cfg(test)]
    fn race_point(&self, at: &'static str) {
        let hook = lock(&self.race_hook).clone();
        if let Some(hook) = hook {
            hook(at);
        }
    }

    #[cfg(not(test))]
    fn race_point(&self, _at: &'static str) {}

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn page_url(&self, id: &str) -> String {
        format!("{}/r/{id}", self.settings.origin)
    }

    pub fn start_audit_sinks(&self, sinks: crate::audit::Sinks) -> Result<(), String> {
        sinks.start(&self.audit)
    }

    /// Share the single local writer (including its chain and sinks) with secret grants.
    pub fn audit_log(&self) -> Arc<AuditFile> {
        Arc::clone(&self.audit)
    }

    pub fn audit(&self, event: &str, fields: serde_json::Value) -> Result<(), String> {
        self.audit.write(event, fields)
    }

    pub(crate) fn audit_health(&self) -> &'static str {
        self.audit.health()
    }

    #[cfg(test)]
    pub(crate) fn fail_next_audit(&self) {
        self.audit.fail_next_append(5);
    }

    #[cfg(test)]
    pub(crate) fn fail_next_audit_sync(&self) {
        self.audit.fail_next_sync();
    }

    pub fn relay_up(&self) -> bool {
        self.relay_up.load(Ordering::SeqCst)
    }

    pub fn set_relay_up(&self, up: bool) {
        if self.relay_up.swap(up, Ordering::SeqCst) != up {
            if up {
                self.metrics.up.inc();
            } else {
                self.metrics.down.inc();
            }
            eprintln!("relay {}", if up { "connected" } else { "disconnected" });
            let _ = self.audit(if up { "relay_up" } else { "relay_down" }, json!({}));
        }
    }

    /// Keep the shared directory lock through each final reply, not through
    /// a fetch, a human decision, or a network wait. Missing state denies.
    fn permit(&self, inner: &Inner) -> Result<Option<std::os::fd::OwnedFd>, ()> {
        if inner.retired {
            return Err(());
        }
        let Some(control) = &self.control else {
            return Ok(None);
        };
        let (guard, state) = control.read().map_err(|_| ())?;
        if state.paused || state.revision != inner.revision {
            return Err(());
        }
        Ok(Some(guard))
    }

    /// A changed revision retires the whole SDK connection even when both
    /// pause and resume happened between ticks. Release checks do not poll.
    pub(crate) fn relay_current(&self) -> bool {
        let mut inner = lock(&self.inner);
        if self.permit(&inner).is_ok() {
            return true;
        }
        if inner.retired {
            return false;
        }
        inner.retired = true;
        inner.queue.clear();
        inner.session_names.clear();
        inner.windows.clear();
        inner.csrf.clear();
        for req in inner.requests.values() {
            let mut state = lock(&req.state);
            if matches!(*state, State::Waiting(..)) {
                let denied = State::Denied {
                    by: "broker".into(),
                    why: "releases paused".into(),
                };
                if let State::Waiting(reply, _) = std::mem::replace(&mut *state, denied) {
                    self.settings.schedule.record(Outcome::Denied, Some("item"));
                    let _ = reply.send(deny_reply());
                    self.metrics.denied.inc();
                    self.metrics.wait.observe(req.received_at.elapsed());
                }
            }
        }
        // SecretService::settle takes the secret lock before the broker lock.
        drop(inner);
        if let Some(svc) = self.secret_service() {
            svc.cancel_pending();
        }
        false
    }

    /// Only a fresh SDK client can enter the new revision.
    pub fn new_session(&self) -> bool {
        self.relay_current();
        let mut inner = lock(&self.inner);
        if let Some(control) = &self.control {
            let Ok((_guard, state)) = control.read() else {
                return false;
            };
            if state.paused || state.revision < inner.revision {
                return false;
            }
            // Do not cross a transition between the two reads without cleanup.
            if !inner.retired && state.revision != inner.revision {
                return false;
            }
            if inner.revision != state.revision && control.applied(&state).is_err() {
                return false;
            }
            inner.revision = state.revision;
            inner.retired = false;
        }
        inner.queue.clear();
        inner.session_names.clear();
        true
    }

    // ---- events from the SDK ----

    /// A handshake completed with one of our PSKs. Not yet proof: under
    /// NNpsk2 the initiator only proves it holds the PSK with its first
    /// encrypted message, so the pairing is confirmed in `on_request`.
    pub fn on_handshake(&self, fp: &IdentityFingerprint, name: Option<&str>) {
        self.handshake_at(None, fp, name);
    }

    fn handshake_at(&self, revision: Option<u64>, fp: &IdentityFingerprint, name: Option<&str>) {
        let mut inner = lock(&self.inner);
        if inner.retired || revision.is_some_and(|r| r != inner.revision) {
            return;
        }
        let name = name.unwrap_or("(unnamed)").to_owned();
        eprintln!("handshake from {} with PSK {name}", fp_short(fp));
        inner.session_names.insert(*fp, name);
    }

    /// The hook's half of correlation: remember the request ID, in order.
    pub fn on_requested(
        &self,
        fp: &IdentityFingerprint,
        query: &CredentialQuery,
        request_id: &str,
    ) {
        self.requested_at(None, fp, query, request_id);
    }

    fn requested_at(
        &self,
        revision: Option<u64>,
        fp: &IdentityFingerprint,
        query: &CredentialQuery,
        request_id: &str,
    ) {
        let unix = unix_now();
        let mut inner = lock(&self.inner);
        if inner.retired || revision.is_some_and(|r| r != inner.revision) {
            return;
        }
        let replay = inner.replay.check_and_insert(request_id, unix);
        let name = inner.session_names.get(fp).cloned();
        let revision = inner.revision;
        inner.queue.push_back(Seen {
            revision,
            request_id: clean_text(request_id, 128),
            fp: *fp,
            query: QueryKey::from(query),
            at: Instant::now(),
            unix,
            replay,
            name,
        });
    }

    /// Classify each SDK send independently of the number or order of replies
    /// in flight. A requester-controlled query alone must never hide a release.
    fn on_sent(
        &self,
        approved: bool,
        fp: &IdentityFingerprint,
        request_id: &str,
        query: &CredentialQuery,
        credential_id: Option<&str>,
    ) {
        let request_id = clean_text(request_id, 128);
        let mut fields = json!({"request_id": request_id, "fingerprint": fp_grouped(fp)});
        let read = secret_protocol::is_read_query(query)
            && (!approved || credential_id == Some(secret_protocol::READ_CREDENTIAL_ID));
        if read {
            fields["operation"] = json!("secret_read");
            fields["destination"] = json!("stdout");
        }
        if !approved {
            self.metrics.deny_sent.inc();
            let reason = if read { "secret_read" } else { "deny_sent" };
            self.audit_limited(Some(fp), reason, "deny_sent", fields);
        } else if secret_protocol::is_list_query(query)
            && credential_id == Some(secret_protocol::LIST_CREDENTIAL_ID)
        {
            self.audit_limited(Some(fp), "secret_list", "secret_list", fields);
        } else {
            self.metrics.sent.inc();
            let _ = self.audit("release", fields);
        }
    }

    /// Write the first listing or refusal per fingerprint and reason,
    /// then one `throttled` summary per period. Return whether the throttle
    /// allowed a line, so denial pushes use the same budget without changing
    /// the decision or the audit count.
    fn audit_limited(
        &self,
        fp: Option<&IdentityFingerprint>,
        why: &'static str,
        event: &'static str,
        fields: serde_json::Value,
    ) -> bool {
        let key = ThrottleKey {
            fp: fp.copied(),
            why,
            event,
        };
        let (key, verdict) = lock(&self.inner).throttle.check(
            key,
            ThrottleKey { fp: None, ..key },
            Instant::now(),
            unix_now(),
        );
        match verdict {
            Verdict::Write => {
                let _ = self.audit(event, fields);
            }
            Verdict::Suppress => return false,
            Verdict::Summary {
                count,
                first_unix,
                last_unix,
            } => self.audit_throttled(&key, count, first_unix, last_unix),
        }
        true
    }

    fn audit_throttled(&self, key: &ThrottleKey, count: u64, first: u64, last: u64) {
        let fingerprint = key
            .fp
            .as_ref()
            .map_or_else(|| "(many)".to_owned(), fp_grouped);
        let _ = self.audit(
            "throttled",
            json!({"of": key.event, "why": key.why, "fingerprint": fingerprint,
                   "count": count, "first": first, "last": last}),
        );
    }

    /// The consumer's half: decide what happens to one request.
    pub fn on_request(
        self: &Arc<Self>,
        query: CredentialQuery,
        fp: IdentityFingerprint,
        reply: Reply,
    ) {
        let seen = {
            let mut inner = lock(&self.inner);
            let seen = inner.queue.pop_front();
            if self.permit(&inner).is_err() {
                let _ = reply.send(deny_reply());
                return;
            }
            match seen {
                Some(s) if s.fp == fp && s.query == QueryKey::from(&query) => Some(s),
                _ => {
                    inner.queue.clear();
                    None
                }
            }
        };
        let Some(seen) = seen else {
            self.metrics.refused("request ID correlation failed");
            let _ = reply.send(deny_reply());
            eprintln!(
                "request from {} denied: no matching request ID",
                fp_short(&fp)
            );
            if !self.audit_limited(
                Some(&fp),
                "request ID correlation failed",
                "deny",
                json!({"why": "request ID correlation failed", "fingerprint": fp_grouped(&fp), "by": "broker"}),
            ) {
                return;
            }
            self.push.send(Push {
                title: "aac: request denied".into(),
                body: "A request was denied: the broker could not match it to its request ID."
                    .into(),
                priority: Priority::High,
                click: None,
            });
            return;
        };
        if secret_protocol::is_secret_query(&query) {
            self.on_secret(&seen, query, reply);
            return;
        }
        let requester = seen.name.clone().unwrap_or_else(|| "(unknown)".into());
        if self.is_identity(&requester) {
            self.refuse_identity_item(&seen, &requester, &query, reply);
            return;
        }
        let renamed = self.confirm_pairing(&fp, &requester);

        let replay = match seen.replay {
            ReplayCheck::Fresh => None,
            ReplayCheck::Replayed => Some("request ID seen in the last 24 h"),
            ReplayCheck::Refused(why) => Some(why),
        };

        // Deny-list, window and the decision itself under one lock, so a
        // deny-list change is either fully before or fully after this request.
        // A release under a window is sent under it too.
        let mut closed = Vec::new();
        let next = {
            let mut inner = lock(&self.inner);
            if seen.revision != inner.revision || self.permit(&inner).is_err() {
                let _ = reply.send(deny_reply());
                return;
            }
            if renamed {
                // Which PSK this fingerprint holds is in doubt: close its windows.
                closed = inner.close_windows(|k| k.0 == fp);
            }
            let refused = replay
                .or_else(|| inner.denied(&fp, seen.name.as_deref()))
                .or_else(|| renamed.then_some(RENAMED));
            let parsed = match refused {
                Some(why) => {
                    let (item, reason) = match parse_query(&query, &self.item.id) {
                        Ok(reason) => (self.item.id.clone(), reason),
                        Err(r) => (r.item, r.reason),
                    };
                    Err(Refusal { why, item, reason })
                }
                None => parse_query(&query, &self.item.id),
            };
            match parsed {
                Err(r) => Next::Refuse(r, reply),
                Ok(reason) => {
                    // Only a window opened for this fingerprint *and* this PSK.
                    let window = seen
                        .name
                        .as_ref()
                        .and_then(|psk| inner.windows.get(&(fp, psk.clone(), self.item.id.clone())))
                        .filter(|w| w.until > Instant::now())
                        .map(|w| w.until_unix);
                    let waiting = inner.requests.values().filter(|r| r.is_waiting()).count();
                    if let Some(until_unix) = window {
                        if self.send_under_window(
                            &inner, &seen, &requester, &reason, until_unix, reply,
                        ) {
                            Next::Released(reason, until_unix)
                        } else {
                            Next::Settled
                        }
                    } else if waiting >= self.settings.max_waiting {
                        Next::Refuse(
                            Refusal {
                                why: "too many requests waiting",
                                item: self.item.id.clone(),
                                reason,
                            },
                            reply,
                        )
                    } else {
                        let Some(prompt) = self.settings.schedule.start() else {
                            drop(inner);
                            self.settings.schedule.record(Outcome::Denied, Some("item"));
                            self.metrics.denied.inc();
                            let _ = reply.send(deny_reply());
                            self.audit_limited(
                                Some(&fp),
                                "quiet hours",
                                "deny",
                                json!({"by":"broker","why":"quiet hours"}),
                            );
                            return;
                        };
                        let req = Arc::new(Request {
                            id: random_hex(16),
                            request_id: seen.request_id.clone(),
                            fp,
                            requester: requester.clone(),
                            item_id: self.item.id.clone(),
                            item_label: self.item.label.clone(),
                            reason: reason.clone(),
                            received_unix: seen.unix,
                            psk: seen.name.clone(),
                            received_at: seen.at,
                            deadline: seen.at + self.settings.expiry,
                            state: Mutex::new(State::Waiting(reply, prompt)),
                        });
                        let logged = self.audit(
                            "request",
                            json!({
                                "id": req.id, "request_id": req.request_id, "requester": requester,
                                "fingerprint": fp_grouped(&fp), "item_id": req.item_id,
                                "item_label": req.item_label, "reason": reason,
                            }),
                        );
                        if logged.is_err() {
                            self.metrics.refused("audit failed");
                            // Not logged, so not served. Dropping the request drops its sender: a deny.
                            return;
                        }
                        inner.requests.insert(req.id.clone(), Arc::clone(&req));
                        return self.announce(req);
                    }
                }
            }
        };
        self.audit_closed(&closed, "broker");
        match next {
            // After a rename the pairing push already said it was denied.
            Next::Refuse(r, reply) => self.refuse(&seen, &requester, r, reply, !renamed),
            Next::Released(reason, until_unix) => {
                self.after_auto_release(&seen, &requester, reason, until_unix)
            }
            Next::Settled => {}
        }
    }

    fn announce(self: &Arc<Self>, req: Arc<Request>) {
        eprintln!(
            "request {} from {} ({}) waiting",
            req.id,
            req.requester,
            fp_short(&req.fp)
        );
        self.spawn_expiry(req.clone());
        let mut state = lock(&req.state);
        let State::Waiting(reply, Prompt::Sent(at)) = &mut *state else {
            return;
        };
        if reply.is_closed() || Instant::now() >= req.deadline {
            return;
        }
        // The request audit can block. Start the escalation delay at enqueue.
        *at = Instant::now();
        let secs = self.settings.expiry.as_secs();
        self.push.send(Push {
            title: format!("Approve {}?", req.requester),
            body: format!(
                "{} requests {}.\nReason: {}\nExpires in {secs} s.",
                req.requester, req.item_label, req.reason
            ),
            priority: Priority::High,
            click: Some(self.page_url(&req.id)),
        });
    }

    /// Record that `fp` proved PSK `name`. True if it had proved another
    /// PSK before: the caller denies the request.
    fn confirm_pairing(&self, fp: &IdentityFingerprint, name: &str) -> bool {
        let observed = lock(&self.inner)
            .pairings
            .observe(&fp_hex(fp), name, unix_now());
        let (title, body, old) = match observed {
            Ok(Observed::Known) => return false,
            Ok(Observed::New) => (
                format!("New aac pairing: {name}"),
                format!(
                    "A requester paired with PSK {name}, fingerprint {}.",
                    fp_short(fp)
                ),
                None,
            ),
            Ok(Observed::Renamed { old }) => (
                format!("aac pairing changed: {name}"),
                format!(
                    "Fingerprint {} now uses PSK {name} (was {old}). Its request was denied \
                     and its approval windows closed. If this is unexpected, deny-list it.",
                    fp_short(fp)
                ),
                Some(old),
            ),
            Err(e) => {
                eprintln!("{e}");
                return false;
            }
        };
        let renamed = old.is_some();
        let _ = self.audit(
            "pairing",
            json!({"requester": name, "fingerprint": fp_grouped(fp), "was": old}),
        );
        // An identity name is already configured. Record the row so it can be
        // deny-listed, and do not phone the approver for that pairing.
        if !self.is_identity(name) {
            self.push.send(Push {
                title,
                body,
                priority: Priority::High,
                click: Some(self.settings.origin.clone()),
            });
        }
        renamed
    }

    fn audit_closed(&self, closed: &[(IdentityFingerprint, String, String)], by: &str) {
        for (fp, requester, item) in closed {
            let _ = self.audit(
                "window_revoke",
                json!({"requester": requester, "fingerprint": fp_grouped(fp), "item_id": item, "by": by}),
            );
        }
    }

    fn refuse(&self, seen: &Seen, requester: &str, r: Refusal, reply: Reply, push: bool) {
        self.metrics.refused(r.why);
        let _ = reply.send(deny_reply());
        eprintln!(
            "request from {requester} ({}) denied: {}",
            fp_short(&seen.fp),
            r.why
        );
        let notify = self.audit_limited(
            Some(&seen.fp),
            r.why,
            "deny",
            json!({
                "request_id": seen.request_id, "requester": requester,
                "fingerprint": fp_grouped(&seen.fp), "item": r.item, "reason": r.reason,
                "why": r.why, "by": "broker",
            }),
        );
        let label = if r.item == self.item.id {
            self.item.label.clone()
        } else {
            r.item.clone()
        };
        let reason = if r.reason.is_empty() {
            "(none)".to_owned()
        } else {
            r.reason.clone()
        };
        self.keep_finished(
            seen,
            requester,
            &label,
            &r.reason,
            State::Denied {
                by: "broker".into(),
                why: r.why.into(),
            },
        );
        if !push || !notify {
            return;
        }
        self.push.send(Push {
            title: format!("Denied: {requester}"),
            body: format!(
                "Denied at once: {}.\nItem: {label}\nReason: {reason}",
                r.why
            ),
            priority: Priority::High,
            click: None,
        });
    }

    /// Release under a window: write the line, then send. The caller holds
    /// `inner`, so its window and deny-list checks still hold when this
    /// sends. False if the line could not be written; a deny went out.
    fn send_under_window(
        &self,
        inner: &Inner,
        seen: &Seen,
        requester: &str,
        reason: &str,
        until_unix: u64,
        reply: Reply,
    ) -> bool {
        let logged = self.audit(
            "auto_release",
            json!({
                "request_id": seen.request_id, "requester": requester,
                "fingerprint": fp_grouped(&seen.fp), "item_id": self.item.id,
                "item_label": self.item.label, "reason": reason, "window_until": until_unix,
            }),
        );
        if logged.is_err() {
            self.metrics.refused("audit failed");
            let _ = reply.send(deny_reply());
            return false;
        }
        self.race_point("window:before-send");
        let Ok(_permit) = self.permit(inner) else {
            let _ = reply.send(deny_reply());
            return false;
        };
        self.metrics.auto.inc();
        let _ = reply.send(CredentialRequestReply {
            approved: true,
            credential: Some(self.item.credential()),
            credential_id: Some(self.item.id.clone()),
        });
        true
    }

    fn after_auto_release(&self, seen: &Seen, requester: &str, reason: String, until_unix: u64) {
        eprintln!(
            "request from {requester} ({}) released under a window",
            fp_short(&seen.fp)
        );
        self.keep_finished(
            seen,
            requester,
            &self.item.label,
            &reason,
            State::AutoReleased { until_unix },
        );
        self.push.send(Push {
            title: format!("Released to {requester}"),
            body: format!(
                "{} released to {requester} under a window until {}.\nReason: {reason}",
                self.item.label,
                hhmm_utc(until_unix)
            ),
            priority: Priority::Default,
            click: Some(self.settings.origin.clone()),
        });
    }

    /// Show a request that was settled without the page.
    fn keep_finished(&self, seen: &Seen, requester: &str, label: &str, reason: &str, state: State) {
        let mut inner = lock(&self.inner);
        if inner.requests.len() >= MAX_KEPT_REQUESTS {
            return;
        }
        let req = Request {
            id: random_hex(16),
            request_id: seen.request_id.clone(),
            fp: seen.fp,
            requester: requester.to_owned(),
            item_id: self.item.id.clone(),
            item_label: label.to_owned(),
            reason: reason.to_owned(),
            received_unix: seen.unix,
            psk: seen.name.clone(),
            received_at: seen.at,
            deadline: seen.at + self.settings.expiry,
            state: Mutex::new(state),
        };
        inner.requests.insert(req.id.clone(), Arc::new(req));
    }

    fn item_prompt_live(&self, id: &str, deadline: Instant, audience: Audience) -> bool {
        // Same lock order as approval: broker, switch permit, request state.
        let inner = lock(&self.inner);
        let Some(req) = inner.requests.get(id) else {
            return false;
        };
        let Ok(_permit) = self.permit(&inner) else {
            return false;
        };
        let state = lock(&req.state);
        matches!(&*state, State::Waiting(reply, _) if !reply.is_closed())
            && inner.denied(&req.fp, req.psk.as_deref()).is_none()
            && self.settings.schedule.permits(audience, |_| true)
            && req.deadline == deadline
            && Instant::now() < deadline
    }

    pub fn schedule_tick(self: &Arc<Self>) {
        let schedule = &self.settings.schedule;
        if !schedule.enabled() {
            return;
        }
        schedule.digest(self.push.as_ref());
        if schedule.scheduled() {
            let inner = lock(&self.inner);
            if let Ok(_permit) = self.permit(&inner) {
                for req in inner.requests.values() {
                    let mut state = lock(&req.state);
                    let State::Waiting(reply, prompt) = &mut *state else {
                        continue;
                    };
                    if Instant::now() >= req.deadline {
                        continue;
                    }
                    if reply.is_closed() {
                        *state = State::Denied {
                            by: "broker".into(),
                            why: "request ended".into(),
                        };
                        schedule.record(Outcome::Denied, Some("item"));
                        self.metrics.denied.inc();
                        self.metrics.wait.observe(req.received_at.elapsed());
                        let _ = self.audit(
                            "deny",
                            json!({"id":req.id,"by":"broker","why":"request ended"}),
                        );
                    } else if schedule.due(*prompt)
                        && inner.denied(&req.fp, req.psk.as_deref()).is_none()
                    {
                        schedule.dispatch(
                            prompt,
                            Some(self.push.as_ref()),
                            self.page_url(&req.id),
                            |_| true,
                            recheck(self, &req.id, req.deadline, Self::item_prompt_live),
                        );
                    }
                }
            }
        }
        // The grant gate takes the broker lock; never nest it in reverse.
        if let Some(svc) = self.secret_service() {
            svc.schedule_tick();
        }
    }

    fn spawn_expiry(self: &Arc<Self>, req: Arc<Request>) {
        // Weak, so a dropped broker releases its state-directory lock even
        // while this sleep is still pending. The task does nothing once the
        // owner is gone.
        let reminder_at = (req.received_at + self.settings.reminder).min(req.deadline);
        let deadline = req.deadline;
        let broker = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep_until(reminder_at).await;
            if let Some(broker) = broker.upgrade()
                && !broker.settings.schedule.has_backup()
                && let inner = lock(&broker.inner)
                && let Ok(_permit) = broker.permit(&inner)
                && inner.denied(&req.fp, req.psk.as_deref()).is_none()
                && let State::Waiting(reply, Prompt::Sent(_)) = &*lock(&req.state)
                && !reply.is_closed()
                && Instant::now() < req.deadline
                && !broker.settings.schedule.quiet()
            {
                let left = req
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                broker.push.send(Push {
                    title: format!("Still waiting: {}", req.requester),
                    body: format!(
                        "{} requests {}.\nReason: {}\nExpires in {left} s.",
                        req.requester, req.item_label, req.reason
                    ),
                    priority: Priority::High,
                    click: Some(broker.page_url(&req.id)),
                });
            }
            tokio::time::sleep_until(deadline).await;
            let Some(broker) = broker.upgrade() else {
                return;
            };
            let expired = {
                let mut st = lock(&req.state);
                expire_locked(&mut st)
            };
            if let Some(prompt) = expired {
                broker.after_expiry(&req, "timer", prompt);
            }
        });
    }

    fn after_expiry(&self, req: &Request, via: &str, prompt: Prompt) {
        self.settings
            .schedule
            .record(Outcome::Expired, Some("item"));
        self.metrics.expired.inc();
        self.metrics.wait.observe(req.received_at.elapsed());
        eprintln!("request {} from {} expired", req.id, req.requester);
        let _ = self.audit(
            "expire",
            json!({"id": req.id, "request_id": req.request_id, "requester": req.requester,
                   "fingerprint": fp_grouped(&req.fp), "via": via}),
        );
        if prompt.queued() || self.settings.schedule.quiet() {
            return;
        }
        self.push.send(Push {
            title: format!("Expired: {}", req.requester),
            body: format!(
                "Nobody answered in time; nothing was released.\n{} requested {}.\nReason: {}",
                req.requester, req.item_label, req.reason
            ),
            priority: Priority::Default,
            click: None,
        });
    }

    fn lookup(&self, id: &str) -> Option<Arc<Request>> {
        lock(&self.inner).requests.get(id).cloned()
    }

    // ---- decisions from the page ----

    /// Approve once (`minutes` None) or for `minutes` (1..=max). Expiry is
    /// checked again here, under the same lock the timer takes.
    pub fn approve(&self, id: &str, by: &str, minutes: Option<u32>) -> Decision {
        if minutes.is_some_and(|m| m == 0 || m > self.settings.max_window_minutes) {
            return Decision::Failed;
        }
        let Some(req) = self.lookup(id) else {
            return Decision::NotFound;
        };
        self.race_point("approve:before-check");
        // The deny-list check, the release and the window all happen under
        // `inner`, the lock `deny_list_add` takes to record a revoke. A revoke
        // is then either fully before this tap, which it refuses, or fully
        // after the credential went out. Lock order: `inner`, then `state`.
        let mut inner = lock(&self.inner);
        if self.permit(&inner).is_err() || inner.denied(&req.fp, req.psk.as_deref()).is_some() {
            return Decision::AlreadyDecided;
        }
        let mut st = lock(&req.state);
        if !matches!(*st, State::Waiting(..)) {
            return if matches!(*st, State::Expired) {
                Decision::Expired
            } else {
                Decision::AlreadyDecided
            };
        }
        // Read the clock only once both locks are held: a tap that waited on
        // `inner` past the deadline is late, even if the timer has not run.
        let now = Instant::now();
        if now >= req.deadline {
            let prompt = expire_locked(&mut st).expect("waiting");
            drop(st);
            drop(inner);
            self.after_expiry(&req, "late tap", prompt);
            return Decision::Expired;
        }
        if matches!(*st, State::Waiting(_, Prompt::Queued)) {
            return Decision::NotFound;
        }
        let logged = self.audit(
            "approve",
            json!({"id": req.id, "request_id": req.request_id, "requester": req.requester,
                   "fingerprint": fp_grouped(&req.fp), "item_id": req.item_id,
                   "by": by, "minutes": minutes}),
        );
        if logged.is_err() {
            return Decision::Failed;
        }
        self.race_point("approve:before-send");
        let Ok(permit) = self.permit(&inner) else {
            return Decision::Failed;
        };
        if Instant::now() >= req.deadline {
            let prompt = expire_locked(&mut st).expect("waiting");
            drop(st);
            drop(permit);
            drop(inner);
            self.after_expiry(&req, "late commit", prompt);
            return Decision::Expired;
        }
        if matches!(&*st, State::Waiting(reply, _) if reply.is_closed()) {
            return Decision::Failed;
        }
        let previous = std::mem::replace(
            &mut *st,
            State::Approved {
                by: by.to_owned(),
                minutes,
            },
        );
        if let State::Waiting(reply, _) = previous
            && reply
                .send(CredentialRequestReply {
                    approved: true,
                    credential: Some(self.item.credential()),
                    credential_id: Some(self.item.id.clone()),
                })
                .is_err()
        {
            *st = State::Denied {
                by: "broker".into(),
                why: "request ended".into(),
            };
            self.settings.schedule.record(Outcome::Denied, Some("item"));
            self.metrics.denied.inc();
            self.metrics.wait.observe(req.received_at.elapsed());
            return Decision::Failed;
        }
        self.settings
            .schedule
            .record(Outcome::Approved, Some("item"));
        self.metrics.approved.inc();
        self.metrics.wait.observe(req.received_at.elapsed());
        drop(st);
        // Still under `inner`, so the deny-list check above still holds. No
        // window for a request whose PSK the broker didn't see.
        let opened = minutes.zip(req.psk.clone()).map(|(m, psk)| {
            let until_unix = unix_now() + u64::from(m) * 60;
            inner.windows.insert(
                (req.fp, psk, req.item_id.clone()),
                Window {
                    until: now + Duration::from_secs(u64::from(m) * 60),
                    until_unix,
                    requester: req.requester.clone(),
                    by: by.to_owned(),
                },
            );
            (m, until_unix)
        });
        drop(permit);
        drop(inner);
        eprintln!("request {} approved", req.id);

        let mut until_text = String::new();
        if let Some((m, until_unix)) = opened {
            let _ = self.audit(
                "window_open",
                json!({"requester": req.requester, "fingerprint": fp_grouped(&req.fp),
                       "item_id": req.item_id, "minutes": m, "until": until_unix, "by": by}),
            );
            until_text = format!(" and for {m} min, until {}", hhmm_utc(until_unix));
        }
        self.push.send(Push {
            title: format!("Approved: {}", req.requester),
            body: format!(
                "{} released to {} once{until_text}.\nApproved by {by}.",
                req.item_label, req.requester
            ),
            priority: Priority::Default,
            click: None,
        });
        Decision::Done
    }

    pub fn deny(&self, id: &str, by: &str) -> Decision {
        let Some(req) = self.lookup(id) else {
            return Decision::NotFound;
        };
        let mut st = lock(&req.state);
        if !matches!(*st, State::Waiting(..)) {
            return if matches!(*st, State::Expired) {
                Decision::Expired
            } else {
                Decision::AlreadyDecided
            };
        }
        if Instant::now() >= req.deadline {
            let prompt = expire_locked(&mut st).expect("waiting");
            drop(st);
            self.after_expiry(&req, "late tap", prompt);
            return Decision::Expired;
        }
        let previous = std::mem::replace(
            &mut *st,
            State::Denied {
                by: by.to_owned(),
                why: "denied on the page".into(),
            },
        );
        if let State::Waiting(reply, _) = previous {
            let _ = reply.send(deny_reply());
        }
        self.settings.schedule.record(Outcome::Denied, Some("item"));
        drop(st);
        self.metrics.denied.inc();
        self.metrics.wait.observe(req.received_at.elapsed());
        eprintln!("request {} denied on the page", req.id);
        let _ = self.audit(
            "deny",
            json!({"id": req.id, "request_id": req.request_id, "requester": req.requester,
                   "fingerprint": fp_grouped(&req.fp), "why": "denied on the page", "by": by}),
        );
        self.push.send(Push {
            title: format!("Denied: {}", req.requester),
            body: format!("{} denied {} to {}.", by, req.item_label, req.requester),
            priority: Priority::Default,
            click: None,
        });
        Decision::Done
    }

    /// Close the windows for (fingerprint, item), whatever their PSK.
    pub fn revoke_window(&self, fp: &IdentityFingerprint, item_id: &str, by: &str) -> bool {
        let closed = lock(&self.inner).close_windows(|k| k.0 == *fp && k.2 == item_id);
        let Some((_, requester, _)) = closed.first() else {
            return false;
        };
        let requester = requester.clone();
        self.audit_closed(&closed, by);
        self.push.send(Push {
            title: format!("Window closed: {requester}"),
            body: format!("{by} closed the approval window for {requester}."),
            priority: Priority::Default,
            click: None,
        });
        true
    }

    /// The PSK name `fp` last proved, if it is a real PSK name.
    fn paired_psk(inner: &Inner, hex: &str) -> Option<String> {
        inner
            .pairings
            .name_of(hex)
            .filter(|n| crate::secrets::valid_name(n))
            .map(str::to_owned)
    }

    /// Spend the form against the current pairing under the same lock as
    /// the mutation. A rename or eviction must not retarget either action.
    pub(crate) fn change_pairing(
        &self,
        fp: &IdentityFingerprint,
        by: &str,
        add: bool,
        csrf: &str,
    ) -> Result<bool, String> {
        let mut inner = lock(&self.inner);
        let hex = fp_hex(fp);
        let binding = pairing_binding(add, &hex, inner.pairings.name_of(&hex));
        if !self.take_csrf_locked(&mut inner, csrf, &binding, by) {
            return Ok(false);
        }
        if add {
            self.add_locked(inner, fp, by)
        } else {
            self.remove_locked(inner, fp, by)
        }
    }

    /// Deny-list a fingerprint and the PSK name it proved (a request under
    /// that PSK decrypted, so the name is not the relay's word): future
    /// requests from either are refused, their windows close and their
    /// waiting requests are denied. Only rotating the PSK truly revokes it.
    pub fn deny_list_add(&self, fp: &IdentityFingerprint, by: &str) -> Result<bool, String> {
        self.add_locked(lock(&self.inner), fp, by)
    }

    fn add_locked(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        fp: &IdentityFingerprint,
        by: &str,
    ) -> Result<bool, String> {
        let hex = fp_hex(fp);
        // One lock with `on_request`'s decision and with every release's
        // deny-list check and send: windows close in the same step, and no
        // release is between its check and its send while this runs.
        let psk = Self::paired_psk(&inner, &hex);
        let added = inner.deny.add(&hex, psk.as_deref(), by, unix_now())?;
        let hit = |f: &IdentityFingerprint, p: Option<&str>| {
            f == fp || (psk.is_some() && p == psk.as_deref())
        };
        let closed = inner.close_windows(|k| hit(&k.0, Some(&k.1)));
        let waiting: Vec<Arc<Request>> = inner
            .requests
            .values()
            .filter(|r| hit(&r.fp, r.psk.as_deref()))
            .cloned()
            .collect();
        drop(inner);
        self.audit_closed(&closed, by);
        for req in waiting {
            let mut st = lock(&req.state);
            if matches!(*st, State::Waiting(..)) {
                let previous = std::mem::replace(
                    &mut *st,
                    State::Denied {
                        by: by.to_owned(),
                        why: "deny-listed".into(),
                    },
                );
                if let State::Waiting(reply, _) = previous {
                    self.settings.schedule.record(Outcome::Denied, Some("item"));
                    let _ = reply.send(deny_reply());
                }
                drop(st);
                self.metrics.denied.inc();
                self.metrics.wait.observe(req.received_at.elapsed());
                let _ = self.audit(
                    "deny",
                    json!({"id": req.id, "request_id": req.request_id, "requester": req.requester,
                           "fingerprint": fp_grouped(&req.fp), "why": "deny-listed", "by": by}),
                );
            }
        }
        if added {
            let name = psk.clone().unwrap_or_default();
            let _ = self.audit(
                "deny_list_add",
                json!({"fingerprint": fp_grouped(fp), "requester": name, "psk": psk, "by": by}),
            );
            let what = match &psk {
                Some(p) => format!("{} and PSK {p}", fp_short(fp)),
                None => fp_short(fp),
            };
            self.push.send(Push {
                title: "aac: requester deny-listed".into(),
                body: format!("{by} deny-listed {what}."),
                priority: Priority::Default,
                click: None,
            });
        }
        Ok(added)
    }

    /// Undo `deny_list_add`: the fingerprint and the PSK name it proved.
    pub fn deny_list_remove(&self, fp: &IdentityFingerprint, by: &str) -> Result<bool, String> {
        self.remove_locked(lock(&self.inner), fp, by)
    }

    fn remove_locked(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        fp: &IdentityFingerprint,
        by: &str,
    ) -> Result<bool, String> {
        let hex = fp_hex(fp);
        let psk = Self::paired_psk(&inner, &hex);
        let removed = inner.deny.remove(Some(&hex), psk.as_deref())?;
        drop(inner);
        if removed {
            let _ = self.audit(
                "deny_list_remove",
                json!({"fingerprint": fp_grouped(fp), "psk": psk, "by": by}),
            );
            let what = match &psk {
                Some(p) => format!("{} and PSK {p}", fp_short(fp)),
                None => fp_short(fp),
            };
            self.push.send(Push {
                title: "aac: requester allowed again".into(),
                body: format!("{by} removed {what} from the deny-list."),
                priority: Priority::Default,
                click: None,
            });
        }
        Ok(removed)
    }

    /// Take a PSK name alone off the deny-list.
    pub fn deny_list_remove_psk(&self, name: &str, by: &str) -> Result<bool, String> {
        let removed = lock(&self.inner).deny.remove(None, Some(name))?;
        if removed {
            let _ = self.audit("deny_list_remove", json!({"psk": name, "by": by}));
            self.push.send(Push {
                title: "aac: PSK allowed again".into(),
                body: format!("{by} removed PSK {name} from the deny-list."),
                priority: Priority::Default,
                click: None,
            });
        }
        Ok(removed)
    }

    // ---- CSRF ----

    /// A single-use token for one form, bound to what it acts on and to the
    /// approver who loaded the page.
    pub fn issue_csrf(&self, binding: &str, email: &str) -> String {
        let token = random_hex(24);
        let mut inner = lock(&self.inner);
        if inner.csrf.len() >= MAX_CSRF {
            let ttl = self.settings.csrf_ttl;
            inner.csrf.retain(|_, e| e.issued.elapsed() < ttl);
            if inner.csrf.len() >= MAX_CSRF {
                Self::evict_csrf(&mut inner);
            }
        }
        inner.csrf.insert(
            token.clone(),
            CsrfEntry {
                binding: binding.to_owned(),
                email: email.to_owned(),
                issued: Instant::now(),
            },
        );
        token
    }

    /// Make room without touching a waiting request's tokens while others
    /// remain: a flood of page loads can't break a pending tap. Oldest first.
    fn evict_csrf(inner: &mut Inner) {
        let pending = |binding: &str| {
            binding
                .strip_prefix("request:")
                .and_then(|id| inner.requests.get(id))
                .is_some_and(|r| r.is_waiting())
        };
        let mut order: Vec<(bool, Instant, String)> = inner
            .csrf
            .iter()
            .map(|(t, e)| (pending(&e.binding), e.issued, t.clone()))
            .collect();
        order.sort();
        let excess = inner.csrf.len().saturating_sub(CSRF_EVICT_TO);
        for (_, _, token) in order.into_iter().take(excess) {
            inner.csrf.remove(&token);
        }
    }

    /// Spend a token. It is gone afterwards whether or not it matched.
    pub fn take_csrf(&self, token: &str, binding: &str, email: &str) -> bool {
        self.take_csrf_locked(&mut lock(&self.inner), token, binding, email)
    }

    fn take_csrf_locked(&self, inner: &mut Inner, token: &str, binding: &str, email: &str) -> bool {
        let Some(entry) = inner.csrf.remove(token) else {
            return false;
        };
        crate::util::ct_eq(entry.binding.as_bytes(), binding.as_bytes())
            && entry.email == email
            && entry.issued.elapsed() < self.settings.csrf_ttl
    }

    // ---- views ----

    fn view(&self, req: &Request, now: Instant) -> RequestView {
        let status = match &*lock(&req.state) {
            State::Waiting(..) => Status::Waiting,
            State::Approved { by, minutes } => Status::Approved {
                by: by.clone(),
                minutes: *minutes,
            },
            State::AutoReleased { until_unix } => Status::AutoReleased {
                until_unix: *until_unix,
            },
            State::Denied { by, why } => Status::Denied {
                by: by.clone(),
                why: why.clone(),
            },
            State::Expired => Status::Expired,
        };
        RequestView {
            id: req.id.clone(),
            requester: req.requester.clone(),
            fp_hex: fp_hex(&req.fp),
            item_label: req.item_label.clone(),
            reason: req.reason.clone(),
            received_unix: req.received_unix,
            expires_unix: req.received_unix + self.settings.expiry.as_secs(),
            secs_left: req.deadline.saturating_duration_since(now).as_secs(),
            status,
        }
    }

    pub fn request_view(&self, id: &str) -> Option<RequestView> {
        self.lookup(id)
            .filter(|r| !r.queued())
            .map(|r| self.view(&r, Instant::now()))
    }

    pub fn overview(&self) -> Overview {
        let now = Instant::now();
        let inner = lock(&self.inner);
        let mut requests: Vec<RequestView> = inner
            .requests
            .values()
            .filter(|r| !r.queued())
            .map(|r| self.view(r, now))
            .collect();
        requests.sort_by_key(|r| std::cmp::Reverse(r.received_unix));
        let mut windows: Vec<WindowView> = inner
            .windows
            .iter()
            .filter(|(_, w)| w.until > now)
            .map(|((fp, _, item), w)| WindowView {
                fp_hex: fp_hex(fp),
                requester: w.requester.clone(),
                item_id: item.clone(),
                item_label: if *item == self.item.id {
                    self.item.label.clone()
                } else {
                    item.clone()
                },
                until_unix: w.until_unix,
                by: w.by.clone(),
            })
            .collect();
        windows.sort_by_key(|w| w.until_unix);
        let identities = lock(&self.identity_names);
        let pairings = inner
            .pairings
            .entries()
            .iter()
            .map(|p| {
                let fingerprint_revoked = inner.deny.contains(&p.fp);
                PairingView {
                    fp_hex: p.fp.clone(),
                    name: p.name.clone(),
                    first_seen: p.first_seen,
                    last_seen: p.last_seen,
                    secret_identity: identities.contains(&p.name),
                    deny_listed: fingerprint_revoked || inner.deny.contains_psk(&p.name),
                    fingerprint_revoked,
                }
            })
            .collect();
        Overview {
            relay_up: self.relay_up(),
            own_fp: self.own_fp.clone(),
            requests,
            windows,
            pairings,
            deny_list: inner.deny.entries().to_vec(),
            deny_psks: inner.deny.psk_names().to_vec(),
            psk_names: self.psk_names.clone(),
        }
    }

    pub fn item_id(&self) -> &str {
        &self.item.id
    }

    /// Close ended windows, drop old finished requests and stale tokens.
    pub fn housekeeping(&self) {
        let now = Instant::now();
        let csrf_ttl = self.settings.csrf_ttl;
        let keep = self.settings.keep_finished;
        let mut ended: Vec<(IdentityFingerprint, String, String)> = Vec::new();
        let owed = {
            let mut inner = lock(&self.inner);
            inner.windows.retain(|(fp, _, item), w| {
                if w.until > now {
                    true
                } else {
                    ended.push((*fp, item.clone(), w.requester.clone()));
                    false
                }
            });
            inner.requests.retain(|_, r| {
                r.is_waiting() || now.saturating_duration_since(r.received_at) < keep
            });
            inner
                .csrf
                .retain(|_, e| now.saturating_duration_since(e.issued) < csrf_ttl);
            inner.throttle.flush(now)
        };
        // Summarise a flood that has since stopped.
        for o in owed {
            self.audit_throttled(&o.key, o.count, o.first_unix, o.last_unix);
        }
        for (fp, item, requester) in ended {
            let _ = self.audit(
                "window_end",
                json!({"requester": requester, "fingerprint": fp_grouped(&fp), "item_id": item}),
            );
        }
        if let Some(svc) = self.secret_service() {
            svc.expire();
        }
    }

    /// An identity credential can ask for a named secret. It cannot ask for
    /// the broker item, and it cannot open an approval window for that item.
    fn refuse_identity_item(
        &self,
        seen: &Seen,
        requester: &str,
        query: &CredentialQuery,
        reply: Reply,
    ) {
        let _ = self.confirm_pairing(&seen.fp, requester);
        let closed = {
            let mut inner = lock(&self.inner);
            inner.close_windows(|k| k.0 == seen.fp || k.1 == requester)
        };
        self.audit_closed(&closed, "broker");
        let (item, reason) = match parse_query(query, &self.item.id) {
            Ok(reason) => (self.item.id.clone(), reason),
            Err(r) => (r.item, r.reason),
        };
        self.refuse(
            seen,
            requester,
            Refusal {
                why: "an identity credential cannot request the broker item",
                item,
                reason,
            },
            reply,
            true,
        );
    }

    fn on_secret(&self, seen: &Seen, query: CredentialQuery, reply: Reply) {
        if !matches!(seen.replay, ReplayCheck::Fresh) {
            self.metrics.secret_refused.inc();
            let _ = reply.send(deny_reply());
            return;
        }
        let name = seen.name.clone().unwrap_or_default();
        if crate::secrets::valid_name(&name) {
            let renamed = self.confirm_pairing(&seen.fp, &name);
            if renamed {
                let closed = {
                    let mut inner = lock(&self.inner);
                    inner.close_windows(|k| k.0 == seen.fp)
                };
                self.audit_closed(&closed, "broker");
                self.metrics.secret_refused.inc();
                let _ = reply.send(deny_reply());
                return;
            }
        }
        if lock(&self.inner)
            .denied(&seen.fp, seen.name.as_deref())
            .is_some()
        {
            self.metrics.secret_refused.inc();
            let _ = reply.send(deny_reply());
            return;
        }
        let Some(svc) = self.secret_service() else {
            self.metrics.secret_refused.inc();
            let _ = reply.send(deny_reply());
            return;
        };
        let audit =
            secret_protocol::is_read_query(&query).then(|| crate::secret_grant::ReadAudit {
                log: Arc::clone(&self.audit),
                request_id: seen.request_id.clone(),
            });
        let origin = RequestOrigin {
            revision: seen.revision,
            fp: seen.fp,
        };
        svc.handle_at(Some(origin), &name, &query, reply, audit);
    }

    /// Requests still waiting, for the shutdown log line.
    pub fn waiting_count(&self) -> usize {
        lock(&self.inner)
            .requests
            .values()
            .filter(|r| r.is_waiting())
            .count()
    }
}

/// Mark a waiting request expired and drop its reply sender (the SDK then
/// sends a deny). Only the caller winning the transition counts the expiry.
fn expire_locked(st: &mut State) -> Option<Prompt> {
    let State::Waiting(_, prompt) = *st else {
        return None;
    };
    *st = State::Expired;
    Some(prompt)
}

/// The `AuditLog` the SDK calls from its event loop.
pub struct Hook(Arc<Broker>, u64);

impl Hook {
    /// The SDK event loop can outlive its handle. Never correlate a late
    /// handshake or request from before a pause with the new connection.
    pub fn new(broker: &Arc<Broker>) -> Self {
        Self(broker.clone(), lock(&broker.inner).revision)
    }
}

#[async_trait]
impl AuditLog for Hook {
    async fn write(&self, event: AuditEvent<'_>) {
        match event {
            AuditEvent::ConnectionEstablished {
                remote_identity,
                remote_name,
                ..
            } => {
                self.0
                    .handshake_at(Some(self.1), remote_identity, remote_name);
            }
            AuditEvent::CredentialRequested {
                query,
                remote_identity,
                request_id,
            } => {
                self.0
                    .requested_at(Some(self.1), remote_identity, query, request_id);
            }
            AuditEvent::CredentialApproved {
                remote_identity,
                request_id,
                query,
                credential_id,
                ..
            } => self
                .0
                .on_sent(true, remote_identity, request_id, query, credential_id),
            AuditEvent::CredentialDenied {
                remote_identity,
                request_id,
                query,
                credential_id,
                ..
            } => self
                .0
                .on_sent(false, remote_identity, request_id, query, credential_id),
            AuditEvent::SessionRefreshed { remote_identity } => {
                eprintln!("session refreshed for {}", fp_short(remote_identity));
            }
            AuditEvent::ConnectionRejected { remote_identity } => {
                eprintln!("pairing rejected for {}", fp_short(remote_identity));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
