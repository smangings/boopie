//! One-time secret grants held by central boopie.
//!
//! A grant binds an identity hash, the exact secrets and the variables they
//! are set as (or one bundle), the command digest, and an expiry. It is
//! single use. Pending grants are capped per identity.
//! Decided and expired grants are removed. One file that cannot be read does
//! not stop the others. Secret values are fetched only after the decision, and
//! only into the reply for that request.

use ap_client::{CredentialQuery, CredentialRequestReply};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Semaphore, oneshot};
use zeroize::Zeroizing;

use crate::broker::Decision;
use crate::bws::SecretSource;
use crate::identities::{self, Identity};
use crate::metrics::Counter;
use crate::permission::Permission;
use crate::push::{Notifier, Priority, Push};
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{self, Mapping, Release, Request, SecretQuery};
use crate::util::{random_hex, unix_now};

const EXPIRY_SECS: u64 = 100;
const PENDING_CAP: usize = 4;
const MAX_GRANT: u64 = 16 * 1024;
pub(crate) const NONCE_WINDOW: u64 = 24 * 60 * 60;
/// Newest nonces kept for one identity. Older ones are dropped before the file is written.
pub(crate) const NONCE_PER_IDENTITY: usize = 16;
/// A larger or unreadable nonce file is replaced with the pruned set. Startup still succeeds.
pub(crate) const MAX_NONCE_BYTES: u64 = 1024 * 1024;
const FETCH_SLOTS: usize = 2;
pub(crate) const NONCE_FILE: &str = "secret-nonces.json";

/// Runs `release` unless identity `name` is deny-listed, with no deny-list
/// change in between. Returns false, and runs nothing, when it is.
pub type ReleaseGate = Arc<dyn Fn(&str, &mut dyn FnMut()) -> bool + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    pub id: String,
    pub identity: String,
    /// The bundle asked for, if any. `secrets` is then its members.
    pub bundle: Option<String>,
    pub secrets: Vec<Mapping>,
    pub command_sha256: String,
    pub command_line: String,
    pub command_line_len: Option<usize>,
    pub status: String,
    pub secs_left: u64,
    pub by: String,
}

impl GrantView {
    /// One line for the request list: `VAR=SECRET` where they differ, and
    /// the bundle name first when there is one.
    pub fn summary(&self) -> String {
        let members = self
            .secrets
            .iter()
            .map(|m| {
                if m.env == m.secret {
                    m.secret.clone()
                } else {
                    format!("{}={}", m.env, m.secret)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        match &self.bundle {
            Some(bundle) => format!("bundle {bundle}: {members}"),
            None => members,
        }
    }
}

pub enum Submit {
    Replied,
    Pending(String),
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    version: u32,
    id: String,
    identity: String,
    credential_hash: String,
    /// Secret names. `env` is the variable each is set as; empty means the
    /// same names.
    names: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default)]
    bundle: Option<String>,
    command_sha256: String,
    command_line: String,
    #[serde(default)]
    command_line_len: Option<usize>,
    nonce: String,
    created_unix: u64,
    expires_unix: u64,
    status: String,
    #[serde(default)]
    by: String,
}

impl Stored {
    fn secrets(&self) -> Vec<Mapping> {
        if self.env.is_empty() {
            return self.names.iter().map(|n| Mapping::same(n)).collect();
        }
        self.env
            .iter()
            .zip(&self.names)
            .map(|(env, secret)| Mapping {
                env: env.clone(),
                secret: secret.clone(),
            })
            .collect()
    }
}

struct Waiter {
    reply: oneshot::Sender<CredentialRequestReply>,
    // Keep the entire original, including the identity used at the release
    // gate, the expiry and the preview shown to the approver.
    original: Stored,
}

struct NonceRec {
    at: u64,
    identity: String,
}

struct State {
    waiters: HashMap<String, Waiter>,
    nonces: HashMap<String, NonceRec>,
    now: Option<u64>,
    cleanup: Cleanup,
}

#[derive(Default)]
struct Cleanup {
    failed: bool,
    warned_at: Option<u64>,
    #[cfg(test)]
    fail_unlink: bool,
    #[cfg(test)]
    fail_listing: bool,
    #[cfg(test)]
    warnings: Vec<&'static str>,
}

impl Cleanup {
    fn unlink(&self, dir: &OwnedFd, id: &str) -> Result<(), String> {
        #[cfg(test)]
        if self.fail_unlink {
            return Err("canary-unlink-error".into());
        }
        safe_file::unlink_in_dir(dir, &file_name(id))
    }

    fn grant_ids(&self, dir: &OwnedFd) -> Result<HashSet<String>, String> {
        #[cfg(test)]
        if self.fail_listing {
            return Err("canary-listing-error".into());
        }
        Ok(safe_file::list_names(dir)?
            .into_iter()
            .filter_map(|name| {
                let id = name.strip_suffix(".json")?;
                valid_id(id).then(|| id.to_owned())
            })
            .collect())
    }
}

impl State {
    fn cleanup_failed(&mut self) {
        const WARNING: &str = "secret grant cleanup failed; will retry on the next expiry sweep";
        self.cleanup.failed = true;
        let now = now_of(self);
        if self
            .cleanup
            .warned_at
            .is_none_or(|last| now.saturating_sub(last) >= 60)
        {
            self.cleanup.warned_at = Some(now);
            eprintln!("{WARNING}");
            #[cfg(test)]
            self.cleanup.warnings.push(WARNING);
        }
    }
}

#[derive(Default)]
pub(crate) struct SecretMetrics {
    pub held: Counter,
    pub approved: Counter,
    pub denied: Counter,
    pub expired: Counter,
    pub released: Counter,
    pub refused: Counter,
}

pub struct SecretService {
    pub(crate) metrics: Arc<SecretMetrics>,
    grants: OwnedFd,
    nonce_path: PathBuf,
    identities: Vec<Identity>,
    source: Arc<dyn SecretSource>,
    notifier: Arc<dyn Notifier>,
    origin: String,
    state: Mutex<State>,
    slots: Arc<Semaphore>,
    runtime: tokio::runtime::Handle,
    gate: Mutex<ReleaseGate>,
}

impl SecretService {
    pub fn open(
        state_dir: &Path,
        identities: Vec<Identity>,
        source: Arc<dyn SecretSource>,
        notifier: Arc<dyn Notifier>,
        origin: &str,
    ) -> Result<Arc<Self>, String> {
        if identities.is_empty() {
            return Err("no identities".into());
        }
        let state = safe_file::open_dir(state_dir)?;
        safe_file::require_private_dir(&state)?;
        let grants = safe_file::ensure_private_dir(&state, "secret-grants")?;
        // Waiters are process-local. No old file can authorize a release,
        // and pre-upgrade files may contain an unmasked command. Unlink the
        // grant entries themselves without opening them or following links.
        let cleanup_error = |_| "cannot retire old secret grants".to_string();
        for name in safe_file::list_names(&grants).map_err(cleanup_error)? {
            // The final file and safe_file's interrupted write can coexist.
            let temporary = name
                .strip_prefix('.')
                .and_then(|s| s.strip_suffix(".json.tmp"));
            if name.strip_suffix(".json").is_some_and(valid_id) || temporary.is_some_and(valid_id) {
                safe_file::unlink_in_dir(&grants, &name).map_err(cleanup_error)?;
            }
        }
        let nonce_path = state_dir.join(NONCE_FILE);
        let mut nonces = load_nonces(&nonce_path)?;
        prune_nonces(&mut nonces, unix_now());
        let _ = save_nonces(&nonce_path, &nonces);
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| "secret grants need a running async runtime".to_string())?;
        Ok(Arc::new(Self {
            metrics: Arc::default(),
            grants,
            nonce_path,
            identities,
            source,
            notifier,
            origin: origin.trim_end_matches('/').to_owned(),
            state: Mutex::new(State {
                waiters: HashMap::new(),
                nonces,
                now: None,
                cleanup: Cleanup::default(),
            }),
            slots: Arc::new(Semaphore::new(FETCH_SLOTS)),
            runtime,
            gate: Mutex::new(Arc::new(|_: &str, release: &mut dyn FnMut()| {
                release();
                true
            })),
        }))
    }

    /// Tests pin the clock. Production leaves it unset.
    pub fn set_now(&self, unix: u64) {
        lock(&self.state).now = Some(unix);
    }

    /// Checked when a parked grant is approved, before the fetch, and again
    /// as the secret is sent, so a deny-list added at any point before the
    /// send stops the release.
    pub fn set_release_gate(&self, gate: ReleaseGate) {
        *lock(&self.gate) = gate;
    }

    fn release_denied(&self, name: &str) -> bool {
        let gate = Arc::clone(&lock(&self.gate));
        !gate(name, &mut || {})
    }

    pub(crate) fn waiting_count(&self) -> usize {
        lock(&self.state).waiters.len()
    }

    pub fn handle(
        &self,
        psk_name: &str,
        query: &CredentialQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) -> Submit {
        let parsed = match secret_protocol::decode_request(query) {
            Ok(Request::Release(parsed)) => parsed,
            Ok(Request::List(list)) => {
                let _ = reply.send(self.listing(psk_name, &list.id_hash));
                return Submit::Replied;
            }
            Err(_) => {
                self.metrics.refused.inc();
                let _ = reply.send(denied());
                return Submit::Replied;
            }
        };
        let outcome = {
            let mut st = lock(&self.state);
            self.expire_locked(&mut st);
            match identities::match_identity(&self.identities, psk_name, &parsed.id_hash) {
                Err(_) => Outcome::Deny(reply),
                Ok(identity) => {
                    if !self.remember_nonce(&mut st, &parsed.nonce, &identity.hash) {
                        Outcome::Deny(reply)
                    } else {
                        self.decide(&mut st, identity, &parsed, reply)
                    }
                }
            }
        };
        self.finish(outcome)
    }

    /// The names and permissions this identity may ask for. Nothing is
    /// fetched, nothing is pushed, and no nonce is kept: the reply holds no
    /// value, and the relay already refuses a replayed request ID.
    fn listing(&self, psk_name: &str, id_hash: &str) -> CredentialRequestReply {
        let identity = match identities::match_identity(&self.identities, psk_name, id_hash) {
            Ok(identity) if !self.release_denied(&identity.name) => identity,
            _ => return denied(),
        };
        match secret_protocol::credential_from_listing(&identity.listing()) {
            Ok(credential) => CredentialRequestReply {
                approved: true,
                credential: Some(credential),
                credential_id: Some(secret_protocol::LIST_CREDENTIAL_ID.into()),
            },
            Err(_) => denied(),
        }
    }

    pub fn approve(&self, id: &str, by: &str) -> Decision {
        self.settle(id, by, true)
    }

    pub fn deny(&self, id: &str, by: &str) -> Decision {
        self.settle(id, by, false)
    }

    pub fn view(&self, id: &str) -> Option<GrantView> {
        if !valid_id(id) {
            return None;
        }
        let mut st = lock(&self.state);
        let grant = self.checked_grant(&mut st, id).ok()?;
        Some(to_view(&grant, now_of(&st)))
    }

    pub fn list_pending(&self) -> Vec<GrantView> {
        let mut st = lock(&self.state);
        let now = now_of(&st);
        let mut out = Vec::new();
        self.sweep_locked(&mut st, |grant| {
            if grant.status == "pending" {
                out.push(to_view(grant, now));
            }
        });
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn expire(&self) {
        let mut st = lock(&self.state);
        self.expire_locked(&mut st);
    }

    fn decide(
        &self,
        st: &mut State,
        identity: &Identity,
        query: &SecretQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) -> Outcome {
        // A name with no grant, or a bundle this identity does not have, is
        // `never`. Otherwise the strictest permission among the secrets wins.
        let (secrets, bundle, permission) = match &query.release {
            Release::Bundle(name) => match identity.bundle(name) {
                Some(bundle) => (
                    bundle.secrets.clone(),
                    Some(bundle.name.clone()),
                    identity.bundle_permission(bundle),
                ),
                None => return Outcome::Deny(reply),
            },
            Release::Secrets(list) => {
                let permission = list.iter().fold(Permission::Always, |acc, m| {
                    acc.stricter(identity.permission(&m.secret).unwrap_or(Permission::Never))
                });
                (list.clone(), None, permission)
            }
        };
        match permission {
            Permission::Never => return Outcome::Deny(reply),
            Permission::Always => {
                return Outcome::Release {
                    secrets,
                    identity: identity.name.clone(),
                    reply,
                };
            }
            Permission::Approval => {}
        }
        let pending = st
            .waiters
            .values()
            .filter(|waiter| waiter.original.credential_hash == identity.hash)
            .count();
        if pending >= PENDING_CAP {
            return Outcome::Deny(reply);
        }
        let id = random_hex(16);
        let now = now_of(st);
        let grant = Stored {
            version: 1,
            id: id.clone(),
            identity: identity.name.clone(),
            credential_hash: identity.hash.clone(),
            names: secrets.iter().map(|m| m.secret.clone()).collect(),
            env: if secrets.iter().all(|m| m.env == m.secret) {
                Vec::new()
            } else {
                secrets.iter().map(|m| m.env.clone()).collect()
            },
            bundle,
            command_sha256: query.cmd.clone(),
            command_line: query.line.clone(),
            command_line_len: query.line_len,
            nonce: query.nonce.clone(),
            created_unix: now,
            expires_unix: now.saturating_add(EXPIRY_SECS),
            status: "pending".into(),
            by: String::new(),
        };
        if self.write_grant(&grant).is_err() {
            return Outcome::Deny(reply);
        }
        let body = format!("Command (client-reported, masked): {}", grant.command_line);
        st.waiters.insert(
            id.clone(),
            Waiter {
                reply,
                original: grant,
            },
        );
        self.notifier.send(Push {
            title: "Secret grant".into(),
            body,
            priority: Priority::High,
            click: Some(self.page_url(&id)),
        });
        Outcome::Parked(id)
    }

    fn finish(&self, outcome: Outcome) -> Submit {
        match outcome {
            Outcome::Deny(reply) => {
                self.metrics.refused.inc();
                let _ = reply.send(denied());
                Submit::Replied
            }
            Outcome::Parked(id) => {
                self.metrics.held.inc();
                Submit::Pending(id)
            }
            Outcome::Release {
                secrets,
                identity,
                reply,
            } => {
                self.release_later(secrets, identity, reply);
                Submit::Replied
            }
        }
    }

    fn settle(&self, id: &str, by: &str, allow: bool) -> Decision {
        if !valid_id(id) || by.is_empty() || by.len() > 254 {
            return Decision::NotFound;
        }
        let job = {
            let mut st = lock(&self.state);
            let mut grant = match self.checked_grant(&mut st, id) {
                Ok(grant) if grant.status == "pending" => grant,
                Ok(_) => return Decision::Expired,
                Err(decision) => return decision,
            };
            let Some(waiter) = st.waiters.remove(id) else {
                return Decision::Failed;
            };
            if !allow || self.release_denied(&grant.identity) {
                self.metrics.denied.inc();
                grant.status = "denied".into();
                grant.by = by.to_owned();
                if self.write_grant(&grant).is_err() {
                    let _ = waiter.reply.send(denied());
                    return Decision::Failed;
                }
                let _ = waiter.reply.send(denied());
                return Decision::Done;
            }
            grant.status = "used".into();
            grant.by = by.to_owned();
            let identity = grant.identity.clone();
            if self.write_grant(&grant).is_err() {
                self.metrics.refused.inc();
                let _ = waiter.reply.send(denied());
                return Decision::Failed;
            }
            self.metrics.approved.inc();
            Job {
                secrets: waiter.original.secrets(),
                identity,
                reply: waiter.reply,
            }
        };
        self.release_later(job.secrets, job.identity, job.reply);
        Decision::Done
    }

    /// Fetch off the caller. The relay consumer and the approval page both
    /// return before the secret store answers.
    fn release_later(
        &self,
        secrets: Vec<Mapping>,
        identity: String,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) {
        let source = Arc::clone(&self.source);
        let slots = Arc::clone(&self.slots);
        let metrics = self.metrics.clone();
        let gate = Arc::clone(&lock(&self.gate));
        self.runtime.spawn(async move {
            let Ok(_permit) = slots.acquire().await else {
                metrics.refused.inc();
                let _ = reply.send(denied());
                return;
            };
            // Nothing is fetched for an identity that is already deny-listed.
            if !gate(&identity, &mut || {}) {
                metrics.refused.inc();
                let _ = reply.send(denied());
                return;
            }
            let credential = match fetch_all(source.as_ref(), &secrets).await {
                Ok(values) => secret_protocol::credential_from_values(&values).ok(),
                Err(_) => None,
            };
            let Some(credential) = credential else {
                metrics.refused.inc();
                let _ = reply.send(denied());
                return;
            };
            // The fetch can be slow. Check again and send through the gate, so
            // a deny-list added while the store answered still stops this.
            let mut out = Some((reply, credential));
            gate(&identity, &mut || {
                if let Some((reply, credential)) = out.take() {
                    if reply
                        .send(CredentialRequestReply {
                            approved: true,
                            credential: Some(credential),
                            credential_id: Some("boopie-secret".into()),
                        })
                        .is_ok()
                    {
                        metrics.released.inc();
                    } else {
                        metrics.refused.inc();
                    }
                }
            });
            if let Some((reply, _)) = out.take() {
                metrics.refused.inc();
                let _ = reply.send(denied());
            }
        });
    }

    /// Check the raw binding under the state lock before *any* display or
    /// rewrite. Masking an edited preview could make it match the original.
    fn checked_grant(&self, st: &mut State, id: &str) -> Result<Stored, Decision> {
        let Some(waiter) = st.waiters.get(id) else {
            // Already decided or orphaned. Never rewrite an unbound file.
            self.retire(st, id);
            return Err(Decision::NotFound);
        };
        let mut grant = match self.read_grant(id) {
            Some(grant) if grant == waiter.original => grant,
            other => {
                if let Some(waiter) = st.waiters.remove(id) {
                    self.metrics.denied.inc();
                    let _ = waiter.reply.send(denied());
                }
                self.retire(st, id);
                return Err(if other.is_some_and(|g| g.status != "pending") {
                    Decision::AlreadyDecided
                } else {
                    Decision::Failed
                });
            }
        };
        if now_of(st) >= grant.expires_unix {
            grant.status = "expired".into();
            if let Some(waiter) = st.waiters.remove(id) {
                self.metrics.expired.inc();
                let _ = waiter.reply.send(denied());
            }
            self.retire(st, id);
        }
        Ok(grant)
    }

    // The waiter is already gone. A leftover file is the retry record, not
    // authority to display or release anything.
    fn retire(&self, st: &mut State, id: &str) {
        if st.cleanup.unlink(&self.grants, id).is_err() {
            st.cleanup_failed();
        }
    }

    fn sweep_locked(&self, st: &mut State, mut visit: impl FnMut(&Stored)) {
        st.cleanup.failed = false;
        let mut ids = match st.cleanup.grant_ids(&self.grants) {
            Ok(ids) => ids,
            Err(_) => {
                st.cleanup_failed();
                HashSet::new()
            }
        };
        // Even if listing fails, check every in-memory waiter for edits and expiry.
        ids.extend(st.waiters.keys().cloned());
        for id in ids {
            if let Ok(grant) = self.checked_grant(st, &id) {
                visit(&grant);
            }
        }
        if !st.cleanup.failed {
            st.cleanup.warned_at = None;
        }
    }

    fn expire_locked(&self, st: &mut State) {
        self.sweep_locked(st, |_| {});
        let now = now_of(st);
        prune_nonces(&mut st.nonces, now);
    }

    fn remember_nonce(&self, st: &mut State, nonce: &str, identity: &str) -> bool {
        let now = now_of(st);
        prune_nonces(&mut st.nonces, now);
        if st.nonces.contains_key(nonce) {
            return false;
        }
        evict_identity(
            &mut st.nonces,
            identity,
            NONCE_PER_IDENTITY.saturating_sub(1),
        );
        st.nonces.insert(
            nonce.to_owned(),
            NonceRec {
                at: now,
                identity: identity.to_owned(),
            },
        );
        save_nonces(&self.nonce_path, &st.nonces).is_ok() || {
            st.nonces.remove(nonce);
            false
        }
    }

    fn page_url(&self, id: &str) -> String {
        format!("{}/g/{id}", self.origin)
    }

    fn read_grant(&self, id: &str) -> Option<Stored> {
        if !valid_id(id) {
            return None;
        }
        let ReadFile::Bytes(bytes) =
            safe_file::read_in_dir(&self.grants, &file_name(id), MAX_GRANT).ok()?
        else {
            return None;
        };
        let grant: Stored = serde_json::from_slice(&bytes).ok()?;
        if grant.version != 1 || grant.id != id || !valid_id(&grant.id) {
            return None;
        }
        Some(grant)
    }

    fn write_grant(&self, grant: &Stored) -> Result<(), String> {
        let bytes = serde_json::to_vec(grant).map_err(|_| "cannot encode a grant".to_string())?;
        safe_file::write_in_dir(&self.grants, &file_name(&grant.id), &bytes)
    }

    #[cfg(test)]
    fn nonce_count(&self) -> usize {
        lock(&self.state).nonces.len()
    }

    #[cfg(test)]
    fn nonces_for(&self, identity: &str) -> usize {
        lock(&self.state)
            .nonces
            .values()
            .filter(|rec| rec.identity == identity)
            .count()
    }
}

enum Outcome {
    Deny(oneshot::Sender<CredentialRequestReply>),
    Release {
        secrets: Vec<Mapping>,
        identity: String,
        reply: oneshot::Sender<CredentialRequestReply>,
    },
    Parked(String),
}

struct Job {
    secrets: Vec<Mapping>,
    identity: String,
    reply: oneshot::Sender<CredentialRequestReply>,
}

/// Each secret is fetched once, even when it is set as two variables. The
/// result is keyed by variable.
async fn fetch_all(
    source: &dyn SecretSource,
    secrets: &[Mapping],
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut fetched: Vec<(&str, Zeroizing<String>)> = Vec::new();
    for mapping in secrets {
        if fetched.iter().any(|(name, _)| *name == mapping.secret) {
            continue;
        }
        fetched.push((
            mapping.secret.as_str(),
            source.fetch(&mapping.secret).await?,
        ));
    }
    let mut out = Vec::new();
    for mapping in secrets {
        if let Some((_, value)) = fetched.iter().find(|(name, _)| *name == mapping.secret) {
            out.push((mapping.env.clone(), value.clone()));
        }
    }
    Ok(out)
}

fn denied() -> CredentialRequestReply {
    CredentialRequestReply {
        approved: false,
        credential: None,
        credential_id: None,
    }
}

fn to_view(grant: &Stored, now: u64) -> GrantView {
    let secs_left = grant.expires_unix.saturating_sub(now);
    GrantView {
        id: grant.id.clone(),
        identity: grant.identity.clone(),
        bundle: grant.bundle.clone(),
        secrets: grant.secrets(),
        command_sha256: grant.command_sha256.clone(),
        command_line: grant.command_line.clone(),
        command_line_len: grant.command_line_len,
        status: grant.status.clone(),
        secs_left,
        by: grant.by.clone(),
    }
}

fn file_name(id: &str) -> String {
    format!("{id}.json")
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn now_of(st: &State) -> u64 {
    st.now.unwrap_or_else(unix_now)
}

fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Serialize, Deserialize)]
struct NonceFile {
    entries: Vec<NonceEntry>,
}

#[derive(Serialize, Deserialize)]
struct NonceEntry {
    n: String,
    t: u64,
    #[serde(default)]
    id: String,
}

fn load_nonces(path: &Path) -> Result<HashMap<String, NonceRec>, String> {
    match safe_file::read_path(path, MAX_NONCE_BYTES)? {
        ReadFile::Missing => Ok(HashMap::new()),
        ReadFile::Skip("size") => {
            eprintln!("{NONCE_FILE}: too large; starting with an empty nonce list");
            Ok(HashMap::new())
        }
        ReadFile::Skip(why) => Err(format!("{NONCE_FILE}: refused ({why})")),
        ReadFile::Bytes(bytes) => match serde_json::from_slice::<NonceFile>(&bytes) {
            Ok(file) => {
                let mut out = HashMap::new();
                for entry in file.entries {
                    if !secret_protocol::is_hex(&entry.n, 32)
                        || !secret_protocol::is_hex(&entry.id, 64)
                    {
                        continue;
                    }
                    out.insert(
                        entry.n,
                        NonceRec {
                            at: entry.t,
                            identity: entry.id,
                        },
                    );
                }
                Ok(out)
            }
            Err(_) => {
                eprintln!("{NONCE_FILE}: not valid; starting with an empty nonce list");
                Ok(HashMap::new())
            }
        },
    }
}

fn prune_nonces(nonces: &mut HashMap<String, NonceRec>, now: u64) {
    let cutoff = now.saturating_sub(NONCE_WINDOW);
    nonces.retain(|_, rec| rec.at >= cutoff);
    let mut by_id: HashMap<String, Vec<(u64, String)>> = HashMap::new();
    for (nonce, rec) in nonces.iter() {
        by_id
            .entry(rec.identity.clone())
            .or_default()
            .push((rec.at, nonce.clone()));
    }
    for entries in by_id.into_values() {
        evict_listed(nonces, entries, NONCE_PER_IDENTITY);
    }
}

fn evict_identity(nonces: &mut HashMap<String, NonceRec>, identity: &str, keep: usize) {
    let listed: Vec<(u64, String)> = nonces
        .iter()
        .filter(|(_, rec)| rec.identity == identity)
        .map(|(nonce, rec)| (rec.at, nonce.clone()))
        .collect();
    evict_listed(nonces, listed, keep);
}

fn evict_listed(
    nonces: &mut HashMap<String, NonceRec>,
    mut listed: Vec<(u64, String)>,
    keep: usize,
) {
    if listed.len() <= keep {
        return;
    }
    listed.sort_by_key(|entry| entry.0);
    let drop_n = listed.len() - keep;
    for (_, nonce) in listed.into_iter().take(drop_n) {
        nonces.remove(&nonce);
    }
}

fn save_nonces(path: &Path, nonces: &HashMap<String, NonceRec>) -> Result<(), String> {
    let file = NonceFile {
        entries: nonces
            .iter()
            .map(|(n, rec)| NonceEntry {
                n: n.clone(),
                t: rec.at,
                id: rec.identity.clone(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&file).map_err(|_| "cannot encode nonces".to_string())?;
    let Some(parent) = path.parent() else {
        return Err("nonce path has no directory".into());
    };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("nonce file name is not UTF-8".into());
    };
    let dir = safe_file::open_dir(parent)?;
    safe_file::write_in_dir(&dir, name, &bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{OpenOptionsExt, symlink};
    use std::sync::Mutex as StdMutex;

    use ap_client::CredentialQuery;
    use tokio::sync::oneshot;

    use super::*;
    use crate::identities::Bundle;
    use crate::permission::Permission;
    use crate::push::Recorder;
    use crate::secret_protocol::{self, ListQuery, Listing, Mapping, Release, SecretQuery};
    use crate::testutil::temp_dir;

    struct MapSource {
        values: HashMap<String, String>,
        calls: StdMutex<Vec<String>>,
    }

    impl SecretSource for MapSource {
        fn fetch<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
        > {
            let result = {
                self.calls.lock().expect("calls").push(name.to_owned());
                self.values
                    .get(name)
                    .cloned()
                    .map(Zeroizing::new)
                    .ok_or_else(|| "missing".into())
            };
            Box::pin(async move { result })
        }
    }

    struct World {
        svc: Arc<SecretService>,
        push: Arc<Recorder>,
        source: Arc<MapSource>,
        hash_a: String,
        hash_b: String,
        dir: PathBuf,
        /// Keeps the runtime that `open` captured alive for the test.
        #[allow(dead_code)]
        rt: tokio::runtime::Runtime,
    }

    fn identity(name: &str, hash: &str, grants: &[(&str, Permission)]) -> Identity {
        Identity {
            name: name.into(),
            hash: hash.into(),
            grants: grants
                .iter()
                .map(|(secret, permission)| crate::identities::IdentityGrant {
                    secret: (*secret).into(),
                    permission: *permission,
                })
                .collect(),
            bundles: Vec::new(),
        }
    }

    fn bundle(name: &str, members: &[(&str, &str)]) -> Bundle {
        Bundle {
            name: name.into(),
            secrets: members
                .iter()
                .map(|(env, secret)| Mapping {
                    env: (*env).into(),
                    secret: (*secret).into(),
                })
                .collect(),
            permission: None,
        }
    }

    fn world() -> World {
        let dir = temp_dir("grants");
        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);
        let source = Arc::new(MapSource {
            values: HashMap::from([
                ("FOO".into(), "value-foo".into()),
                ("BAR".into(), "value-bar".into()),
                ("OTHER".into(), "value-other".into()),
            ]),
            calls: StdMutex::new(Vec::new()),
        });
        let push = Arc::new(Recorder::default());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let _enter = rt.enter();
        let mut a = identity(
            "identity-a",
            &hash_a,
            &[
                ("FOO", Permission::Always),
                ("BAR", Permission::Approval),
                ("NOPE", Permission::Never),
            ],
        );
        a.bundles = vec![
            bundle("fast", &[("FOO", "FOO")]),
            bundle("deploy", &[("FOO", "FOO"), ("KEY", "BAR")]),
            bundle("blocked", &[("FOO", "FOO"), ("NOPE", "NOPE")]),
        ];
        let svc = SecretService::open(
            &dir,
            vec![
                a,
                identity("identity-b", &hash_b, &[("OTHER", Permission::Approval)]),
            ],
            Arc::clone(&source) as Arc<dyn SecretSource>,
            Arc::clone(&push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("open");
        svc.set_now(1_700_000_000);
        World {
            svc,
            push,
            source,
            hash_a,
            hash_b,
            dir,
            rt,
        }
    }

    fn query(hash: &str, names: &[&str], cmd: &str, nonce: &str) -> CredentialQuery {
        let secrets = names.iter().map(|s| Mapping::same(s)).collect();
        release_query(hash, Release::Secrets(secrets), cmd, nonce)
    }

    fn release_query(hash: &str, release: Release, cmd: &str, nonce: &str) -> CredentialQuery {
        let q = SecretQuery {
            release,
            cmd: cmd.into(),
            nonce: nonce.into(),
            id_hash: hash.into(),
            line: "cargo test".into(),
            line_len: None,
        };
        CredentialQuery::Id(secret_protocol::encode(&q).expect("encode"))
    }

    fn ask(
        w: &World,
        name: &str,
        hash: &str,
        names: &[&str],
        cmd: &str,
        nonce: &str,
    ) -> (Submit, oneshot::Receiver<CredentialRequestReply>) {
        let (tx, rx) = oneshot::channel();
        let submit = w.svc.handle(name, &query(hash, names, cmd, nonce), tx);
        (submit, rx)
    }

    fn password(reply: &CredentialRequestReply) -> String {
        reply
            .credential
            .as_ref()
            .and_then(|c| c.password.as_ref().map(|p| p.as_str().to_owned()))
            .unwrap_or_default()
    }

    /// A secret store that answers only once `go` is set; `seen` is set as
    /// soon as a fetch starts.
    struct Slow {
        seen: Arc<std::sync::atomic::AtomicBool>,
        go: Arc<std::sync::atomic::AtomicBool>,
    }

    impl SecretSource for Slow {
        fn fetch<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
        > {
            let seen = Arc::clone(&self.seen);
            let go = Arc::clone(&self.go);
            Box::pin(async move {
                seen.store(true, std::sync::atomic::Ordering::SeqCst);
                while !go.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                Ok(Zeroizing::new("value-foo".into()))
            })
        }
    }

    const CMD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CMD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn ask_release(
        w: &World,
        release: Release,
        cmd: &str,
        nonce: &str,
    ) -> (Submit, oneshot::Receiver<CredentialRequestReply>) {
        let (tx, rx) = oneshot::channel();
        let q = release_query(&w.hash_a, release, cmd, nonce);
        let submit = w.svc.handle("identity-a", &q, tx);
        (submit, rx)
    }

    fn values(reply: &CredentialRequestReply) -> HashMap<String, String> {
        let credential = reply.credential.as_ref().expect("credential");
        secret_protocol::values_from_credential(credential, None)
            .expect("values")
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect()
    }

    fn list(w: &World, psk_name: &str, hash: &str) -> CredentialRequestReply {
        let encoded = secret_protocol::encode_list(&ListQuery {
            id_hash: hash.into(),
        })
        .expect("encode");
        let (tx, rx) = oneshot::channel();
        let submit = w.svc.handle(psk_name, &CredentialQuery::Id(encoded), tx);
        assert!(matches!(submit, Submit::Replied));
        rx.blocking_recv().expect("reply")
    }

    #[test]
    fn a_listing_shows_names_and_permissions_and_fetches_nothing() {
        let w = world();
        let reply = list(&w, "identity-a", &w.hash_a);
        assert!(reply.approved);
        let listing: Listing =
            secret_protocol::listing_from_credential(reply.credential.as_ref().expect("data"))
                .expect("listing");
        let secrets: Vec<_> = listing
            .secrets
            .iter()
            .map(|s| (s.name.as_str(), s.permission))
            .collect();
        assert_eq!(
            secrets,
            [("FOO", Permission::Always), ("BAR", Permission::Approval)]
        );
        let bundles: Vec<_> = listing
            .bundles
            .iter()
            .map(|b| (b.name.as_str(), b.permission))
            .collect();
        assert_eq!(
            bundles,
            [
                ("fast", Permission::Always),
                ("deploy", Permission::Approval)
            ]
        );
        let text = password(&reply);
        for value in ["value-foo", "value-bar", "value-other"] {
            assert!(!text.contains(value));
        }
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert!(w.push.take().is_empty());
        assert_eq!(w.svc.nonce_count(), 0);

        // Another identity's hash, the wrong handshake name, and a
        // deny-listed identity get nothing.
        assert!(!list(&w, "identity-b", &w.hash_a).approved);
        assert!(!list(&w, "identity-a", &"cc".repeat(32)).approved);
        let other = list(&w, "identity-b", &w.hash_b);
        let listing =
            secret_protocol::listing_from_credential(other.credential.as_ref().expect("data"))
                .expect("listing");
        assert_eq!(listing.secrets.len(), 1);
        assert_eq!(listing.secrets[0].name, "OTHER");
        w.svc
            .set_release_gate(Arc::new(|name: &str, release: &mut dyn FnMut()| {
                if name == "identity-a" {
                    return false;
                }
                release();
                true
            }));
        assert!(!list(&w, "identity-a", &w.hash_a).approved);
    }

    #[test]
    fn a_mapped_secret_is_released_as_its_variable_and_fetched_once() {
        let w = world();
        let mapped = Release::Secrets(vec![
            Mapping {
                env: "GH_TOKEN".into(),
                secret: "FOO".into(),
            },
            Mapping {
                env: "GITHUB_TOKEN".into(),
                secret: "FOO".into(),
            },
        ]);
        let (submit, rx) = ask_release(&w, mapped, CMD_A, &"61".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("released");
        assert!(reply.approved);
        let got = values(&reply);
        assert_eq!(got.len(), 2);
        assert_eq!(got["GH_TOKEN"], "value-foo");
        assert_eq!(got["GITHUB_TOKEN"], "value-foo");
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["FOO"]);

        // The approval page shows which variable gets which secret.
        let (submit, _rx) = ask_release(
            &w,
            Release::Secrets(vec![Mapping {
                env: "TOKEN".into(),
                secret: "BAR".into(),
            }]),
            CMD_A,
            &"62".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let view = w.svc.view(&id).expect("view");
        assert_eq!(view.bundle, None);
        assert_eq!(view.summary(), "TOKEN=BAR");
    }

    #[test]
    fn a_bundle_takes_its_strictest_permission_and_one_approval_releases_it() {
        let w = world();
        // Every member is always: released at once, with no push.
        let (submit, rx) = ask_release(&w, Release::Bundle("fast".into()), CMD_A, &"71".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("fast");
        assert_eq!(values(&reply).keys().collect::<Vec<_>>(), ["FOO"]);
        assert!(w.push.take().is_empty());

        // One member needs approval, so the bundle does: one push, one
        // approval, every member released under its variable.
        let (submit, rx) = ask_release(
            &w,
            Release::Bundle("deploy".into()),
            CMD_A,
            &"72".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("a bundle with an approval member waits")
        };
        assert_eq!(w.push.take().len(), 1);
        let view = w.svc.view(&id).expect("view");
        assert_eq!(view.bundle.as_deref(), Some("deploy"));
        assert_eq!(view.summary(), "bundle deploy: FOO, KEY=BAR");
        let (other, mut rx_other) = ask_release(
            &w,
            Release::Bundle("deploy".into()),
            CMD_B,
            &"73".repeat(16),
        );
        assert!(matches!(other, Submit::Pending(_)));
        w.source.calls.lock().expect("calls").clear();
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        let reply = rx.blocking_recv().expect("deploy");
        let got = values(&reply);
        assert_eq!(got.len(), 2);
        assert_eq!(got["FOO"], "value-foo");
        assert_eq!(got["KEY"], "value-bar");
        assert_eq!(
            w.source.calls.lock().expect("calls").as_slice(),
            ["FOO", "BAR"]
        );
        // The same bundle for another command is its own grant, still waiting.
        assert!(matches!(
            rx_other.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        // A never member makes the bundle never. An unknown bundle is refused.
        w.source.calls.lock().expect("calls").clear();
        for (name, nonce) in [("blocked", "74"), ("missing", "75")] {
            let (submit, rx) =
                ask_release(&w, Release::Bundle(name.into()), CMD_A, &nonce.repeat(16));
            assert!(matches!(submit, Submit::Replied));
            assert!(!rx.blocking_recv().expect(name).approved, "{name}");
        }
        assert!(w.source.calls.lock().expect("calls").is_empty());
        // Another identity cannot ask for identity-a's bundle.
        let (tx, rx) = oneshot::channel();
        w.svc.handle(
            "identity-b",
            &release_query(
                &w.hash_b,
                Release::Bundle("fast".into()),
                CMD_A,
                &"76".repeat(16),
            ),
            tx,
        );
        assert!(!rx.blocking_recv().expect("other identity").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn changing_the_command_identity_or_expiry_invalidates_the_grant() {
        let w = world();
        for (field, nonce) in [
            ("command_line", "21"),
            ("identity", "22"),
            ("command_sha256", "23"),
            ("expires_unix", "24"),
        ] {
            let (submit, rx) = ask_release(
                &w,
                Release::Bundle("deploy".into()),
                CMD_A,
                &nonce.repeat(16),
            );
            let Submit::Pending(id) = submit else {
                panic!("pending")
            };
            let mut grant = w.svc.read_grant(&id).expect("grant");
            match field {
                "command_line" => grant.command_line = "different".into(),
                "identity" => grant.identity = "identity-b".into(),
                "command_sha256" => grant.command_sha256 = CMD_B.into(),
                "expires_unix" => grant.expires_unix += 1,
                _ => unreachable!(),
            }
            w.svc.write_grant(&grant).expect("rewrite");
            assert_eq!(w.svc.approve(&id, "approver"), Decision::Failed);
            assert!(!rx.blocking_recv().expect("refused").approved);
        }
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn an_edited_mapping_in_a_grant_file_releases_nothing() {
        let w = world();
        let (submit, rx) = ask_release(
            &w,
            Release::Secrets(vec![Mapping {
                env: "TOKEN".into(),
                secret: "BAR".into(),
            }]),
            CMD_A,
            &"81".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let path = w.dir.join("secret-grants").join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path)
            .expect("read")
            .replace("\"TOKEN\"", "\"LD_PRELOAD\"");
        safe_file::write_in_dir(
            &safe_file::open_dir(&w.dir.join("secret-grants")).expect("dir"),
            &format!("{id}.json"),
            text.as_bytes(),
        )
        .expect("rewrite");
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Failed);
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn a_replayed_sdk_request_id_does_not_release() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        let q1 = query(&w.hash_a, &["FOO"], CMD_A, &"a1".repeat(16));
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "identity-a",
            q1,
            "req-replay",
        );
        let reply = rx.blocking_recv().expect("released");
        assert!(reply.approved && reply.credential.is_some());
        let q2 = query(&w.hash_a, &["FOO"], CMD_A, &"a2".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "identity-a",
            q2,
            "req-replay",
        );
        assert_eq!(crate::broker::tests::outcome(&mut rx), Some(false));
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["FOO"]);
    }

    #[test]
    fn always_releases_and_a_replayed_or_bad_message_does_not() {
        let w = world();
        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["FOO"], CMD_A, &"11".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("reply");
        assert!(reply.approved);
        assert!(password(&reply).contains("value-foo"));
        assert!(!password(&reply).contains("canary-token"));
        assert!(
            reply
                .credential
                .as_ref()
                .expect("credential")
                .notes
                .is_none()
        );
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["FOO"]);

        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["FOO"], CMD_A, &"11".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("replay");
        assert!(!reply.approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);

        let (tx, rx) = oneshot::channel();
        w.svc.handle(
            "identity-a",
            &CredentialQuery::Id("boopie-secret:v1:zzzz".into()),
            tx,
        );
        assert!(!rx.blocking_recv().expect("bad").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn another_identity_command_or_name_cannot_use_an_approval() {
        let w = world();
        let (submit, rx_a) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"22".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("expected a pending grant");
        };
        let pushes = w.push.take();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].click, Some(w.svc.page_url(&id)));
        assert_eq!(pushes[0].body, "Command (client-reported, masked): cargo test");
        assert!(!pushes[0].body.contains("value-bar"));

        let (_submit, mut rx_b) = ask(&w, "identity-b", &w.hash_b, &["OTHER"], CMD_A, &"33".repeat(16));
        let (_submit, mut rx_cmd) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_B, &"44".repeat(16));
        let (_submit, mut rx_name) = ask(
            &w,
            "identity-a",
            &w.hash_a,
            &["FOO", "BAR"],
            CMD_A,
            &"55".repeat(16),
        );

        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        let reply = rx_a.blocking_recv().expect("approved");
        assert!(password(&reply).contains("value-bar"));
        assert!(!password(&reply).contains("canary-token"));
        assert!(rx_b.try_recv().is_err());
        assert!(rx_cmd.try_recv().is_err());
        assert!(rx_name.try_recv().is_err());
        let calls = w.source.calls.lock().expect("calls");
        assert_eq!(calls.as_slice(), ["BAR"]);
    }

    #[test]
    fn an_approval_is_single_use_and_expires() {
        let w = world();
        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"66".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        assert!(rx.blocking_recv().expect("once").approved);
        assert_eq!(
            w.svc.approve(&id, "approver@example.com"),
            Decision::NotFound
        );
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);

        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"77".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        w.svc.set_now(1_700_000_000 + EXPIRY_SECS);
        assert_eq!(
            w.svc.approve(&id, "approver@example.com"),
            Decision::Expired
        );
        assert!(!rx.blocking_recv().expect("expired").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn pending_cap_is_per_identity_and_a_bad_file_does_not_block_the_other() {
        let w = world();
        let mut pending = Vec::new();
        for n in 0..PENDING_CAP {
            let nonce = format!("{n:02x}{n:02x}").repeat(8);
            let (submit, _rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &nonce);
            let Submit::Pending(id) = submit else {
                panic!("pending {n}")
            };
            pending.push(id);
        }
        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"99".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        assert!(!rx.blocking_recv().expect("capped").approved);

        let (submit, _rx) = ask(&w, "identity-b", &w.hash_b, &["OTHER"], CMD_A, &"ab".repeat(16));
        assert!(matches!(submit, Submit::Pending(_)));

        assert_eq!(
            w.svc.deny(&pending[0], "approver@example.com"),
            Decision::Done
        );
        let (submit, _rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"cd".repeat(16));
        assert!(matches!(submit, Submit::Pending(_)));

        let bad_id = "d".repeat(32);
        symlink(
            "/etc/passwd",
            w.dir.join("secret-grants").join(format!("{bad_id}.json")),
        )
        .expect("link");
        let junk_id = "e".repeat(32);
        safe_file::write_in_dir(
            &safe_file::open_dir(&w.dir.join("secret-grants")).expect("grants"),
            &format!("{junk_id}.json"),
            b"{",
        )
        .expect("junk");
        let (submit, _rx) = ask(&w, "identity-b", &w.hash_b, &["OTHER"], CMD_B, &"ef".repeat(16));
        assert!(matches!(submit, Submit::Pending(_)));
        assert!(w.svc.view(&pending[1]).is_some());
    }

    #[test]
    fn never_and_a_hash_for_the_wrong_name_fetch_nothing() {
        let w = world();
        let (_s, rx) = ask(&w, "identity-a", &w.hash_a, &["NOPE"], CMD_A, &"12".repeat(16));
        assert!(!rx.blocking_recv().expect("never").approved);
        let (_s, rx) = ask(
            &w,
            "identity-a",
            &w.hash_a,
            &["MISSING"],
            CMD_A,
            &"13".repeat(16),
        );
        assert!(!rx.blocking_recv().expect("missing").approved);
        let (_s, rx) = ask(&w, "identity-b", &w.hash_a, &["FOO"], CMD_A, &"14".repeat(16));
        assert!(!rx.blocking_recv().expect("wrong name").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn an_edited_grant_file_releases_nothing() {
        let w = world();
        let (submit, mut rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"15".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let path = w.dir.join("secret-grants").join(format!("{id}.json"));
        let mut text = std::fs::read_to_string(&path).expect("read");
        text = text.replace("\"pending\"", "\"approved\"");
        safe_file::write_in_dir(
            &safe_file::open_dir(&w.dir.join("secret-grants")).expect("dir"),
            &format!("{id}.json"),
            text.as_bytes(),
        )
        .expect("rewrite");
        assert_eq!(
            w.svc.approve(&id, "approver@example.com"),
            Decision::AlreadyDecided
        );
        assert!(!rx.try_recv().expect("denied tampered grant").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn a_nonce_is_stored_only_after_the_identity_matches_and_is_capped() {
        let w = world();
        let (_s, rx) = ask(&w, "nope", &w.hash_a, &["FOO"], CMD_A, &"21".repeat(16));
        assert!(!rx.blocking_recv().expect("unknown").approved);
        assert_eq!(w.svc.nonce_count(), 0);

        for n in 0..NONCE_PER_IDENTITY + 8 {
            w.svc.set_now(1_700_000_000 + n as u64);
            let nonce = format!("{n:032x}");
            let (_s, rx) = ask(&w, "identity-a", &w.hash_a, &["FOO"], CMD_A, &nonce);
            assert!(rx.blocking_recv().expect("kept").approved);
        }
        assert_eq!(w.svc.nonces_for(&w.hash_a), NONCE_PER_IDENTITY);
        let (_s, rx) = ask(&w, "identity-b", &w.hash_b, &["OTHER"], CMD_A, &"22".repeat(16));
        let Submit::Pending(_) = _s else {
            panic!("identity-b still pending")
        };
        drop(rx);
        assert_eq!(w.svc.nonces_for(&w.hash_b), 1);

        let early = format!("{:032x}", 0);
        let (_s, rx) = ask(&w, "identity-a", &w.hash_a, &["FOO"], CMD_A, &early);
        assert!(
            rx.blocking_recv()
                .expect("evicted nonce can be used")
                .approved
        );
    }

    #[test]
    fn an_oversized_or_malformed_nonce_file_still_starts() {
        let dir = temp_dir("nonce-start");
        let huge = dir.join("secret-nonces.json");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&huge)
            .expect("nonce file");
        use std::io::Write;
        file.write_all(&vec![b'x'; (MAX_NONCE_BYTES as usize) + 64])
            .expect("huge");
        drop(file);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let _enter = rt.enter();
        let source = Arc::new(MapSource {
            values: HashMap::new(),
            calls: StdMutex::new(Vec::new()),
        });
        let push = Arc::new(Recorder::default());
        let identities = vec![identity(
            "identity-a",
            &"aa".repeat(32),
            &[("FOO", Permission::Always)],
        )];
        let svc = SecretService::open(
            &dir,
            identities.clone(),
            Arc::clone(&source) as Arc<dyn SecretSource>,
            Arc::clone(&push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("oversized nonce file still starts");
        assert_eq!(svc.nonce_count(), 0);
        drop(svc);

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&huge)
            .expect("nonce file");
        file.write_all(b"{").expect("bad");
        drop(file);
        let svc = SecretService::open(&dir, identities, source, push, "https://aac.example.com")
            .expect("malformed nonce file still starts");
        assert_eq!(svc.nonce_count(), 0);
    }

    #[test]
    fn a_deny_list_added_before_approval_releases_nothing() {
        let w = world();
        let (submit, rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"23".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&blocked);
        w.svc
            .set_release_gate(Arc::new(move |name: &str, release: &mut dyn FnMut()| {
                if flag.load(std::sync::atomic::Ordering::SeqCst) && name == "identity-a" {
                    return false;
                }
                release();
                true
            }));
        blocked.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn mappings_and_bundles_check_the_gate_before_fetch_and_at_send() {
        let mapped = Release::Secrets(vec![Mapping {
            env: "TOKEN".into(),
            secret: "FOO".into(),
        }]);
        for release in [mapped, Release::Bundle("fast".into())] {
            for deny_before_fetch in [true, false] {
                let w = world();
                let store = Arc::clone(&w.source);
                w.svc.set_release_gate(Arc::new(move |name, send| {
                    assert_eq!(name, "identity-a");
                    if deny_before_fetch || !store.calls.lock().expect("calls").is_empty() {
                        return false;
                    }
                    send();
                    true
                }));
                let (_, rx) = ask_release(&w, release.clone(), CMD_A, &"23".repeat(16));
                let reply = rx.blocking_recv().expect("denied");
                assert!(!reply.approved && reply.credential.is_none());
                assert_eq!(w.source.calls.lock().expect("calls").is_empty(), deny_before_fetch);
            }
        }
    }

    #[test]
    fn an_always_fetch_does_not_finish_inside_handle() {
        let w = world();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let _enter = rt.enter();
        let dir = temp_dir("slow-fetch");
        let slow = Arc::new(Slow {
            seen: Arc::clone(&started),
            go: Arc::clone(&release),
        });
        let svc = SecretService::open(
            &dir,
            vec![identity("identity-a", &w.hash_a, &[("FOO", Permission::Always)])],
            slow,
            Arc::clone(&w.push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("open");
        let (tx, mut rx) = oneshot::channel();
        let submit = svc.handle(
            "identity-a",
            &query(&w.hash_a, &["FOO"], CMD_A, &"24".repeat(16)),
            tx,
        );
        assert!(matches!(submit, Submit::Replied));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "fetch did not start");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(rx.blocking_recv().expect("later").approved);
        let _ = rt;
    }

    #[test]
    fn an_older_client_cannot_put_raw_argv_in_grants_or_notifications() {
        let w = world();
        let mut wire = serde_json::json!({
            "v": 1, "names": ["BAR"], "cmd": CMD_A, "nonce": "cd".repeat(16),
            "id_hash": w.hash_a, "line": "curl --fail -H 'Authorization: Bearer canary-argv' <script>"
        });
        let encode = |value: &serde_json::Value| {
            format!("{}{}", secret_protocol::PREFIX, hex::encode(value.to_string()))
        };
        let request = CredentialQuery::Id(encode(&wire));
        let (tx, rx) = oneshot::channel();
        let Submit::Pending(id) = w.svc.handle("identity-a", &request, tx) else {
            panic!("expected hold")
        };
        let view = w.svc.view(&id).expect("view");
        assert_eq!(view.command_line, "curl --fail [redacted]");
        assert_eq!(view.command_sha256, CMD_A);
        let file = std::fs::read_to_string(w.dir.join("secret-grants").join(file_name(&id)))
            .expect("grant");
        let push = w.push.take().pop().expect("push");
        assert!(push.body.contains(&view.command_line));
        assert_eq!(push.click, Some(w.svc.page_url(&id)));
        for text in [file, format!("{view:?}"), push.body, push.title] {
            for private in ["canary-argv", "Authorization", "<script>", "value-bar"] {
                assert!(!text.contains(private));
            }
        }
        assert_eq!(w.svc.deny(&id, "approver"), Decision::Done);
        let file = std::fs::read_to_string(w.dir.join("secret-grants").join(file_name(&id)))
            .expect("denied grant");
        assert!(!file.contains("canary-argv"));
        assert!(!rx.blocking_recv().expect("denied").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());

        wire["line"] = format!("git push {}", "x".repeat(191)).into();
        let legacy = secret_protocol::decode(&encode(&wire)).expect("legacy");
        assert_eq!(legacy.line, "git push [redacted] [possibly truncated]");
        wire["line"] = "curl \u{202e}canary-argv".into();
        assert_eq!(
            secret_protocol::decode(&encode(&wire)).expect_err("control"),
            "malformed secret request"
        );
    }

    // Simulate a pre-upgrade file or live edit with raw I/O, bypassing
    // production serialization. The edit masks to exactly the original.
    fn seed_unmasked(w: &World, nonce: &str) -> (String, oneshot::Receiver<CredentialRequestReply>) {
        let request = SecretQuery {
            release: Release::Secrets(vec![Mapping::same("BAR")]),
            cmd: CMD_A.into(),
            nonce: nonce.into(),
            id_hash: w.hash_a.clone(),
            line: "curl --fail [redacted]".into(),
            line_len: None,
        };
        let query = CredentialQuery::Id(secret_protocol::encode(&request).expect("wire"));
        let (tx, rx) = oneshot::channel();
        let Submit::Pending(id) = w.svc.handle("identity-a", &query, tx) else {
            panic!("pending")
        };
        let path = w.dir.join("secret-grants").join(file_name(&id));
        let text = std::fs::read_to_string(&path).expect("read");
        let raw = "curl --fail --user canary-argv";
        assert_eq!(secret_protocol::reported_command(raw, None).0, request.line);
        assert!(text.contains(&request.line));
        std::fs::write(&path, text.replace(&request.line, raw)).expect("seed raw preview");
        assert!(std::fs::read_to_string(path).expect("raw").contains(raw));
        (id, rx)
    }

    fn restart(mut w: World) -> Result<World, String> {
        let identities = w.svc.identities.clone();
        let origin = w.svc.origin.clone();
        drop(w.svc);
        {
            let _enter = w.rt.enter();
            w.svc = SecretService::open(&w.dir, identities, w.source.clone(), w.push.clone(), &origin)?;
        }
        Ok(w)
    }

    #[test]
    fn restart_retires_old_grants_without_following_links_or_forgetting_nonces() {
        let w = world();
        w.svc.set_now(unix_now());
        let nonce = "5a".repeat(16);
        let (id, rx) = seed_unmasked(&w, &nonce);
        let dir = w.dir.join("secret-grants");
        let path = dir.join(file_name(&id));
        let paired = dir.join(format!(".{id}.json.tmp"));
        let temporary = dir.join(format!(".{}.json.tmp", "d".repeat(32)));
        for temp in [&paired, &temporary] {
            std::fs::copy(&path, temp).expect("interrupted write");
        }
        let unrelated = [
            dir.join("other.json"),
            dir.join(format!("{id}.json.tmp")),
            dir.join(format!(".{id}.json.tmp.bak")),
            dir.join(format!(".{}.json.tmp", "A".repeat(32))),
            dir.join(format!(".{}.json.tmp", "b".repeat(31))),
        ];
        for entry in &unrelated {
            std::fs::write(entry, "keep").expect("unrelated");
        }
        let target = w.dir.join("target");
        std::fs::write(&target, "untouched").expect("target");
        let link = dir.join(file_name(&"e".repeat(32)));
        let temp_link = dir.join(format!(".{}.json.tmp", "e".repeat(32)));
        symlink(&target, &link).expect("link");
        symlink(&target, &temp_link).expect("temp link");
        let w = restart(w).expect("restart");
        assert!(rx.blocking_recv().is_err());
        for entry in [path, paired, temporary, link, temp_link] {
            assert_eq!(
                std::fs::symlink_metadata(entry).expect_err("retired").kind(),
                std::io::ErrorKind::NotFound
            );
        }
        assert_eq!(std::fs::read_to_string(target).expect("target"), "untouched");
        for entry in unrelated {
            assert_eq!(std::fs::read_to_string(entry).expect("other"), "keep");
        }
        assert!(w.svc.view(&id).is_none());
        assert_eq!(w.svc.approve(&id, "approver"), Decision::NotFound);
        assert_eq!(w.svc.nonce_count(), 1);
        let (submit, replay) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &nonce);
        assert!(matches!(submit, Submit::Replied));
        assert!(!replay.blocking_recv().expect("replay").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn startup_fails_closed_if_an_orphan_cannot_be_retired() {
        let name = file_name(&"b".repeat(32));
        for entry in [format!(".{name}.tmp"), name] {
            let w = world();
            let obstacle = w.dir.join("secret-grants").join(entry);
            std::fs::create_dir(&obstacle).expect("non-file");
            assert_eq!(
                restart(w).err().as_deref(),
                Some("cannot retire old secret grants")
            );
            assert!(obstacle.is_dir());
        }
    }

    #[test]
    fn failed_retirement_warns_without_details_and_retries_without_a_waiter() {
        let w = world();
        let (id, mut rx) = seed_unmasked(&w, &"5b".repeat(16));
        let path = w.dir.join("secret-grants").join(file_name(&id));
        let raw = std::fs::read(&path).expect("tampered file");
        lock(&w.svc.state).cleanup.fail_unlink = true;
        assert!(w.svc.view(&id).is_none());
        assert!(!rx.try_recv().expect("immediate denial").approved);
        assert_eq!(w.svc.waiting_count(), 0);
        assert_eq!(w.svc.approve(&id, "approver"), Decision::NotFound);
        assert!(w.svc.list_pending().is_empty());
        w.svc.expire();
        assert_eq!(std::fs::read(&path).expect("not rewritten"), raw);
        {
            let mut st = lock(&w.svc.state);
            assert_eq!(
                st.cleanup.warnings,
                ["secret grant cleanup failed; will retry on the next expiry sweep"]
            );
            assert!(st.cleanup.warned_at.is_some());
            st.cleanup.fail_unlink = false;
        }
        w.svc.expire();
        assert!(!path.try_exists().expect("removed on retry"));
        assert!(lock(&w.svc.state).cleanup.warned_at.is_none());
        assert!(w.svc.view(&id).is_none());
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert_eq!(w.svc.metrics.denied.get(), 1);
    }

    #[test]
    fn listing_failure_still_expires_waiters_and_only_a_clean_sweep_resets_warnings() {
        let w = world();
        let (submit, mut rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"5c".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        lock(&w.svc.state).cleanup.fail_listing = true;
        assert_eq!(w.svc.list_pending().len(), 1);
        assert!(w.svc.view(&id).is_some());
        w.svc.expire();
        assert_eq!(lock(&w.svc.state).cleanup.warnings.len(), 1);
        w.svc.set_now(1_700_000_000 + EXPIRY_SECS);
        w.svc.expire();
        assert!(!rx.try_recv().expect("expired").approved);
        assert_eq!(w.svc.waiting_count(), 0);
        assert!(w.source.calls.lock().expect("calls").is_empty());
        {
            let mut st = lock(&w.svc.state);
            assert!(st.cleanup.warned_at.is_some());
            assert_eq!(st.cleanup.warnings.len(), 2);
            for warning in &st.cleanup.warnings {
                assert!(!warning.contains("canary") && !warning.contains(&id));
            }
            st.cleanup.fail_listing = false;
        }
        w.svc.expire();
        assert!(lock(&w.svc.state).cleanup.warned_at.is_none());
    }

    #[test]
    fn a_changed_preview_is_removed_and_denied_before_display_decision_or_expiry() {
        for action in ["view", "list", "approve", "deny", "expire"] {
            let w = world();
            let nonce = "4b".repeat(16);
            let (id, rx) = seed_unmasked(&w, &nonce);
            let path = w.dir.join("secret-grants").join(file_name(&id));
            match action {
                "view" => assert!(w.svc.view(&id).is_none()),
                "list" => assert!(w.svc.list_pending().is_empty()),
                "approve" => assert_eq!(w.svc.approve(&id, "approver"), Decision::Failed),
                "deny" => assert_eq!(w.svc.deny(&id, "approver"), Decision::Failed),
                "expire" => {
                    w.svc.set_now(1_700_000_000 + EXPIRY_SECS);
                    w.svc.expire();
                }
                _ => unreachable!(),
            }
            assert!(!path.try_exists().expect("retired"), "{action}");
            assert_eq!(w.svc.waiting_count(), 0);
            assert!(!rx.blocking_recv().expect("denied").approved);
            assert_eq!(w.svc.approve(&id, "approver"), Decision::NotFound);
            assert!(w.source.calls.lock().expect("calls").is_empty());
        }
    }

    #[test]
    fn the_page_view_keeps_the_command_line_and_the_full_digest() {
        let w = world();
        let (submit, _rx) = ask(&w, "identity-a", &w.hash_a, &["BAR"], CMD_A, &"25".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let view = w.svc.view(&id).expect("view");
        assert_eq!(view.command_line, "cargo test");
        assert_eq!(view.command_sha256, CMD_A);
    }

    #[test]
    fn secret_grant_metrics_only_report_counts() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(w.svc.clone());
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.hash_a,
            &["BAR"],
            CMD_A,
            &"32".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("expected a hold")
        };
        assert!(
            f.broker
                .render_metrics(0)
                .contains("aac_broker_secret_grants_pending 1\n")
        );
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        assert!(rx.blocking_recv().expect("reply").approved);
        // Wait for the release task to return its slot after sending.
        let _slots =
            w.rt.block_on(w.svc.slots.acquire_many(FETCH_SLOTS as u32))
                .expect("slots");
        let text = f.broker.render_metrics(0);
        assert!(text.contains("aac_broker_secret_grants_pending 0\n"));
        for outcome in ["held", "approved", "released"] {
            assert!(text.contains(&format!(
                "aac_broker_secret_requests_total{{outcome=\"{outcome}\"}} 1\n"
            )));
        }
        for value in [
            &id[..],
            "identity-a",
            &w.hash_a,
            "BAR",
            "value-bar",
            "cargo test",
            CMD_A,
            "approver@example.com",
        ] {
            assert!(!text.contains(value));
        }
    }

    #[test]
    fn a_secret_client_is_listed_and_a_later_deny_blocks_the_release() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        f.broker.set_identity_names(["identity-a".into()]);
        w.svc.set_release_gate(f.broker.release_gate());
        let q = query(&w.hash_a, &["BAR"], CMD_A, &"31".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "identity-a",
            q,
            "req-secret-deny",
        );
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(
            f.broker
                .overview()
                .pairings
                .iter()
                .any(|p| p.name == "identity-a")
        );
        assert!(
            f.broker
                .deny_list_add(&crate::broker::tests::fp(1), "approver@example.com")
                .expect("deny")
        );
        let id = w.svc.list_pending().into_iter().next().expect("pending").id;
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn repeated_always_runs_send_no_push_and_add_no_rows() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        f.broker.set_identity_names(["identity-a".into()]);
        w.svc.set_release_gate(f.broker.release_gate());
        let fp = crate::broker::tests::fp(1);
        for (n, id) in [("41", "req-always-1"), ("42", "req-always-2")] {
            let q = query(&w.hash_a, &["FOO"], CMD_A, &n.repeat(16));
            let rx = crate::broker::tests::ask_query(&f.broker, fp, "identity-a", q, id);
            let reply = rx.blocking_recv().expect("released");
            assert!(reply.approved);
            assert!(!f.push.take().iter().any(|p| p.title.contains("pairing")));
        }
        assert_eq!(f.broker.overview().pairings.len(), 1);

        let q = query(&w.hash_a, &["FOO"], CMD_A, &"44".repeat(16));
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(2),
            "identity-a",
            q,
            "req-always-new-fp",
        );
        assert!(rx.blocking_recv().expect("other fingerprint").approved);
        assert_eq!(f.broker.overview().pairings.len(), 2);
        assert!(!f.push.take().iter().any(|p| p.title.contains("pairing")));

        let calls = w.source.calls.lock().expect("calls").len();
        assert!(
            f.broker
                .deny_list_add(&fp, "approver@example.com")
                .expect("deny")
        );
        let q = query(&w.hash_a, &["FOO"], CMD_A, &"43".repeat(16));
        let rx = crate::broker::tests::ask_query(&f.broker, fp, "identity-a", q, "req-always-3");
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), calls);
    }

    /// The fetch is the pause between the first deny-list check and the send:
    /// a revoke that lands while the store answers must still stop the release.
    #[test]
    fn a_revoke_while_the_store_answers_blocks_the_release() {
        let w = world();
        let _enter = w.rt.enter();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let go = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let slow = Arc::new(Slow {
            seen: Arc::clone(&started),
            go: Arc::clone(&go),
        });
        let svc = SecretService::open(
            &temp_dir("slow-revoke"),
            vec![identity("identity-a", &w.hash_a, &[("FOO", Permission::Always)])],
            slow,
            Arc::clone(&w.push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("open");
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&svc));
        f.broker.set_identity_names(["identity-a".into()]);
        svc.set_release_gate(f.broker.release_gate());
        let fp = crate::broker::tests::fp(1);
        let q = query(&w.hash_a, &["FOO"], CMD_A, &"51".repeat(16));
        let mut rx = crate::broker::tests::ask_query(&f.broker, fp, "identity-a", q, "req-slow");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "fetch did not start");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Past the first check, and the store has not answered yet.
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(
            f.broker
                .deny_list_add(&fp, "approver@example.com")
                .expect("deny")
        );
        go.store(true, std::sync::atomic::Ordering::SeqCst);
        let reply = rx.blocking_recv().expect("a reply");
        assert!(!reply.approved, "released after the revoke");
        assert!(reply.credential.is_none());
    }
}
