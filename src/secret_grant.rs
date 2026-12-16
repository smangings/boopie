//! One-time secret grants held by central boopie.
//!
//! A grant binds an identity hash, the exact secret names, the command digest,
//! and an expiry. It is single use. Pending grants are capped per identity.
//! Decided and expired grants are removed. One file that cannot be read does
//! not stop the others. Secret values are fetched only after the decision, and
//! only into the reply for that request.

use ap_client::{CredentialQuery, CredentialRequestReply};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Semaphore, oneshot};
use zeroize::{Zeroize, Zeroizing};

use crate::broker::Decision;
use crate::bws::SecretSource;
use crate::identities::{self, Identity, IdentityGrant, Store, TokenMatch};
use crate::permission::Permission;
use crate::push::{Notifier, Priority, Push};
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{self, SecretQuery};
use crate::util::{random_hex, unix_now};

const EXPIRY_SECS: u64 = 100;
const PENDING_CAP: usize = 4;
const MAX_GRANT: u64 = 16 * 1024;
const NONCE_WINDOW: u64 = 24 * 60 * 60;
/// Newest nonces kept for one identity. Older ones are dropped before the file is written.
const NONCE_PER_IDENTITY: usize = 16;
/// A larger or unreadable nonce file is replaced with the pruned set. Startup still succeeds.
const MAX_NONCE_BYTES: u64 = 1024 * 1024;
const FETCH_SLOTS: usize = 2;
const NONCE_FILE: &str = "secret-nonces.json";

type DenyCheck = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type UseAudit = Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    pub id: String,
    pub identity: String,
    pub names: Vec<String>,
    pub command_sha256: String,
    pub command_line: String,
    pub status: String,
    pub secs_left: u64,
    pub by: String,
}

pub enum Submit {
    Replied,
    Pending(String),
}

#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    version: u32,
    id: String,
    identity: String,
    credential_hash: String,
    names: Vec<String>,
    command_sha256: String,
    command_line: String,
    nonce: String,
    created_unix: u64,
    expires_unix: u64,
    status: String,
    #[serde(default)]
    by: String,
}

struct Waiter {
    reply: oneshot::Sender<CredentialRequestReply>,
    hash: String,
    names: Vec<String>,
    cmd: String,
    nonce: String,
}

struct NonceRec {
    at: u64,
    identity: String,
}

struct State {
    waiters: HashMap<String, Waiter>,
    nonces: HashMap<String, NonceRec>,
    now: Option<u64>,
}

pub struct SecretService {
    grants: OwnedFd,
    nonce_path: PathBuf,
    identities: Mutex<Store>,
    source: Arc<dyn SecretSource>,
    notifier: Arc<dyn Notifier>,
    origin: String,
    state: Mutex<State>,
    slots: Arc<Semaphore>,
    runtime: tokio::runtime::Handle,
    denied: Mutex<DenyCheck>,
    use_audit: Mutex<UseAudit>,
}

impl SecretService {
    pub fn open(
        state_dir: &Path,
        identities: Store,
        source: Arc<dyn SecretSource>,
        notifier: Arc<dyn Notifier>,
        origin: &str,
    ) -> Result<Arc<Self>, String> {
        let state = safe_file::open_dir(state_dir)?;
        safe_file::require_private_dir(&state)?;
        let grants = safe_file::ensure_private_dir(&state, "secret-grants")?;
        let nonce_path = state_dir.join(NONCE_FILE);
        let mut nonces = load_nonces(&nonce_path)?;
        prune_nonces(&mut nonces, unix_now());
        let _ = save_nonces(&nonce_path, &nonces);
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| "secret grants need a running async runtime".to_string())?;
        Ok(Arc::new(Self {
            grants,
            nonce_path,
            identities: Mutex::new(identities),
            source,
            notifier,
            origin: origin.trim_end_matches('/').to_owned(),
            state: Mutex::new(State {
                waiters: HashMap::new(),
                nonces,
                now: None,
            }),
            slots: Arc::new(Semaphore::new(FETCH_SLOTS)),
            runtime,
            denied: Mutex::new(Arc::new(|_: &str| false)),
            use_audit: Mutex::new(Arc::new(|_, _| {})),
        }))
    }

    pub fn set_use_audit(&self, audit: UseAudit) {
        *lock(&self.use_audit) = audit;
    }

    pub fn identity_names(&self) -> Result<Vec<String>, String> {
        lock(&self.identities).names()
    }

    pub fn list_identities(&self) -> Result<Vec<identities::IdentityView>, String> {
        lock(&self.identities).list()
    }

    pub fn mint(
        &self,
        name: &str,
        grants: Vec<IdentityGrant>,
        expires_unix: Option<u64>,
        fingerprint_hex: &str,
    ) -> Result<identities::Minted, String> {
        let now = now_of(&lock(&self.state));
        lock(&self.identities).mint(name, grants, expires_unix, fingerprint_hex, now)
    }

    pub fn rotate(&self, name: &str, fingerprint_hex: &str) -> Result<identities::Minted, String> {
        let now = now_of(&lock(&self.state));
        lock(&self.identities).rotate(name, fingerprint_hex, now)
    }

    pub fn revoke_identity(&self, name: &str) -> Result<bool, String> {
        lock(&self.identities).revoke(name)
    }

    /// Tests pin the clock. Production leaves it unset.
    pub fn set_now(&self, unix: u64) {
        lock(&self.state).now = Some(unix);
    }

    /// Called again when a parked grant is approved, so a deny-list added
    /// after the request still stops the release.
    pub fn set_deny_check(&self, check: DenyCheck) {
        *lock(&self.denied) = check;
    }

    fn release_denied(&self, name: &str) -> bool {
        lock(&self.denied)(name)
    }

    /// `accept` runs only for a live token, before any grant is written.
    /// Returning false denies the request and opens no window.
    pub fn handle(
        &self,
        query: &CredentialQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
        accept: impl FnOnce(&Identity) -> bool,
    ) -> Submit {
        let mut parsed = match secret_protocol::decode_query(query) {
            Ok(parsed) => parsed,
            Err(_) => {
                let _ = reply.send(denied());
                return Submit::Replied;
            }
        };
        let now = now_of(&lock(&self.state));
        let mut secret = std::mem::take(&mut parsed.token);
        let matched = match lock(&self.identities).authenticate(&secret, now) {
            Ok(matched) => matched,
            Err(err) => {
                secret.zeroize();
                eprintln!("identities: {err}");
                let _ = reply.send(denied());
                return Submit::Replied;
            }
        };
        secret.zeroize();
        let identity = {
            let mut st = lock(&self.state);
            self.expire_locked(&mut st);
            match matched {
                TokenMatch::Unknown => return self.finish(Outcome::Deny(reply)),
                TokenMatch::Revoked { name, hash } => {
                    let fresh = self.remember_nonce(&mut st, &parsed.nonce, &hash);
                    self.audit_use(
                        Some(&name),
                        if fresh { "revoked" } else { "replay" },
                        &parsed.names,
                    );
                    return self.finish(Outcome::Deny(reply));
                }
                TokenMatch::Expired { name, hash } => {
                    let fresh = self.remember_nonce(&mut st, &parsed.nonce, &hash);
                    self.audit_use(
                        Some(&name),
                        if fresh { "expired" } else { "replay" },
                        &parsed.names,
                    );
                    return self.finish(Outcome::Deny(reply));
                }
                TokenMatch::Active(identity) => {
                    if !self.remember_nonce(&mut st, &parsed.nonce, &identity.hash) {
                        self.audit_use(Some(&identity.name), "replay", &parsed.names);
                        return self.finish(Outcome::Deny(reply));
                    }
                    identity
                }
            }
        };
        if !accept(&identity) {
            self.audit_use(Some(&identity.name), "denied", &parsed.names);
            return self.finish(Outcome::Deny(reply));
        }
        let outcome = {
            let mut st = lock(&self.state);
            self.decide(&mut st, &identity, &parsed, reply)
        };
        let kind = match &outcome {
            Outcome::Release { .. } => "released",
            Outcome::Parked(_) => "pending",
            Outcome::Deny(_) => "denied",
        };
        self.audit_use(Some(&identity.name), kind, &parsed.names);
        self.finish(outcome)
    }

    fn audit_use(&self, name: Option<&str>, outcome: &str, names: &[String]) {
        let mut fields = serde_json::Map::new();
        if let Some(name) = name {
            fields.insert("name".into(), serde_json::Value::String(name.to_owned()));
        }
        fields.insert(
            "outcome".into(),
            serde_json::Value::String(outcome.to_owned()),
        );
        if !names.is_empty() {
            fields.insert(
                "secrets".into(),
                serde_json::Value::Array(
                    names
                        .iter()
                        .cloned()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        lock(&self.use_audit)("identity_use", serde_json::Value::Object(fields));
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
        self.expire_locked(&mut st);
        let now = now_of(&st);
        let grant = self.read_grant(id)?;
        Some(to_view(&grant, now))
    }

    pub fn list_pending(&self) -> Vec<GrantView> {
        let mut st = lock(&self.state);
        self.expire_locked(&mut st);
        let now = now_of(&st);
        let mut out = Vec::new();
        for id in self.ids() {
            if let Some(grant) = self.read_grant(&id)
                && grant.status == "pending"
            {
                out.push(to_view(&grant, now));
            }
        }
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
        let mut approval = false;
        for name in &query.names {
            match identity.permission(name) {
                Some(Permission::Always) => {}
                Some(Permission::Approval) => approval = true,
                Some(Permission::Never) | None => return Outcome::Deny(reply),
            }
        }
        if !approval {
            return Outcome::Release {
                names: query.names.clone(),
                identity: identity.name.clone(),
                reply,
            };
        }
        if self.pending_count(&identity.hash) >= PENDING_CAP {
            return Outcome::Deny(reply);
        }
        let id = random_hex(16);
        let now = now_of(st);
        let grant = Stored {
            version: 1,
            id: id.clone(),
            identity: identity.name.clone(),
            credential_hash: identity.hash.clone(),
            names: query.names.clone(),
            command_sha256: query.cmd.clone(),
            command_line: query.line.clone(),
            nonce: query.nonce.clone(),
            created_unix: now,
            expires_unix: now.saturating_add(EXPIRY_SECS),
            status: "pending".into(),
            by: String::new(),
        };
        if self.write_grant(&grant).is_err() {
            return Outcome::Deny(reply);
        }
        st.waiters.insert(
            id.clone(),
            Waiter {
                reply,
                hash: identity.hash.clone(),
                names: query.names.clone(),
                cmd: query.cmd.clone(),
                nonce: query.nonce.clone(),
            },
        );
        self.notifier.send(Push {
            title: "Secret grant".into(),
            body: self.page_url(&id),
            priority: Priority::High,
            click: Some(self.page_url(&id)),
        });
        Outcome::Parked(id)
    }

    fn finish(&self, outcome: Outcome) -> Submit {
        match outcome {
            Outcome::Deny(reply) => {
                let _ = reply.send(denied());
                Submit::Replied
            }
            Outcome::Parked(id) => Submit::Pending(id),
            Outcome::Release {
                names,
                identity,
                reply,
            } => {
                self.release_later(names, identity, reply);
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
            self.expire_locked(&mut st);
            let Some(mut grant) = self.read_grant(id) else {
                return Decision::NotFound;
            };
            if grant.status != "pending" {
                return if grant.status == "expired" {
                    Decision::Expired
                } else {
                    Decision::AlreadyDecided
                };
            }
            let Some(waiter) = st.waiters.remove(id) else {
                grant.status = "expired".into();
                let _ = self.write_grant(&grant);
                return Decision::Failed;
            };
            let bound = waiter.hash == grant.credential_hash
                && waiter.names == grant.names
                && waiter.cmd == grant.command_sha256
                && waiter.nonce == grant.nonce;
            if !bound {
                grant.status = "denied".into();
                grant.by = "binding".into();
                let _ = self.write_grant(&grant);
                let _ = waiter.reply.send(denied());
                return Decision::Failed;
            }
            if !allow || self.release_denied(&grant.identity) {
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
            let names = grant.names.clone();
            let identity = grant.identity.clone();
            if self.write_grant(&grant).is_err() {
                let _ = waiter.reply.send(denied());
                return Decision::Failed;
            }
            Job {
                names,
                identity,
                reply: waiter.reply,
            }
        };
        self.release_later(job.names, job.identity, job.reply);
        Decision::Done
    }

    /// Fetch off the caller. The relay consumer and the approval page both
    /// return before the secret store answers.
    fn release_later(
        &self,
        names: Vec<String>,
        identity: String,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) {
        let source = Arc::clone(&self.source);
        let slots = Arc::clone(&self.slots);
        let is_denied = Arc::clone(&lock(&self.denied));
        self.runtime.spawn(async move {
            let Ok(_permit) = slots.acquire().await else {
                let _ = reply.send(denied());
                return;
            };
            if is_denied(&identity) {
                let _ = reply.send(denied());
                return;
            }
            match fetch_all(source.as_ref(), &names).await {
                Ok(values) => match secret_protocol::credential_from_values(&values) {
                    Ok(credential) => {
                        let _ = reply.send(CredentialRequestReply {
                            approved: true,
                            credential: Some(credential),
                            credential_id: Some("boopie-secret".into()),
                        });
                    }
                    Err(_) => {
                        let _ = reply.send(denied());
                    }
                },
                Err(_) => {
                    let _ = reply.send(denied());
                }
            }
        });
    }

    fn pending_count(&self, hash: &str) -> usize {
        self.ids()
            .iter()
            .filter_map(|id| self.read_grant(id))
            .filter(|grant| grant.status == "pending" && grant.credential_hash == hash)
            .count()
    }

    /// Mark expired grants, deny their waiters, and delete decided files.
    fn expire_locked(&self, st: &mut State) {
        let now = now_of(st);
        for id in self.ids() {
            let Some(mut grant) = self.read_grant(&id) else {
                continue;
            };
            if grant.status == "pending" && now >= grant.expires_unix {
                grant.status = "expired".into();
                if self.write_grant(&grant).is_ok()
                    && let Some(waiter) = st.waiters.remove(&id)
                {
                    let _ = waiter.reply.send(denied());
                }
            } else if matches!(grant.status.as_str(), "used" | "denied" | "expired") {
                let _ = self.remove_grant(&id);
                st.waiters.remove(&id);
            }
        }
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

    fn ids(&self) -> Vec<String> {
        let Ok(names) = safe_file::list_names(&self.grants) else {
            return Vec::new();
        };
        names
            .into_iter()
            .filter_map(|name| {
                let id = name.strip_suffix(".json")?;
                valid_id(id).then(|| id.to_owned())
            })
            .collect()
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

    fn remove_grant(&self, id: &str) -> Result<(), String> {
        safe_file::unlink_in_dir(&self.grants, &file_name(id))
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
        names: Vec<String>,
        identity: String,
        reply: oneshot::Sender<CredentialRequestReply>,
    },
    Parked(String),
}

struct Job {
    names: Vec<String>,
    identity: String,
    reply: oneshot::Sender<CredentialRequestReply>,
}

async fn fetch_all(
    source: &dyn SecretSource,
    names: &[String],
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut out = Vec::new();
    for name in names {
        match source.fetch(name).await {
            Ok(value) => out.push((name.clone(), value)),
            Err(err) => {
                out.clear();
                return Err(err);
            }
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
        names: grant.names.clone(),
        command_sha256: grant.command_sha256.clone(),
        command_line: grant.command_line.clone(),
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
                    if entry.id.len() != 64 || entry.n.len() != 32 {
                        continue;
                    }
                    if !entry
                        .n
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    {
                        continue;
                    }
                    if !entry
                        .id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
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
    use crate::permission::Permission;
    use crate::push::Recorder;
    use crate::secret_protocol::{self, SecretQuery};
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
        secret_a: String,
        secret_b: String,
        hash_a: String,
        hash_b: String,
        dir: PathBuf,
        /// Keeps the runtime that `open` captured alive for the test.
        #[allow(dead_code)]
        rt: tokio::runtime::Runtime,
    }

    fn identity(name: &str, hash: &str, grants: &[(&str, Permission)]) -> Identity {
        Identity::record(
            name,
            hash,
            grants
                .iter()
                .map(|(secret, permission)| crate::identities::IdentityGrant {
                    secret: (*secret).into(),
                    permission: *permission,
                })
                .collect(),
        )
    }

    fn world() -> World {
        let dir = temp_dir("grants");
        let secret_a = "aa".repeat(32);
        let secret_b = "bb".repeat(32);
        let hash_a = identities::credential_hash(&secret_a);
        let hash_b = identities::credential_hash(&secret_b);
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
        let svc = SecretService::open(
            &dir,
            Store::memory(vec![
                identity(
                    "identity-a",
                    &hash_a,
                    &[
                        ("FOO", Permission::Always),
                        ("BAR", Permission::Approval),
                        ("NOPE", Permission::Never),
                    ],
                ),
                identity("identity-b", &hash_b, &[("OTHER", Permission::Approval)]),
            ]),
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
            secret_a,
            secret_b,
            hash_a,
            hash_b,
            dir,
            rt,
        }
    }

    fn query(hash: &str, names: &[&str], cmd: &str, nonce: &str) -> CredentialQuery {
        let q = SecretQuery {
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            cmd: cmd.into(),
            nonce: nonce.into(),
            token: hash.into(),
            line: "my-tool".into(),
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
        let _ = name;
        let submit = w.svc.handle(&query(hash, names, cmd, nonce), tx, |_| true);
        (submit, rx)
    }

    fn password(reply: &CredentialRequestReply) -> String {
        reply
            .credential
            .as_ref()
            .and_then(|c| c.password.as_ref().map(|p| p.as_str().to_owned()))
            .unwrap_or_default()
    }

    const CMD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CMD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_replayed_sdk_request_id_does_not_release() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        let q1 = query(&w.secret_a, &["FOO"], CMD_A, &"a1".repeat(16));
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            identities::CHANNEL_NAME,
            q1,
            "req-replay",
        );
        let reply = rx.blocking_recv().expect("released");
        assert!(reply.approved && reply.credential.is_some());
        let q2 = query(&w.secret_a, &["FOO"], CMD_A, &"a2".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            identities::CHANNEL_NAME,
            q2,
            "req-replay",
        );
        assert_eq!(crate::broker::tests::outcome(&mut rx), Some(false));
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["FOO"]);
    }

    #[test]
    fn always_releases_and_a_replayed_or_bad_message_does_not() {
        let w = world();
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["FOO"],
            CMD_A,
            &"11".repeat(16),
        );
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

        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["FOO"],
            CMD_A,
            &"11".repeat(16),
        );
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("replay");
        assert!(!reply.approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);

        let (tx, rx) = oneshot::channel();
        w.svc.handle(
            &CredentialQuery::Id("boopie-secret:v1:zzzz".into()),
            tx,
            |_| true,
        );
        assert!(!rx.blocking_recv().expect("bad").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn another_identity_command_or_name_cannot_use_an_approval() {
        let w = world();
        let (submit, rx_a) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"22".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("expected a pending grant");
        };
        let pushes = w.push.take();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].body, format!("https://aac.example.com/g/{id}"));
        assert!(!pushes[0].body.contains("value-bar"));

        let (_submit, mut rx_b) = ask(
            &w,
            "identity-b",
            &w.secret_b,
            &["OTHER"],
            CMD_A,
            &"33".repeat(16),
        );
        let (_submit, mut rx_cmd) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_B,
            &"44".repeat(16),
        );
        let (_submit, mut rx_name) = ask(
            &w,
            identities::CHANNEL_NAME,
            &w.secret_a,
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
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"66".repeat(16),
        );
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

        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"77".repeat(16),
        );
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
            let (submit, _rx) = ask(&w, "identity-a", &w.secret_a, &["BAR"], CMD_A, &nonce);
            let Submit::Pending(id) = submit else {
                panic!("pending {n}")
            };
            pending.push(id);
        }
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"99".repeat(16),
        );
        assert!(matches!(submit, Submit::Replied));
        assert!(!rx.blocking_recv().expect("capped").approved);

        let (submit, _rx) = ask(
            &w,
            "identity-b",
            &w.secret_b,
            &["OTHER"],
            CMD_A,
            &"ab".repeat(16),
        );
        assert!(matches!(submit, Submit::Pending(_)));

        assert_eq!(
            w.svc.deny(&pending[0], "approver@example.com"),
            Decision::Done
        );
        let (submit, _rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"cd".repeat(16),
        );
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
        let (submit, _rx) = ask(
            &w,
            "identity-b",
            &w.secret_b,
            &["OTHER"],
            CMD_B,
            &"ef".repeat(16),
        );
        assert!(matches!(submit, Submit::Pending(_)));
        assert!(w.svc.view(&pending[1]).is_some());
    }

    #[test]
    fn never_and_a_hash_for_the_wrong_name_fetch_nothing() {
        let w = world();
        let (_s, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["NOPE"],
            CMD_A,
            &"12".repeat(16),
        );
        assert!(!rx.blocking_recv().expect("never").approved);
        let (_s, rx) = ask(
            &w,
            identities::CHANNEL_NAME,
            &w.hash_a,
            &["MISSING"],
            CMD_A,
            &"13".repeat(16),
        );
        assert!(!rx.blocking_recv().expect("missing").approved);
        let (_s, rx) = ask(
            &w,
            "identity-b",
            &w.hash_a,
            &["FOO"],
            CMD_A,
            &"14".repeat(16),
        );
        assert!(!rx.blocking_recv().expect("wrong name").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn an_edited_grant_file_releases_nothing() {
        let w = world();
        let (submit, mut rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"15".repeat(16),
        );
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
        assert!(rx.try_recv().is_err());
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
            let (_s, rx) = ask(&w, "identity-a", &w.secret_a, &["FOO"], CMD_A, &nonce);
            assert!(rx.blocking_recv().expect("kept").approved);
        }
        assert_eq!(w.svc.nonces_for(&w.hash_a), NONCE_PER_IDENTITY);
        let (_s, rx) = ask(
            &w,
            "identity-b",
            &w.secret_b,
            &["OTHER"],
            CMD_A,
            &"22".repeat(16),
        );
        let Submit::Pending(_) = _s else {
            panic!("identity-b still pending")
        };
        drop(rx);
        assert_eq!(w.svc.nonces_for(&w.hash_b), 1);

        let early = format!("{:032x}", 0);
        let (_s, rx) = ask(&w, "identity-a", &w.secret_a, &["FOO"], CMD_A, &early);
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
        let identities = Store::memory(vec![identity(
            "identity-a",
            &"aa".repeat(32),
            &[("FOO", Permission::Always)],
        )]);
        let svc = SecretService::open(
            &dir,
            identities,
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
        let identities = Store::memory(vec![identity(
            "identity-a",
            &"aa".repeat(32),
            &[("FOO", Permission::Always)],
        )]);
        let svc = SecretService::open(&dir, identities, source, push, "https://aac.example.com")
            .expect("malformed nonce file still starts");
        assert_eq!(svc.nonce_count(), 0);
    }

    #[test]
    fn a_deny_list_added_before_approval_releases_nothing() {
        let w = world();
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"23".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&blocked);
        w.svc.set_deny_check(Arc::new(move |name| {
            flag.load(std::sync::atomic::Ordering::SeqCst) && name == "identity-a"
        }));
        blocked.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(w.svc.approve(&id, "approver@example.com"), Decision::Done);
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn an_always_fetch_does_not_finish_inside_handle() {
        let w = world();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct Slow {
            seen: Arc<std::sync::atomic::AtomicBool>,
            go: Arc<std::sync::atomic::AtomicBool>,
        }
        impl SecretSource for Slow {
            fn fetch<'a>(
                &'a self,
                _name: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a,
                >,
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
            Store::memory(vec![identity(
                "identity-a",
                &w.hash_a,
                &[("FOO", Permission::Always)],
            )]),
            slow,
            Arc::clone(&w.push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("open");
        let (tx, mut rx) = oneshot::channel();
        let submit = svc.handle(
            &query(&w.secret_a, &["FOO"], CMD_A, &"24".repeat(16)),
            tx,
            |_| true,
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
    fn the_page_view_keeps_the_command_line_and_the_full_digest() {
        let w = world();
        let (submit, _rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["BAR"],
            CMD_A,
            &"25".repeat(16),
        );
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        let view = w.svc.view(&id).expect("view");
        assert_eq!(view.command_line, "my-tool");
        assert_eq!(view.command_sha256, CMD_A);
    }

    #[test]
    fn a_secret_client_is_listed_and_a_later_deny_blocks_the_release() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        f.broker.set_identity_names(["identity-a".into()]);
        let weak = Arc::downgrade(&f.broker);
        w.svc.set_deny_check(Arc::new(move |name| {
            weak.upgrade().is_some_and(|b| b.psk_name_denied(name))
        }));
        let q = query(&w.secret_a, &["BAR"], CMD_A, &"31".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            identities::CHANNEL_NAME,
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
        let weak = Arc::downgrade(&f.broker);
        w.svc.set_deny_check(Arc::new(move |name| {
            weak.upgrade().is_some_and(|b| b.psk_name_denied(name))
        }));
        let fp = crate::broker::tests::fp(1);
        for (n, id) in [("41", "req-always-1"), ("42", "req-always-2")] {
            let q = query(&w.secret_a, &["FOO"], CMD_A, &n.repeat(16));
            let rx =
                crate::broker::tests::ask_query(&f.broker, fp, identities::CHANNEL_NAME, q, id);
            let reply = rx.blocking_recv().expect("released");
            assert!(reply.approved);
            assert!(!f.push.take().iter().any(|p| p.title.contains("pairing")));
        }
        assert_eq!(f.broker.overview().pairings.len(), 1);

        let q = query(&w.secret_a, &["FOO"], CMD_A, &"44".repeat(16));
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(2),
            identities::CHANNEL_NAME,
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
        let q = query(&w.secret_a, &["FOO"], CMD_A, &"43".repeat(16));
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            fp,
            identities::CHANNEL_NAME,
            q,
            "req-always-3",
        );
        assert!(!rx.blocking_recv().expect("refused").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), calls);
    }

    #[test]
    fn revoked_and_expired_tokens_open_no_window_and_are_not_logged() {
        let w = world();
        let seen = Arc::new(StdMutex::new(String::new()));
        let sink = Arc::clone(&seen);
        w.svc.set_use_audit(Arc::new(move |event, fields| {
            let mut buf = sink.lock().expect("audit");
            buf.push_str(event);
            buf.push(' ');
            buf.push_str(&fields.to_string());
        }));
        assert!(w.svc.revoke_identity("identity-a").expect("revoke"));
        let (submit, rx) = ask(
            &w,
            "identity-a",
            &w.secret_a,
            &["FOO"],
            CMD_A,
            &"81".repeat(16),
        );
        assert!(matches!(submit, Submit::Replied));
        assert!(!rx.blocking_recv().expect("revoked").approved);
        assert!(w.svc.list_pending().is_empty());
        assert!(w.source.calls.lock().expect("calls").is_empty());
        let log = seen.lock().expect("audit");
        assert!(log.contains("revoked"));
        assert!(!log.contains(&w.secret_a));
        assert!(!log.contains("boopie_pat_"));
        drop(log);

        let _enter = w.rt.enter();
        let secret = "ee".repeat(32);
        let hash = identities::credential_hash(&secret);
        let mut expired = identity("soon", &hash, &[("FOO", Permission::Always)]);
        expired.expires_unix = Some(50);
        let dir = temp_dir("expired-token");
        let source = Arc::new(MapSource {
            values: HashMap::from([("FOO".into(), "value".into())]),
            calls: StdMutex::new(Vec::new()),
        });
        let svc = SecretService::open(
            &dir,
            Store::memory(vec![expired]),
            Arc::clone(&source) as Arc<dyn SecretSource>,
            Arc::clone(&w.push) as Arc<dyn Notifier>,
            "https://aac.example.com",
        )
        .expect("open");
        svc.set_now(50);
        let (tx, rx) = oneshot::channel();
        let submit = svc.handle(
            &query(&secret, &["FOO"], CMD_A, &"82".repeat(16)),
            tx,
            |_| true,
        );
        assert!(matches!(submit, Submit::Replied));
        assert!(!rx.blocking_recv().expect("expired").approved);
        assert!(source.calls.lock().expect("calls").is_empty());
        assert!(svc.list_pending().is_empty());
    }
}
