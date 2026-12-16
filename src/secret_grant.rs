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
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::broker::Decision;
use crate::bws::SecretSource;
use crate::identities::{self, Identity};
use crate::permission::Permission;
use crate::push::{Notifier, Priority, Push};
use crate::safe_file::{self, ReadFile};
use crate::secret_protocol::{self, SecretQuery};
use crate::util::{random_hex, unix_now};

const EXPIRY_SECS: u64 = 100;
const PENDING_CAP: usize = 4;
const MAX_GRANT: u64 = 16 * 1024;
const NONCE_WINDOW: u64 = 24 * 60 * 60;
const MAX_NONCES: usize = 10_000;
const NONCE_FILE: &str = "secret-nonces.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    pub id: String,
    pub identity: String,
    pub names: Vec<String>,
    pub command_sha256: String,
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

struct State {
    waiters: HashMap<String, Waiter>,
    nonces: HashMap<String, u64>,
    now: Option<u64>,
}

pub struct SecretService {
    grants: OwnedFd,
    nonce_path: PathBuf,
    identities: Vec<Identity>,
    source: Arc<dyn SecretSource>,
    notifier: Arc<dyn Notifier>,
    origin: String,
    state: Mutex<State>,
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
        let nonce_path = state_dir.join(NONCE_FILE);
        let nonces = load_nonces(&nonce_path)?;
        Ok(Arc::new(Self {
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
            }),
        }))
    }

    /// Tests pin the clock. Production leaves it unset.
    pub fn set_now(&self, unix: u64) {
        lock(&self.state).now = Some(unix);
    }

    pub fn handle(
        &self,
        psk_name: &str,
        query: &CredentialQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) -> Submit {
        let parsed = match secret_protocol::decode_query(query) {
            Ok(parsed) => parsed,
            Err(_) => {
                let _ = reply.send(denied());
                return Submit::Replied;
            }
        };
        let outcome = {
            let mut st = lock(&self.state);
            self.expire_locked(&mut st);
            if !self.remember_nonce(&mut st, &parsed.nonce) {
                Outcome::Deny(reply)
            } else {
                match identities::match_identity(&self.identities, psk_name, &parsed.id_hash) {
                    Err(_) => Outcome::Deny(reply),
                    Ok(identity) => self.decide(&mut st, identity, &parsed, reply),
                }
            }
        };
        self.finish(outcome)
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
            return Outcome::Release(query.names.clone(), reply);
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
            Outcome::Release(names, reply) => {
                match self.fetch_all(&names) {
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
            if !allow {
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
            if self.write_grant(&grant).is_err() {
                let _ = waiter.reply.send(denied());
                return Decision::Failed;
            }
            Job {
                names: grant.names,
                reply: waiter.reply,
            }
        };
        match self.fetch_all(&job.names) {
            Ok(values) => match secret_protocol::credential_from_values(&values) {
                Ok(credential) => {
                    let _ = job.reply.send(CredentialRequestReply {
                        approved: true,
                        credential: Some(credential),
                        credential_id: Some("boopie-secret".into()),
                    });
                    Decision::Done
                }
                Err(_) => {
                    let _ = job.reply.send(denied());
                    Decision::Failed
                }
            },
            Err(_) => {
                let _ = job.reply.send(denied());
                Decision::Failed
            }
        }
    }

    fn fetch_all(&self, names: &[String]) -> Result<Vec<(String, Zeroizing<String>)>, String> {
        let mut out = Vec::new();
        for name in names {
            match self.source.fetch(name) {
                Ok(value) => out.push((name.clone(), value)),
                Err(err) => {
                    out.clear();
                    return Err(err);
                }
            }
        }
        Ok(out)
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
        let cutoff = now.saturating_sub(NONCE_WINDOW);
        st.nonces.retain(|_, seen| *seen >= cutoff);
    }

    fn remember_nonce(&self, st: &mut State, nonce: &str) -> bool {
        let now = now_of(st);
        let cutoff = now.saturating_sub(NONCE_WINDOW);
        st.nonces.retain(|_, seen| *seen >= cutoff);
        if st.nonces.contains_key(nonce) {
            return false;
        }
        if st.nonces.len() >= MAX_NONCES {
            return false;
        }
        st.nonces.insert(nonce.to_owned(), now);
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
}

enum Outcome {
    Deny(oneshot::Sender<CredentialRequestReply>),
    Release(Vec<String>, oneshot::Sender<CredentialRequestReply>),
    Parked(String),
}

struct Job {
    names: Vec<String>,
    reply: oneshot::Sender<CredentialRequestReply>,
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

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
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
}

fn load_nonces(path: &Path) -> Result<HashMap<String, u64>, String> {
    match safe_file::read_path(path, MAX_GRANT)? {
        ReadFile::Missing => Ok(HashMap::new()),
        ReadFile::Skip(why) => Err(format!("{NONCE_FILE}: refused ({why})")),
        ReadFile::Bytes(bytes) => {
            let file: NonceFile = serde_json::from_slice(&bytes).map_err(|e| {
                format!(
                    "{NONCE_FILE}: not the expected JSON (line {}, column {})",
                    e.line(),
                    e.column()
                )
            })?;
            if file.entries.len() > MAX_NONCES {
                return Err(format!("{NONCE_FILE}: too many entries"));
            }
            let mut out = HashMap::new();
            for entry in file.entries {
                if entry.n.len() != 32 || !entry.n.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                out.insert(entry.n, entry.t);
            }
            Ok(out)
        }
    }
}

fn save_nonces(path: &Path, nonces: &HashMap<String, u64>) -> Result<(), String> {
    let file = NonceFile {
        entries: nonces
            .iter()
            .map(|(n, t)| NonceEntry {
                n: n.clone(),
                t: *t,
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
    use std::os::unix::fs::symlink;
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
        fn fetch(&self, name: &str) -> Result<Zeroizing<String>, String> {
            self.calls.lock().expect("calls").push(name.to_owned());
            self.values
                .get(name)
                .cloned()
                .map(Zeroizing::new)
                .ok_or_else(|| "missing".into())
        }
    }

    struct World {
        svc: Arc<SecretService>,
        push: Arc<Recorder>,
        source: Arc<MapSource>,
        hash_a: String,
        hash_b: String,
        dir: PathBuf,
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
        let svc = SecretService::open(
            &dir,
            vec![
                identity(
                    "alpha",
                    &hash_a,
                    &[
                        ("FOO", Permission::Always),
                        ("BAR", Permission::Approval),
                        ("NOPE", Permission::Never),
                    ],
                ),
                identity("beta", &hash_b, &[("OTHER", Permission::Approval)]),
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
        }
    }

    fn query(hash: &str, names: &[&str], cmd: &str, nonce: &str) -> CredentialQuery {
        let q = SecretQuery {
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            cmd: cmd.into(),
            nonce: nonce.into(),
            id_hash: hash.into(),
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

    const CMD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CMD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_replayed_sdk_request_id_does_not_release() {
        let w = world();
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&w.svc));
        let q1 = query(&w.hash_a, &["FOO"], CMD_A, &"a1".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "alpha",
            q1,
            "req-replay",
        );
        assert_eq!(crate::broker::tests::outcome(&mut rx), Some(true));
        let q2 = query(&w.hash_a, &["FOO"], CMD_A, &"a2".repeat(16));
        let mut rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "alpha",
            q2,
            "req-replay",
        );
        assert_eq!(crate::broker::tests::outcome(&mut rx), Some(false));
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["FOO"]);
    }

    #[test]
    fn always_releases_and_a_replayed_or_bad_message_does_not() {
        let w = world();
        let (submit, rx) = ask(&w, "alpha", &w.hash_a, &["FOO"], CMD_A, &"11".repeat(16));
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

        let (submit, rx) = ask(&w, "alpha", &w.hash_a, &["FOO"], CMD_A, &"11".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        let reply = rx.blocking_recv().expect("replay");
        assert!(!reply.approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);

        let (tx, rx) = oneshot::channel();
        w.svc.handle(
            "alpha",
            &CredentialQuery::Id("boopie-secret:v1:zzzz".into()),
            tx,
        );
        assert!(!rx.blocking_recv().expect("bad").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn another_identity_command_or_name_cannot_use_an_approval() {
        let w = world();
        let (submit, rx_a) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"22".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("expected a pending grant");
        };
        let pushes = w.push.take();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].body, format!("https://aac.example.com/g/{id}"));
        assert!(!pushes[0].body.contains("value-bar"));

        let (_submit, mut rx_b) = ask(&w, "beta", &w.hash_b, &["OTHER"], CMD_A, &"33".repeat(16));
        let (_submit, mut rx_cmd) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_B, &"44".repeat(16));
        let (_submit, mut rx_name) = ask(
            &w,
            "alpha",
            &w.hash_a,
            &["FOO", "BAR"],
            CMD_A,
            &"55".repeat(16),
        );

        assert_eq!(w.svc.approve(&id, "ben@example.com"), Decision::Done);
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
        let (submit, rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"66".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        assert_eq!(w.svc.approve(&id, "ben@example.com"), Decision::Done);
        assert!(rx.blocking_recv().expect("once").approved);
        assert_eq!(w.svc.approve(&id, "ben@example.com"), Decision::NotFound);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);

        let (submit, rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"77".repeat(16));
        let Submit::Pending(id) = submit else {
            panic!("pending")
        };
        w.svc.set_now(1_700_000_000 + EXPIRY_SECS);
        assert_eq!(w.svc.approve(&id, "ben@example.com"), Decision::Expired);
        assert!(!rx.blocking_recv().expect("expired").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn pending_cap_is_per_identity_and_a_bad_file_does_not_block_the_other() {
        let w = world();
        let mut pending = Vec::new();
        for n in 0..PENDING_CAP {
            let nonce = format!("{n:02x}{n:02x}").repeat(8);
            let (submit, _rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &nonce);
            let Submit::Pending(id) = submit else {
                panic!("pending {n}")
            };
            pending.push(id);
        }
        let (submit, rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"99".repeat(16));
        assert!(matches!(submit, Submit::Replied));
        assert!(!rx.blocking_recv().expect("capped").approved);

        let (submit, _rx) = ask(&w, "beta", &w.hash_b, &["OTHER"], CMD_A, &"ab".repeat(16));
        assert!(matches!(submit, Submit::Pending(_)));

        assert_eq!(w.svc.deny(&pending[0], "ben@example.com"), Decision::Done);
        let (submit, _rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"cd".repeat(16));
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
        let (submit, _rx) = ask(&w, "beta", &w.hash_b, &["OTHER"], CMD_B, &"ef".repeat(16));
        assert!(matches!(submit, Submit::Pending(_)));
        assert!(w.svc.view(&pending[1]).is_some());
    }

    #[test]
    fn never_and_a_hash_for_the_wrong_name_fetch_nothing() {
        let w = world();
        let (_s, rx) = ask(&w, "alpha", &w.hash_a, &["NOPE"], CMD_A, &"12".repeat(16));
        assert!(!rx.blocking_recv().expect("never").approved);
        let (_s, rx) = ask(
            &w,
            "alpha",
            &w.hash_a,
            &["MISSING"],
            CMD_A,
            &"13".repeat(16),
        );
        assert!(!rx.blocking_recv().expect("missing").approved);
        let (_s, rx) = ask(&w, "beta", &w.hash_a, &["FOO"], CMD_A, &"14".repeat(16));
        assert!(!rx.blocking_recv().expect("wrong name").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn an_edited_grant_file_releases_nothing() {
        let w = world();
        let (submit, mut rx) = ask(&w, "alpha", &w.hash_a, &["BAR"], CMD_A, &"15".repeat(16));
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
            w.svc.approve(&id, "ben@example.com"),
            Decision::AlreadyDecided
        );
        assert!(rx.try_recv().is_err());
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }
}
