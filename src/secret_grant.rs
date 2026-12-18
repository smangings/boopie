//! One-time secret grants held by central boopie.
//!
//! A grant binds an identity hash, the exact secrets and the variables they
//! are set as (or one bundle) and the command digest, or one name for stdout.
//! Grants expire, are single use and are capped per identity.
//! Decided and expired grants are removed. One file that cannot be read does
//! not stop the others. Secret values are fetched only after the decision, and
//! only into the reply for that request.

use ap_client::{CredentialQuery, CredentialRequestReply, IdentityFingerprint};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::audit::AuditFile;
use crate::broker::Decision;
use crate::canary::{Canary, Hit, Response};
use crate::identities::{self, Identity};
use crate::metrics::Counter;
use crate::permission::Permission;
use crate::push::{Notifier, Priority, Push};
use crate::safe_file::{self, ReadFile};
use crate::schedule::{Audience, Outcome as DecisionOutcome, Prompt, Schedule, recheck};
use crate::secret_protocol::{self, Mapping, Release, Request, SecretQuery};
use crate::secret_store::{SecretSource, SecretSources};
use crate::util::{random_hex, scrub_hex_runs, unix_now};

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

/// Captured by the relay at receipt. Never reconstruct this from the latest
/// pairing or accept it from the grant file. Standalone requests have no origin.
#[derive(Clone, Copy)]
pub struct RequestOrigin {
    pub revision: u64,
    pub fp: IdentityFingerprint,
}

/// Serialize the switch, fingerprint and identity checks with the final send.
pub type ReleaseGate =
    Arc<dyn Fn(Option<RequestOrigin>, &str, &mut dyn FnMut()) -> bool + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantView {
    pub id: String,
    pub identity: String,
    /// A stdout read has no bundle, environment or command.
    pub read: Option<String>,
    /// The bundle asked for, if any. `secrets` is then its members.
    pub bundle: Option<String>,
    pub secrets: Vec<Mapping>,
    pub command_sha256: String,
    pub command_line: String,
    pub command_line_len: Option<usize>,
    pub status: String,
    pub secs_left: u64,
    pub by: String,
    pub quorum_votes: Option<u8>,
    pub step_up: bool,
}

impl GrantView {
    /// One line for the request list: `VAR=SECRET` where they differ, and
    /// the bundle name first when there is one.
    pub fn summary(&self) -> String {
        if let Some(name) = &self.read {
            return format!("Read {name} to stdout");
        }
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
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    id: String,
    identity: String,
    credential_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read: Option<String>,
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
    fn pending(identity: &Identity, nonce: String, now: u64) -> Self {
        Self {
            version: 1,
            id: random_hex(16),
            identity: identity.name.clone(),
            credential_hash: identity.hash.clone(),
            read: None,
            names: Vec::new(),
            env: Vec::new(),
            bundle: None,
            command_sha256: String::new(),
            command_line: String::new(),
            command_line_len: None,
            nonce,
            created_unix: now,
            expires_unix: now.saturating_add(EXPIRY_SECS),
            status: "pending".into(),
            by: String::new(),
        }
    }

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

pub(crate) struct ReadAudit {
    pub log: Arc<AuditFile>,
    pub request_id: String,
}

/// Bound by the authenticated grant, never decoded from the wire or disk.
struct Target {
    mapping: Mapping,
    scope: Option<String>,
}

struct Waiter {
    prompt: Prompt,
    deadline: Instant,
    targets: Vec<Target>,
    origin: Option<RequestOrigin>,
    reply: oneshot::Sender<CredentialRequestReply>,
    audit: Option<ReadAudit>,
    // Keep the entire original, including the identity used at the release
    // gate, the expiry and the preview shown to the approver.
    original: Stored,
    // Never persisted: neither a restarted broker nor an edited file can vote.
    two_person: bool,
    step_up: Option<crate::passkey::StepUp>,
    first: Option<String>,
}

impl Waiter {
    fn expired(&self, now: u64) -> bool {
        Instant::now() >= self.deadline || now >= self.original.expires_unix
    }

    // Only the validated, in-memory request supplies audit metadata. A read
    // cannot be parked or approved if the broker cannot record the decision.
    fn record(&self, outcome: &str, by: &str) -> bool {
        let Some(name) = &self.original.read else {
            return true;
        };
        let Some(audit) = &self.audit else {
            return false;
        };
        audit.log.write("secret_read", serde_json::json!({
            "request_id": audit.request_id, "grant_id": self.original.id,
            "identity": scrub_hex_runs(&self.original.identity), "secret": scrub_hex_runs(name),
            "destination": "stdout", "outcome": outcome, "by": scrub_hex_runs(by),
        })).is_ok()
    }
}

struct NonceRec {
    at: u64,
    identity: String,
}

struct State {
    schedule: Schedule,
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
    pub(crate) passkeys: Option<crate::passkey::Passkeys>,
    pub(crate) metrics: Arc<SecretMetrics>,
    grants: OwnedFd,
    audit: Arc<AuditFile>,
    nonce_path: PathBuf,
    identities: Vec<Identity>,
    sources: Arc<SecretSources>,
    notifier: Arc<dyn Notifier>,
    canaries: Option<Response>,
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
        audit: Arc<AuditFile>,
        canaries: Option<Response>,
    ) -> Result<Arc<Self>, String> {
        Self::open_scoped(
            state_dir,
            identities,
            SecretSources {
                default: Some(source),
                ..Default::default()
            },
            notifier,
            origin,
            audit,
            canaries,
        )
    }

    pub fn open_scoped(
        state_dir: &Path,
        identities: Vec<Identity>,
        sources: SecretSources,
        notifier: Arc<dyn Notifier>,
        origin: &str,
        audit: Arc<AuditFile>,
        canaries: Option<Response>,
    ) -> Result<Arc<Self>, String> {
        Response::check(
            canaries.as_ref(),
            identities
                .iter()
                .flat_map(|id| &id.grants)
                .filter_map(|grant| grant.canary),
        )?;
        if identities.is_empty() {
            return Err("no identities".into());
        }
        for identity in &identities {
            for grant in &identity.grants {
                let source = sources.resolve(grant.scope.as_deref())?;
                if grant.canary.is_none()
                    && grant.permission != Permission::Never
                    && !source.supports(&grant.secret)
                {
                    return Err("grant has no secret-store mapping".into());
                }
            }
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
            passkeys: crate::passkey::Passkeys::open(state_dir, origin)?,
            metrics: Arc::default(),
            grants,
            audit,
            nonce_path,
            identities,
            sources: Arc::new(sources),
            notifier,
            canaries,
            origin: origin.trim_end_matches('/').to_owned(),
            state: Mutex::new(State {
                schedule: Schedule::default(),
                waiters: HashMap::new(),
                nonces,
                now: None,
                cleanup: Cleanup::default(),
            }),
            slots: Arc::new(Semaphore::new(FETCH_SLOTS)),
            runtime,
            gate: Mutex::new(Arc::new(|_, _: &str, release: &mut dyn FnMut()| {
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

    fn release_denied(&self, origin: Option<RequestOrigin>, name: &str) -> bool {
        let gate = Arc::clone(&lock(&self.gate));
        !gate(origin, name, &mut || {})
    }

    pub(crate) fn set_schedule(&self, schedule: Schedule) {
        lock(&self.state).schedule = schedule;
    }

    pub(crate) fn cancel_pending(&self) {
        let mut st = lock(&self.state);
        let schedule = st.schedule.clone();
        for (_, waiter) in st.waiters.drain() {
            schedule.record(DecisionOutcome::Denied, None);
            waiter.record("cancelled", "broker");
            if !waiter.prompt.queued() {
                let mut grant = waiter.original;
                grant.status = "denied".into();
                grant.by = "broker".into();
                let _ = self.write_grant(&grant);
            }
            let _ = waiter.reply.send(denied());
            self.metrics.denied.inc();
        }
    }

    pub(crate) fn waiting_count(&self) -> usize {
        lock(&self.state).waiters.len()
    }

    /// Without a broker audit context, stdout reads fail closed.
    pub fn handle(
        &self,
        psk_name: &str,
        query: &CredentialQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) -> Submit {
        self.handle_at(None, psk_name, query, reply, None)
    }

    pub(crate) fn handle_at(
        &self,
        origin: Option<RequestOrigin>,
        psk_name: &str,
        query: &CredentialQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
        audit: Option<ReadAudit>,
    ) -> Submit {
        let Ok(parsed) = secret_protocol::decode_request(query) else {
            return self.finish(Outcome::Deny(reply));
        };
        let (id_hash, nonce) = match &parsed {
            Request::Release(q) => (&q.id_hash, &q.nonce),
            Request::Read(q) => (&q.id_hash, &q.nonce),
            Request::List(list) => {
                let _ = reply.send(self.listing(origin, psk_name, &list.id_hash));
                return Submit::Replied;
            }
        };
        let outcome = {
            let mut st = lock(&self.state);
            self.expire_locked(&mut st);
            let Ok(identity) = identities::match_identity(&self.identities, psk_name, id_hash)
            else {
                return self.finish(Outcome::Deny(reply));
            };
            if !self.remember_nonce(&mut st, nonce, &identity.hash) {
                return self.finish(Outcome::Deny(reply));
            }
            match parsed {
                Request::Release(q) => self.decide(&mut st, origin, identity, &q, reply),
                Request::Read(q) if identity.grant(&q.name).is_some_and(|grant| grant.canary.is_some()) => {
                    Outcome::Canary {
                        action: identity.grant(&q.name).and_then(|g| g.canary).expect("matched decoy"),
                        identity: identity.name.clone(), secret: q.name, reply,
                    }
                }
                Request::Read(q) if identity.may_request_read(&q.name) => {
                    // No path from a read to the command's automatic release.
                    let Some(grant) = identity.grant(&q.name) else {
                        return self.finish(Outcome::Deny(reply));
                    };
                    let targets = vec![Target { mapping: Mapping::same(&q.name), scope: grant.scope.clone() }];
                    let original = Stored {
                        read: Some(q.name),
                        ..Stored::pending(identity, q.nonce, now_of(&st))
                    };
                    self.park(
                        &mut st,
                        Waiter {
                            prompt: Prompt::Queued,
                            deadline: Instant::now(),
                            origin,
                            original,
                            targets,
                            two_person: grant.two_person,
                            step_up: grant.step_up.then(crate::passkey::StepUp::default),
                            first: None,
                            reply,
                            audit,
                        },
                    )
                }
                _ => Outcome::Deny(reply),
            }
        };
        self.finish(outcome)
    }

    /// The names and permissions this identity may ask for. Nothing is
    /// fetched, nothing is pushed, and no nonce is kept: the reply holds no
    /// value, and the relay already refuses a replayed request ID.
    fn listing(
        &self,
        origin: Option<RequestOrigin>,
        psk_name: &str,
        id_hash: &str,
    ) -> CredentialRequestReply {
        let identity = match identities::match_identity(&self.identities, psk_name, id_hash) {
            Ok(identity) if !self.release_denied(origin, &identity.name) => identity,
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
        self.settle(id, by, true, None)
    }

    pub(crate) fn approve_with(
        &self,
        id: &str,
        by: &str,
        answer: crate::passkey::Answer<'_>,
    ) -> Decision {
        self.settle(id, by, true, Some(answer))
    }

    pub fn deny(&self, id: &str, by: &str) -> Decision {
        self.settle(id, by, false, None)
    }

    pub(crate) fn passkey_form(&self, id: &str, by: &str, csrf: &str) -> Option<String> {
        let mut st = lock(&self.state);
        let grant = self.checked_grant(&mut st, id).ok()?;
        let lifetime =
            std::time::Duration::from_secs(grant.expires_unix.saturating_sub(now_of(&st)));
        let waiter = st.waiters.get_mut(id)?;
        waiter.step_up.as_mut()?.form(
            self.passkeys.as_ref(),
            by,
            csrf,
            &format!("/g/{id}/approve"),
            lifetime,
        )
    }

    pub fn view(&self, id: &str) -> Option<GrantView> {
        if !valid_id(id) {
            return None;
        }
        let mut st = lock(&self.state);
        let grant = self.checked_grant(&mut st, id).ok()?;
        to_view(&grant, now_of(&st), st.waiters.get(id))
    }

    pub fn list_pending(&self) -> Vec<GrantView> {
        let mut st = lock(&self.state);
        let now = now_of(&st);
        let mut out = Vec::new();
        self.sweep_locked(&mut st, |grant, waiter| {
            if grant.status == "pending" && let Some(view) = to_view(grant, now, waiter) {
                out.push(view);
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
        origin: Option<RequestOrigin>,
        identity: &Identity,
        query: &SecretQuery,
        reply: oneshot::Sender<CredentialRequestReply>,
    ) -> Outcome {
        // A name with no grant, or a bundle this identity does not have, is
        // `never`. Otherwise the strictest permission among the secrets wins.
        let (secrets, bundle, mut permission) = match &query.release {
            Release::Bundle(name) => match identity.bundle(name) {
                Some(bundle) => (
                    &bundle.secrets,
                    Some(bundle.name.clone()),
                    bundle.permission.unwrap_or(Permission::Always),
                ),
                None => return Outcome::Deny(reply),
            },
            Release::Secrets(list) => (list, None, Permission::Always),
        };
        if let Some((action, secret)) = identity.canary(secrets.iter().map(|m| m.secret.as_str())) {
            return Outcome::Canary {
                action,
                identity: identity.name.clone(),
                secret: secret.to_owned(),
                reply,
            };
        }
        let mut step_up = false;
        let mut targets = Vec::with_capacity(secrets.len());
        for mapping in secrets {
            let Some(grant) = identity.grant(&mapping.secret) else {
                return Outcome::Deny(reply);
            };
            step_up |= grant.step_up;
            permission = permission.stricter(grant.effective());
            targets.push(Target {
                mapping: mapping.clone(),
                scope: grant.scope.clone(),
            });
        }
        match permission {
            Permission::Never => return Outcome::Deny(reply),
            Permission::Always => {
                return Outcome::Release(Job {
                    deadline: None,
                    origin,
                    destination: Destination::Environment,
                    targets,
                    identity: identity.name.clone(),
                    reply,
                });
            }
            Permission::Approval => {}
        }
        let grant = Stored {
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
            ..Stored::pending(identity, query.nonce.clone(), now_of(st))
        };
        self.park(
            st,
            Waiter {
                prompt: Prompt::Queued,
                deadline: Instant::now(),
                targets,
                origin,
                original: grant,
                two_person: identity.requires_two(secrets),
                step_up: step_up.then(crate::passkey::StepUp::default),
                first: None,
                reply,
                audit: None,
            },
        )
    }

    fn park(&self, st: &mut State, mut waiter: Waiter) -> Outcome {
        let Some(prompt) = st.schedule.start() else {
            st.schedule.record(DecisionOutcome::Denied, None);
            let _ = self.audit.write(
                "secret_deny",
                serde_json::json!({"reason":"quiet hours"}),
            );
            waiter.record("denied", "broker");
            return Outcome::Deny(waiter.reply);
        };
        let wait = st.schedule.wait(Duration::from_secs(EXPIRY_SECS));
        waiter.deadline += wait;
        waiter.prompt = prompt;
        waiter.original.expires_unix = waiter.original.created_unix.saturating_add(wait.as_secs());
        let grant = &waiter.original;
        if self.release_denied(waiter.origin, &grant.identity)
            || st.waiters.values().filter(|w| w.original.credential_hash == grant.credential_hash).count() >= PENDING_CAP
            || (!prompt.queued() && self.write_grant(grant).is_err())
        {
            return Outcome::Deny(waiter.reply);
        }
        let id = grant.id.clone();
        if !waiter.record("pending", "broker") {
            self.retire(st, &id);
            return Outcome::Deny(waiter.reply);
        }
        if waiter.expired(now_of(st)) {
            st.waiters.insert(id.clone(), waiter);
            self.expire_waiter(st, &id);
            return Outcome::Expired;
        }
        if prompt.queued() {
            st.waiters.insert(id.clone(), waiter);
            return Outcome::Parked(id);
        }
        let title = if grant.read.is_some() {
            "Approve secret read? Value goes to stdout"
        } else {
            "Secret grant"
        };
        let body = if grant.read.is_some() || waiter.two_person || waiter.step_up.is_some() {
            self.page_url(&id)
        } else {
            format!("Command (client-reported, masked): {}", grant.command_line)
        };
        waiter.prompt = Prompt::Sent(Instant::now());
        st.waiters.insert(id.clone(), waiter);
        self.notifier.send(Push {
            title: title.into(),
            body,
            priority: Priority::High,
            click: Some(self.page_url(&id)),
        });
        Outcome::Parked(id)
    }

    fn grant_prompt_live(&self, id: &str, deadline: Instant, audience: Audience) -> bool {
        let st = lock(&self.state);
        let Some(w) = st.waiters.get(id) else { return false };
        // Read only: delivery must never settle or rewrite a grant. As in
        // settle(), validate the binding before taking the broker gate.
        w.deadline == deadline
            && !w.prompt.queued()
            && self.read_grant(id).as_ref() == Some(&w.original)
            && !self.release_denied(w.origin, &w.original.identity)
            && st.schedule.permits(audience, |actor| w.first.as_deref() != Some(actor))
            && !w.reply.is_closed()
            && !w.expired(now_of(&st))
    }

    // A deferred grant has no file and no page until its first prompt. The
    // nonce is still consumed. Never hold the broker lock over disk I/O.
    pub(crate) fn schedule_tick(self: &Arc<Self>) {
        let mut st = lock(&self.state);
        let schedule = st.schedule.clone();
        let gate = Arc::clone(&lock(&self.gate));
        let ids: Vec<_> = st.waiters.keys().cloned().collect();
        for id in ids {
            let w = &st.waiters[&id];
            if w.expired(now_of(&st)) {
                self.expire_waiter(&mut st, &id);
                continue;
            }
            if w.reply.is_closed() {
                self.fail_waiter(&mut st, &id, "cancelled");
                continue;
            }
            if !schedule.due(w.prompt) || schedule.quiet() {
                continue;
            }
            if w.prompt.queued() {
                if self.write_grant(&w.original).is_err() {
                    self.fail_waiter(&mut st, &id, "binding_failed");
                    continue;
                }
            } else if !self.checked_grant(&mut st, &id).is_ok_and(|g| g.status == "pending") {
                continue;
            }
            let pinned_time = st.now;
            let w = st.waiters.get_mut(&id).expect("live grant");
            let live = gate(w.origin, &w.original.identity, &mut || {
                if !w.reply.is_closed()
                    && Instant::now() < w.deadline
                    && pinned_time.unwrap_or_else(unix_now) < w.original.expires_unix
                {
                    schedule.dispatch(
                        &mut w.prompt,
                        Some(self.notifier.as_ref()),
                        self.page_url(&id),
                        |actor| w.first.as_deref() != Some(actor),
                        recheck(self, &id, w.deadline, Self::grant_prompt_live),
                    );
                }
            });
            if w.expired(pinned_time.unwrap_or_else(unix_now)) {
                self.expire_waiter(&mut st, &id);
            } else if !live || w.reply.is_closed() {
                self.fail_waiter(&mut st, &id, "cancelled");
            } else if w.prompt.queued() {
                // The calendar changed during the write. Stay memory-only.
                self.retire(&mut st, &id);
            }
        }
    }

    fn refuse(&self, reply: oneshot::Sender<CredentialRequestReply>) -> Submit {
        self.metrics.refused.inc();
        let _ = reply.send(denied());
        Submit::Replied
    }

    fn finish(&self, outcome: Outcome) -> Submit {
        match outcome {
            Outcome::Canary {
                action,
                identity,
                secret,
                reply,
            } => {
                // handle has dropped the state lock: activation may revoke grants.
                if let Some(response) = &self.canaries {
                    response.fire(
                        action,
                        Hit::Grant {
                            identity: &identity,
                            secret: &secret,
                        },
                    );
                }
                self.refuse(reply)
            }
            Outcome::Deny(reply) => self.refuse(reply),
            Outcome::Expired => Submit::Replied,
            Outcome::Parked(id) => {
                self.metrics.held.inc();
                Submit::Pending(id)
            }
            Outcome::Release(job) => {
                self.release_later(job);
                Submit::Replied
            }
        }
    }

    fn settle(
        &self,
        id: &str,
        by: &str,
        allow: bool,
        answer: Option<crate::passkey::Answer<'_>>,
    ) -> Decision {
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
            let pinned_time = st.now;
            let Some(waiter) = st.waiters.get_mut(id) else {
                return Decision::Failed;
            };
            if let Some(step_up) = &mut waiter.step_up {
                if crate::gate::voter_key(by).is_none()
                    || (allow && (waiter.reply.is_closed()
                        || step_up.verify(self.passkeys.as_ref(), by, answer).is_none()))
                {
                    return Decision::NotFound;
                }
                // Verification can take time. Recheck the persisted binding and
                // expiry before auditing or retaining even the first vote.
                if !matches!(self.checked_grant(&mut st, id), Ok(g) if g == grant) {
                    return Decision::Failed;
                }
            }
            let waiter = st.waiters.get_mut(id).expect("checked under lock");
            let allow = allow
                && !waiter.reply.is_closed()
                && !self.release_denied(waiter.origin, &grant.identity);
            let key = if waiter.two_person {
                let Some(key) = crate::gate::voter_key(by) else {
                    return Decision::NotFound;
                };
                if allow && waiter.first.as_ref() == Some(&key) {
                    return Decision::AlreadyDecided;
                }
                Some(key)
            } else {
                None
            };
            let count = u8::from(waiter.first.is_some()) + u8::from(allow);
            let logged = self
                .audit
                .write(
                    if allow { "secret_vote" } else { "secret_deny" },
                    serde_json::json!({"id": id, "by": by, "count": count,
                    "required": if waiter.two_person { 2 } else { 1 },
                    "step_up": waiter.step_up.is_some()}),
                )
                .is_ok();
            if waiter.expired(pinned_time.unwrap_or_else(unix_now)) {
                self.expire_waiter(&mut st, id);
                return Decision::Expired;
            }
            let allow = allow && !waiter.reply.is_closed();
            if logged && allow && waiter.two_person && count == 1 {
                waiter.first = key;
                return Decision::Done;
            }
            let waiter = st.waiters.remove(id).expect("checked under lock");
            if !logged || !allow {
                st.schedule.record(DecisionOutcome::Denied, None);
                self.metrics.denied.inc();
                grant.status = "denied".into();
                grant.by = by.to_owned();
                let recorded = waiter.record("denied", by);
                if self.write_grant(&grant).is_err() || !recorded {
                    let _ = waiter.reply.send(denied());
                    return Decision::Failed;
                }
                let _ = waiter.reply.send(denied());
                return if logged {
                    Decision::Done
                } else {
                    Decision::Failed
                };
            }
            grant.status = "used".into();
            grant.by = by.to_owned();
            let identity = grant.identity.clone();
            if self.write_grant(&grant).is_err() || !waiter.record("approved", by) {
                st.schedule.record(DecisionOutcome::Denied, None);
                self.metrics.refused.inc();
                let _ = waiter.reply.send(denied());
                return Decision::Failed;
            }
            if waiter.expired(now_of(&st)) {
                st.waiters.insert(id.to_owned(), waiter);
                self.expire_waiter(&mut st, id);
                return Decision::Expired;
            }
            let destination = match (waiter.original.read.as_ref(), waiter.audit) {
                (Some(name), Some(audit)) => Destination::Stdout {
                    name: name.clone(),
                    nonce: waiter.original.nonce,
                    grant_id: waiter.original.id,
                    audit,
                },
                (None, None) => Destination::Environment,
                _ => {
                    self.metrics.refused.inc();
                    let _ = waiter.reply.send(denied());
                    return Decision::Failed;
                }
            };
            st.schedule.record(DecisionOutcome::Approved, None);
            self.metrics.approved.inc();
            Job {
                deadline: Some(waiter.deadline),
                destination,
                targets: waiter.targets,
                origin: waiter.origin,
                identity,
                reply: waiter.reply,
            }
        };
        self.release_later(job);
        Decision::Done
    }

    /// Fetch off the caller. The relay consumer and the approval page both
    /// return before the secret store answers.
    fn release_later(&self, job: Job) {
        let Job {
            deadline,
            origin,
            targets,
            destination,
            identity,
            reply,
        } = job;
        let sources = Arc::clone(&self.sources);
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
            let live = || deadline.is_none_or(|end| Instant::now() < end);
            let allowed = || !reply.is_closed() && gate(origin, &identity, &mut || {}) && live();
            let credential = match (fetch_all(&sources, &targets, allowed).await, &destination) {
                (Ok(mut values), Destination::Stdout { name, nonce, .. }) if values.len() == 1 => {
                    values.pop().filter(|(key, _)| key == name).and_then(|(_, value)| {
                        secret_protocol::credential_from_read(name.clone(), nonce.clone(), value).ok()
                    })
                }
                (Ok(values), Destination::Environment) => secret_protocol::credential_from_values(&values).ok(),
                _ => None,
            };
            let Some(credential) = credential else {
                metrics.refused.inc();
                let _ = reply.send(denied());
                return;
            };
            // The fetch can be slow. Check again and send through the gate, so
            // a deny-list added while the store answered still stops this.
            let mut out = Some((reply, credential));
            gate(origin, &identity, &mut || {
                // The gate holds the broker lock. Use the original audit handle
                // directly. Leave the reply for the denial path on any error.
                if out.is_some()
                    && live()
                    && destination.authorize_release()
                    && live()
                    && let Some((reply, credential)) = out.take()
                {
                    if reply
                        .send(CredentialRequestReply {
                            approved: true,
                            credential_id: credential.credential_id.clone(),
                            credential: Some(credential),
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

    fn fail_waiter(&self, st: &mut State, id: &str, reason: &'static str) {
        if let Some(waiter) = st.waiters.remove(id) {
            st.schedule.record(DecisionOutcome::Denied, None);
            self.metrics.denied.inc();
            waiter.record(reason, "broker");
            let _ = waiter.reply.send(denied());
        }
        self.retire(st, id);
    }

    fn expire_waiter(&self, st: &mut State, id: &str) {
        if let Some(waiter) = st.waiters.remove(id) {
            st.schedule.record(DecisionOutcome::Expired, None);
            self.metrics.expired.inc();
            let _ = self.audit.write("secret_expire", serde_json::json!({"id": id}));
            waiter.record("expired", "broker");
            let _ = waiter.reply.send(denied());
        }
        self.retire(st, id);
    }

    /// Check the raw binding under the state lock before *any* display or
    /// rewrite. Masking an edited preview could make it match the original.
    fn checked_grant(&self, st: &mut State, id: &str) -> Result<Stored, Decision> {
        let Some(waiter) = st.waiters.get(id) else {
            // Already decided or orphaned. Never rewrite an unbound file.
            self.retire(st, id);
            return Err(Decision::NotFound);
        };
        if waiter.prompt.queued() {
            if waiter.expired(now_of(st)) {
                self.expire_waiter(st, id);
                return Err(Decision::Expired);
            }
            return Err(Decision::NotFound);
        }
        let mut grant = match self.read_grant(id) {
            Some(grant) if grant == waiter.original => grant,
            other => {
                self.fail_waiter(st, id, "binding_failed");
                return Err(if other.is_some_and(|g| g.status != "pending") {
                    Decision::AlreadyDecided
                } else {
                    Decision::Failed
                });
            }
        };
        if waiter.expired(now_of(st)) {
            grant.status = "expired".into();
            self.expire_waiter(st, id);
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

    fn sweep_locked(&self, st: &mut State, mut visit: impl FnMut(&Stored, Option<&Waiter>)) {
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
                visit(&grant, st.waiters.get(&id));
            }
        }
        if !st.cleanup.failed {
            st.cleanup.warned_at = None;
        }
    }

    fn expire_locked(&self, st: &mut State) {
        self.sweep_locked(st, |_, _| {});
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
    Expired,
    Deny(oneshot::Sender<CredentialRequestReply>),
    Canary {
        action: Canary,
        identity: String,
        secret: String,
        reply: oneshot::Sender<CredentialRequestReply>,
    },
    Release(Job),
    Parked(String),
}

enum Destination {
    Environment,
    Stdout {
        name: String,
        nonce: String,
        grant_id: String,
        audit: ReadAudit,
    },
}

impl Destination {
    fn authorize_release(&self) -> bool {
        match self {
            Self::Environment => true,
            Self::Stdout {
                grant_id, audit, ..
            } => audit
                .log
                .write_durable(
                    "secret_read_release_authorized",
                    serde_json::json!({
                        "request_id": audit.request_id,
                        "grant_id": grant_id,
                        "destination": "stdout",
                    }),
                )
                .is_ok(),
        }
    }
}

struct Job {
    deadline: Option<Instant>,
    destination: Destination,
    targets: Vec<Target>,
    origin: Option<RequestOrigin>,
    identity: String,
    reply: oneshot::Sender<CredentialRequestReply>,
}

/// Each secret is fetched once, even when it is set as two variables. The
/// result is keyed by variable.
async fn fetch_all(
    sources: &SecretSources,
    targets: &[Target],
    allowed: impl Fn() -> bool,
) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let mut fetched = HashMap::new();
    let mut out = Vec::with_capacity(targets.len());
    for Target { mapping, scope } in targets {
        let key = (scope.as_deref(), mapping.secret.as_str());
        let value = match fetched.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if !allowed() {
                    return Err("release refused".into());
                }
                let source = sources.resolve(scope.as_deref())?;
                entry.insert(source.fetch(&mapping.secret).await?)
            }
        };
        out.push((mapping.env.clone(), value.clone()));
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

fn to_view(grant: &Stored, now: u64, waiter: Option<&Waiter>) -> Option<GrantView> {
    if grant.status == "pending" && !waiter.is_some_and(|w| w.original == *grant) {
        return None;
    }
    let secs_left = grant.expires_unix.saturating_sub(now);
    Some(GrantView {
        step_up: waiter.is_some_and(|w| w.step_up.is_some()),
        quorum_votes: waiter
            .filter(|w| w.two_person)
            .map(|w| u8::from(w.first.is_some())),
        id: grant.id.clone(),
        identity: grant.identity.clone(),
        read: grant.read.clone(),
        bundle: grant.bundle.clone(),
        secrets: grant.secrets(),
        command_sha256: grant.command_sha256.clone(),
        command_line: grant.command_line.clone(),
        command_line_len: grant.command_line_len,
        status: grant.status.clone(),
        secs_left,
        by: grant.by.clone(),
    })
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
    mod passkeys;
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

    mod scheduling;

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
                    two_person: false,
                    step_up: false,
                    secret: (*secret).into(),
                    scope: None,
                    permission: *permission,
                    readable: *secret != "OTHER",
                    canary: None,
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
        world_with_quorum(false)
    }

    fn world_with_quorum(protect_foo: bool) -> World {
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
        a.grants[0].two_person = protect_foo;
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
            Arc::new(AuditFile::open(&dir).expect("audit")),
            None,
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

    fn read_query(hash: &str, name: &str, n: u8) -> CredentialQuery {
        let read = secret_protocol::ReadQuery {
            name: name.into(),
            nonce: format!("{n:032x}"),
            id_hash: hash.into(),
        };
        CredentialQuery::Id(secret_protocol::encode_read(&read).expect("read"))
    }

    #[test]
    fn protected_stdout_reads_require_two_distinct_votes_before_fetch() {
        use crate::broker::tests::{ask_query, fixture, fp};
        let w = world_with_quorum(true);
        let f = fixture();
        f.broker.set_secret_service(w.svc.clone());
        f.broker.set_identity_names(["identity-a".into()]);
        w.svc.set_release_gate(f.broker.release_gate());
        let rx = ask_query(&f.broker, fp(1), "identity-a", read_query(&w.hash_a, "FOO", 1), "read");
        let id = w.svc.list_pending().remove(0).id;
        assert_eq!(w.svc.approve(&id, "first@example.com"), Decision::Done);
        assert_eq!(w.svc.approve(&id, "first@example.com"), Decision::AlreadyDecided);
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert_eq!(w.svc.approve(&id, "second@example.com"), Decision::Done);
        assert!(rx.blocking_recv().expect("reply").approved);
    }

    #[test]
    fn stdout_approval_is_single_use_bound_to_the_operation_and_fails_closed() {
        use crate::broker::tests::{ask_query, fixture, fp};
        let w = world();
        let f = fixture();
        f.broker.set_secret_service(w.svc.clone());
        f.broker.set_identity_names(["identity-a".into()]);
        w.svc.set_release_gate(f.broker.release_gate());
        let request = |n, id: &str| {
            ask_query(
                &f.broker,
                fp(1),
                "identity-a",
                read_query(&w.hash_a, "BAR", n),
                id,
            )
        };
        let pending = || w.svc.list_pending().remove(0).id;

        let rx = request(1, "first");
        let id = pending();
        assert!(
            !request(1, "repeat-nonce")
                .blocking_recv()
                .expect("reply")
                .approved
        );
        assert!(!request(2, "first").blocking_recv().expect("reply").approved);
        assert_eq!(w.push.take().len(), 1);
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert_eq!(w.svc.approve(&id, "approver"), Decision::Done);
        assert!(rx.blocking_recv().expect("reply").approved);
        assert_ne!(w.svc.approve(&id, "approver"), Decision::Done);
        assert_eq!(w.source.calls.lock().expect("calls").as_slice(), ["BAR"]);

        for (n, name) in [(3, None), (4, Some("FOO".into()))] {
            let rx = request(n, &format!("tampered-{n}"));
            let id = pending();
            let mut grant = w.svc.read_grant(&id).expect("read grant");
            grant.read = name;
            w.svc.write_grant(&grant).expect("rewrite");
            assert!(w.svc.view(&id).is_none());
            assert!(w.svc.list_pending().is_empty());
            assert!(w.svc.read_grant(&id).is_none(), "edited grant retired on view");
            assert_eq!(w.svc.approve(&id, "approver"), Decision::NotFound);
            assert!(!rx.blocking_recv().expect("reply").approved);
        }
        let rx = request(5, "expired");
        let id = pending();
        w.svc.set_now(1_700_000_000 + EXPIRY_SECS);
        assert_eq!(w.svc.approve(&id, "approver"), Decision::Expired);
        assert!(!rx.blocking_recv().expect("reply").approved);

        w.push.take();
        f.broker.fail_next_audit();
        assert!(
            !request(6, "no-audit")
                .blocking_recv()
                .expect("reply")
                .approved
        );
        assert!(w.push.take().is_empty());
        let rx = request(7, "audit-down");
        let id = pending();
        f.broker.fail_next_audit();
        assert_eq!(w.svc.approve(&id, "approver"), Decision::Failed);
        assert!(!rx.blocking_recv().expect("reply").approved);
        assert_eq!(w.source.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn startup_refuses_unknown_scopes_and_missing_defaults() {
        let w = world();
        let _enter = w.rt.enter();
        let mut id = identity("a", &w.hash_a, &[("FOO", Permission::Always)]);
        let mut sources = SecretSources::default();
        sources.named.insert("build".into(), w.source.clone());
        let open = |id, sources| {
            SecretService::open_scoped(&w.dir, vec![id], sources, w.push.clone(), "", w.svc.audit.clone(), None)
                .err()
                .expect("invalid scope configuration")
        };
        assert!(open(id.clone(), sources).contains("default"));
        id.grants[0].scope = Some("unknown-canary".into());
        let err = open(
            id,
            SecretSources {
                default: Some(w.source.clone()),
                ..Default::default()
            },
        );
        assert!(err.contains("unknown") && !err.contains("canary"));
        assert!(w.source.calls.lock().expect("calls").is_empty());
    }

    #[test]
    fn only_the_authenticated_grant_selects_the_store() {
        let mut w = world();
        let _enter = w.rt.enter();
        let second = Arc::new(MapSource {
            values: HashMap::from([("FOO".into(), "second-foo".into())]),
            calls: StdMutex::new(Vec::new()),
        });
        let mut sources = SecretSources {
            default: Some(w.source.clone()),
            ..Default::default()
        };
        sources.named.insert("second".into(), second.clone());
        let a = identity("identity-a", &w.hash_a, &[("FOO", Permission::Always)]);
        let mut b = identity(
            "identity-b",
            &w.hash_b,
            &[("FOO", Permission::Always), ("BAR", Permission::Approval)],
        );
        for grant in &mut b.grants {
            grant.scope = Some("second".into());
        }
        b.bundles
            .push(bundle("both", &[("FOO", "FOO"), ("KEY", "BAR")]));
        w.svc = SecretService::open_scoped(&w.dir, vec![a, b], sources, w.push.clone(), "", w.svc.audit.clone(), None)
            .expect("mixed scopes");
        assert!(list(&w, "identity-b", &w.hash_b).approved);

        // Adding a scope to a valid client request must not select another source.
        let raw = serde_json::json!({
            "v": 1, "names": ["FOO"], "scope": "second", "cmd": CMD_A,
            "line": "tool", "nonce": "a0".repeat(16), "id_hash": w.hash_a,
        });
        let q = CredentialQuery::Id(format!(
            "{}{}",
            secret_protocol::PREFIX,
            hex::encode(raw.to_string())
        ));
        let (tx, rx) = oneshot::channel();
        w.svc.handle("identity-a", &q, tx);
        assert!(!rx.blocking_recv().expect("refusal").approved);
        assert!(w.source.calls.lock().expect("calls").is_empty());
        assert!(second.calls.lock().expect("calls").is_empty());

        for (name, hash, nonce, expected) in [
            ("identity-a", &w.hash_a, "a1", "value-foo"),
            ("identity-b", &w.hash_b, "a2", "second-foo"),
        ] {
            let (_, rx) = ask(&w, name, hash, &["FOO"], CMD_A, &nonce.repeat(16));
            assert_eq!(
                values(&rx.blocking_recv().expect("release"))["FOO"],
                expected
            );
        }
        // BAR exists only in the default. Neither a denial nor a failed
        // bundle may look there; no partial value can reach the caller.
        for (nonce, approve) in [("a3", false), ("a4", true)] {
            let q = release_query(
                &w.hash_b,
                Release::Bundle("both".into()),
                CMD_A,
                &nonce.repeat(16),
            );
            let (tx, rx) = oneshot::channel();
            let Submit::Pending(id) = w.svc.handle("identity-b", &q, tx) else {
                panic!("expected approval");
            };
            assert_eq!(*second.calls.lock().expect("calls"), ["FOO"]);
            assert_eq!(w.svc.settle(&id, "approver", approve, None), Decision::Done);
            let reply = rx.blocking_recv().expect("denial");
            assert!(!reply.approved && reply.credential.is_none());
        }
        assert_eq!(*w.source.calls.lock().expect("calls"), ["FOO"]);
        assert_eq!(*second.calls.lock().expect("calls"), ["FOO", "FOO", "BAR"]);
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
            .set_release_gate(Arc::new(|_, name: &str, release: &mut dyn FnMut()| {
                if name == "identity-a" {
                    return false;
                }
                release();
                true
            }));
        assert!(!list(&w, "identity-a", &w.hash_a).approved);
    }

    #[test]
    fn canaries_deny_whole_requests_once_after_identity_and_replay_checks() {
        let mut w = world();
        let mut id = w.svc.identities[0].clone();
        id.grants[0].canary = Some(Canary::Alert);
        id.grants[1].canary = Some(Canary::Kill);
        id.grants.push(crate::identities::IdentityGrant {
            secret: "OTHER".into(),
            scope: None,
            two_person: false,
            step_up: false,
            readable: false,
            permission: Permission::Always,
            canary: None,
        });
        let log = w.svc.audit.clone();
        let open = |activate| {
            let _enter = w.rt.enter();
            SecretService::open(
                &w.dir,
                vec![id.clone()],
                w.source.clone(),
                w.push.clone(),
                "",
                log.clone(),
                Some(Response::new(log.clone(), w.push.clone(), activate)),
            )
        };
        assert!(open(None).is_err());
        let pauses = Arc::new(StdMutex::new(0));
        let counter = pauses.clone();
        w.svc = open(Some(Arc::new(move || {
            *counter.lock().expect("counter") += 1;
            Err("private-switch-error".into())
        })))
        .expect("open");
        let listing = list(&w, "identity-a", &w.hash_a);
        assert!(listing.approved);
        assert!(!password(&listing).contains("canary"));
        let nonce = "12".repeat(16);
        let attempt = |name: &str| {
            let (submit, rx) = ask(&w, name, &w.hash_a, &["FOO"], CMD_A, &nonce);
            assert!(matches!(submit, Submit::Replied));
            assert!(!rx.blocking_recv().expect("denial").approved);
        };
        attempt("identity-b");
        assert!(w.push.take().is_empty());
        attempt("identity-a");
        attempt("identity-a");
        assert_eq!(w.push.take().len(), 1);
        let mapped = Release::Secrets(vec![
            Mapping::same("OTHER"),
            Mapping::same("UNKNOWN"),
            Mapping {
                env: "PRIVATE_ALIAS".into(),
                secret: "BAR".into(),
            },
            Mapping::same("FOO"),
        ]);
        for (i, request) in [mapped, Release::Bundle("deploy".into())]
            .into_iter()
            .enumerate()
        {
            let (submit, rx) = ask_release(&w, request, CMD_A, &format!("{i:032x}"));
            assert!(matches!(submit, Submit::Replied));
            let reply = rx.blocking_recv().expect("denial");
            assert!(!reply.approved && reply.credential.is_none() && reply.credential_id.is_none());
        }
        assert_eq!(*pauses.lock().expect("counter"), 2);
        assert!(w.svc.list_pending().is_empty());
        assert!(safe_file::list_names(&w.svc.grants).expect("grant files").is_empty());
        assert!(w.source.calls.lock().expect("calls").is_empty());
        let pushes = w.push.take();
        assert_eq!(pushes.len(), 2);
        assert!(pushes.iter().all(|p| p.priority == Priority::High
            && p.click.is_none()
            && p.body.contains("pause failed")));
        let audit = std::fs::read_to_string(w.dir.join("audit.log")).expect("audit");
        assert_eq!(
            audit
                .lines()
                .filter(|line| line.contains(r#""event":"canary""#))
                .count(),
            3
        );
        let shown = format!("{audit}{pushes:?}");
        for hidden in [
            "value-foo",
            "value-bar",
            "my-tool",
            "PRIVATE_ALIAS",
            "UNKNOWN",
            "private-switch-error",
            &w.hash_a,
            &nonce,
        ] {
            assert!(!shown.contains(hidden));
        }
        let (tx, rx) = oneshot::channel();
        w.svc.handle("identity-a", &read_query(&w.hash_a, "FOO", 42), tx);
        assert!(!rx.blocking_recv().expect("stdout denied").approved);
        assert_eq!(w.push.take().len(), 1);
        assert!(w.source.calls.lock().expect("no fetch").is_empty());
        // An environment alias alone is not an attempt on the decoy.
        let ordinary = Release::Secrets(vec![Mapping {
            env: "FOO".into(),
            secret: "OTHER".into(),
        }]);
        let (_, rx) = ask_release(&w, ordinary, CMD_A, &"34".repeat(16));
        assert_eq!(
            values(&rx.blocking_recv().expect("reply"))["FOO"],
            "value-other"
        );
        assert!(w.push.take().is_empty());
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
    fn protected_direct_mapped_and_mixed_requests_need_distinct_audited_votes() {
        for release in [
            Release::Secrets(vec![Mapping::same("FOO")]),
            Release::Secrets(vec![Mapping {
                secret: "FOO".into(),
                env: "RENAMED".into(),
            }]),
            Release::Bundle("deploy".into()),
        ] {
            let w = world_with_quorum(true);
            let expected = if matches!(release, Release::Bundle(_)) {
                2
            } else {
                1
            };
            let (submit, mut rx) = ask_release(&w, release, CMD_B, &"81".repeat(16));
            let Submit::Pending(id) = submit else {
                panic!()
            };
            assert_eq!(w.svc.approve(&id, "one"), Decision::Done);
            assert_eq!(w.svc.approve(&id, "ONE"), Decision::AlreadyDecided);
            assert_eq!(w.svc.approve(&id, "uid:0"), Decision::NotFound);
            assert!(matches!(
                rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            let view = w.svc.view(&id).expect("grant");
            assert_eq!(view.quorum_votes, Some(1));
            assert!(w.source.calls.lock().expect("calls").is_empty());
            let pushes = w.push.take();
            assert_eq!(pushes.len(), 1);
            assert_eq!(pushes[0].body, w.svc.page_url(&id));
            assert_eq!(w.svc.approve(&id, "two"), Decision::Done);
            assert!(rx.blocking_recv().expect("released").approved);
            assert_ne!(w.svc.approve(&id, "three"), Decision::Done);
            assert_eq!(w.source.calls.lock().expect("calls").len(), expected);
            let audit = std::fs::read_to_string(w.dir.join("audit.log")).expect("audit");
            let lines: Vec<_> = audit
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("audit line"))
                .filter(|line| line["event"] == "secret_vote")
                .collect();
            assert_eq!(lines.len(), 2);
            for (i, by) in ["one", "two"].iter().enumerate() {
                let row = &lines[i];
                assert_eq!(row["id"], id);
                assert_eq!(row["by"], *by);
                assert_eq!(row["count"], i + 1);
            }
            let shown = format!("{audit}{pushes:?}{view:?}");
            for value in [&w.hash_a, "value-foo", "value-bar"] {
                assert!(!shown.contains(value));
            }
        }
    }

    #[test]
    fn partial_secret_votes_do_not_survive_failure_expiry_tampering_or_restart() {
        for reason in ["deny", "expire", "edit", "audit", "restart"] {
            let w = world_with_quorum(true);
            let (submit, rx) = ask(
                &w,
                "identity-a",
                &w.hash_a,
                &["FOO"],
                CMD_A,
                &"82".repeat(16),
            );
            let Submit::Pending(id) = submit else {
                panic!()
            };
            assert_eq!(w.svc.approve(&id, "one"), Decision::Done);
            match reason {
                "deny" => assert_eq!(w.svc.deny(&id, "one"), Decision::Done),
                "expire" => w.svc.set_now(1_700_000_000 + EXPIRY_SECS),
                "audit" => w.svc.audit.fail_next_append(5),
                "edit" => {
                    let mut file = w.svc.read_grant(&id).expect("grant");
                    file.names[0] = "BAR".into();
                    w.svc.write_grant(&file).expect("edit");
                }
                "restart" => {
                    let _enter = w.rt.enter();
                    let ids = w.svc.identities.clone();
                    let audit = Arc::clone(&w.svc.audit);
                    drop(w.svc);
                    assert!(rx.blocking_recv().is_err());
                    let svc = SecretService::open(
                        &w.dir,
                        ids,
                        w.source.clone(),
                        w.push.clone(),
                        "",
                        audit,
                        None,
                    )
                    .expect("restart");
                    svc.set_now(1_700_000_001);
                    assert!(svc.list_pending().is_empty());
                    assert_ne!(svc.approve(&id, "two"), Decision::Done);
                    assert!(w.source.calls.lock().expect("calls").is_empty());
                    continue;
                }
                _ => unreachable!(),
            }
            assert_ne!(w.svc.approve(&id, "two"), Decision::Done);
            assert!(!rx.blocking_recv().expect("refused").approved);
            assert!(w.source.calls.lock().expect("calls").is_empty());
        }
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
        let audit = Arc::new(AuditFile::open(&dir).expect("audit"));
        let svc = SecretService::open(
            &dir,
            identities.clone(),
            Arc::clone(&source) as Arc<dyn SecretSource>,
            Arc::clone(&push) as Arc<dyn Notifier>,
            "https://aac.example.com",
            Arc::clone(&audit),
            None,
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
        let svc = SecretService::open(
            &dir,
            identities,
            source,
            push,
            "https://aac.example.com",
            audit,
            None,
        )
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
            .set_release_gate(Arc::new(move |_, name: &str, release: &mut dyn FnMut()| {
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
                w.svc.set_release_gate(Arc::new(move |_, name, send| {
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
            w.svc.audit.clone(),
            None,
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
        let audit = w.svc.audit.clone();
        drop(w.svc);
        {
            let _enter = w.rt.enter();
            w.svc = SecretService::open(&w.dir, identities, w.source.clone(), w.push.clone(), &origin, audit, None)?;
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
        f.broker.set_identity_names(["identity-a".into()]);
        let rx = crate::broker::tests::ask_query(
            &f.broker,
            crate::broker::tests::fp(1),
            "identity-a",
            query(&w.hash_a, &["BAR"], CMD_A, &"32".repeat(16)),
            "metrics-request",
        );
        let id = w.svc.list_pending().remove(0).id;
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

    #[derive(Default)]
    struct HeldFetch {
        started: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    impl SecretSource for HeldFetch {
        fn fetch<'a>(
            &'a self,
            _: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Zeroizing<String>, String>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.started.notify_one();
                self.resume.notified().await;
                Ok(Zeroizing::new("value-foo".into()))
            })
        }
    }

    #[test]
    fn revoking_a_renamed_fingerprint_stops_earlier_reads_and_environment_grants() {
        use crate::broker::tests::{EMAIL, ORIGIN, ask_query, fixture, fp};
        enum Stage {
            Approval,
            BeforeFetch,
            Fetching,
        }
        let w = world();
        w.rt.block_on(async {
            for stdout in [false, true] {
                for stage in [Stage::Approval, Stage::BeforeFetch, Stage::Fetching] {
                    let f = fixture();
                    let b = &f.broker;
                    let store = Arc::new(HeldFetch::default());
                    let svc = SecretService::open(
                        &temp_dir("rename-grants"),
                        w.svc.identities.clone(),
                        store.clone(),
                        w.push.clone(),
                        ORIGIN,
                        b.audit_log(),
                        None,
                    )
                    .expect("service");
                    b.set_secret_service(svc.clone());
                    b.set_identity_names(["identity-a".into(), "identity-b".into()]);
                    // Occupy every slot to hold a job after approval (or automatic
                    // authorization) but before it can reach the store.
                    let slots = matches!(stage, Stage::BeforeFetch).then(|| {
                        svc.slots.try_acquire_many(FETCH_SLOTS as u32).expect("slots")
                    });
                    let q = if stdout {
                        read_query(&w.hash_a, "FOO", 1)
                    } else {
                        let name = if slots.is_some() { "FOO" } else { "BAR" };
                        query(&w.hash_a, &[name], CMD_A, &"32".repeat(16))
                    };
                    let rx = ask_query(b, fp(1), "identity-a", q, "before-rename");
                    let approve = || {
                        let id = svc.list_pending().remove(0).id;
                        assert_eq!(svc.approve(&id, EMAIL), Decision::Done);
                    };
                    let timeout = std::time::Duration::from_secs(3);
                    if matches!(stage, Stage::Fetching) {
                        approve();
                        tokio::time::timeout(timeout, store.started.notified())
                            .await
                            .expect("fetch");
                    } else if stdout && slots.is_some() {
                        approve();
                    }
                    let q = query(&w.hash_b, &["OTHER"], CMD_B, &"81".repeat(16));
                    let rename = ask_query(b, fp(1), "identity-b", q, "prove-b");
                    assert!(!rename.await.expect("rename refused").approved);
                    let p = &b.overview().pairings[0];
                    assert_eq!(p.name, "identity-b");
                    let binding = crate::broker::pairing_binding(true, &p.fp_hex, Some(&p.name));
                    let csrf = b.issue_csrf(&binding, EMAIL);
                    assert_eq!(b.change_pairing(&fp(1), EMAIL, true, &csrf), Ok(true));
                    assert_eq!(b.overview().deny_psks[0].name, "identity-b");
                    match stage {
                        Stage::Approval => {
                            approve();
                            assert_eq!(svc.metrics.approved.get(), 0);
                        }
                        Stage::BeforeFetch => drop(slots),
                        Stage::Fetching => store.resume.notify_one(),
                    }
                    let reply = tokio::time::timeout(timeout, rx)
                        .await
                        .expect("no extra fetch")
                        .expect("reply");
                    assert!(!reply.approved && reply.credential.is_none());
                    assert_eq!(svc.metrics.released.get(), 0);
                    let audit = std::fs::read_to_string(f.dir.join(crate::audit::AUDIT_FILE))
                        .expect("audit");
                    assert!(!audit.contains("secret_read_release_authorized"));
                    assert!(!audit.contains(r#""event":"release""#));
                    for surface in [audit, format!("{:?}{:?}", w.push.take(), f.push.take())] {
                        for marker in ["value-foo", &w.hash_a, &w.hash_b] {
                            assert!(!surface.contains(marker));
                        }
                    }
                    store.resume.notify_one();
                    let q = query(&w.hash_a, &["FOO"], CMD_A, &"82".repeat(16));
                    let other = ask_query(b, fp(2), "identity-a", q, "other-a");
                    assert!(other.await.expect("unrelated fingerprint").approved);
                }
            }
        });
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

    #[test]
    fn a_missed_pause_retires_slow_secret_jobs_and_parked_bundles() {
        use crate::admin_api::SwitchAction;
        use crate::broker::tests::{ORIGIN, ask_query, fixture_with, fp};
        use crate::console::{Console, OpenOpts, TrustConfig};
        use std::sync::atomic::{AtomicBool, Ordering};

        let w = world();
        let _enter = w.rt.enter();
        let control = temp_dir("switch-control");
        let mut opts = OpenOpts::new(ORIGIN, "proxy");
        opts.control_directory = Some(control.clone());
        let console = Console::open(
            TrustConfig::parse(br#"{"vaults":[]}"#).expect("config"),
            &temp_dir("switch-console"),
            &temp_dir("switch-creds"),
            opts,
        )
        .expect("console");
        let mut settings = crate::config::Settings::new(ORIGIN);
        settings.control_directory = Some(control);
        let f = fixture_with(temp_dir("switch-broker"), settings);
        let b = &f.broker;
        let seen = Arc::new(AtomicBool::new(false));
        let go = Arc::new(AtomicBool::new(false));
        let slow = Arc::new(Slow {
            seen: seen.clone(),
            go: go.clone(),
        });
        let svc = SecretService::open(
            &temp_dir("switch-grants"),
            w.svc.identities.clone(),
            slow,
            w.push.clone(),
            ORIGIN,
            b.audit_log(),
            None,
        )
        .expect("service");
        b.set_secret_service(svc.clone());
        b.set_identity_names(["identity-a".into()]);
        let send = |bundle: &str, nonce: &str| {
            let query = release_query(
                &w.hash_a,
                Release::Bundle(bundle.into()),
                CMD_A,
                &nonce.repeat(16),
            );
            ask_query(b, fp(1), "identity-a", query, nonce)
        };
        let parked = send("deploy", "51");
        let pending = svc.list_pending().pop().expect("pending");
        let parked_read = ask_query(
            b,
            fp(1),
            "identity-a",
            read_query(&w.hash_a, "FOO", 5),
            "read-before-pause",
        );
        let slow = send("fast", "52");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !seen.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "fetch did not start");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        w.rt.block_on(console.kill_switch(SwitchAction::On, None, "operator"))
            .expect("pause");
        let denied = send("fast", "53").blocking_recv().expect("pause denial");
        assert!(!denied.approved && denied.credential.is_none());
        w.rt.block_on(console.kill_switch(SwitchAction::Off, None, "operator"))
            .expect("resume");
        assert!(!b.relay_current());
        assert!(b.new_session());
        go.store(true, Ordering::SeqCst);
        for rx in [parked, parked_read, slow] {
            let reply = rx.blocking_recv().expect("denied");
            assert!(!reply.approved && reply.credential.is_none());
        }
        assert_ne!(svc.approve(&pending.id, "operator"), Decision::Done);
        assert!(send("fast", "54").blocking_recv().expect("fresh").approved);
        let audit = std::fs::read_to_string(f.dir.join("audit.log")).expect("audit");
        assert!(audit.lines().any(|line| {
            line.contains("read-before-pause") && line.contains("cancelled")
        }));
        for surface in [
            audit,
            format!("{:?}", w.push.take()),
            format!("{:?}", f.push.take()),
        ] {
            assert!(!surface.contains("value-foo") && !surface.contains(&w.hash_a));
        }
    }

    /// The fetch is the pause between the first deny-list check and the send:
    /// a revoke that lands while the store answers must still stop the release.
    #[test]
    fn a_revoke_while_the_store_answers_blocks_the_release() {
        interrupt_fetch(false, Interruption::Revoke);
        interrupt_fetch(true, Interruption::Revoke);
    }

    #[test]
    fn a_read_is_refused_if_release_authorization_cannot_be_appended_or_synced() {
        interrupt_fetch(true, Interruption::AppendFailure);
        interrupt_fetch(true, Interruption::SyncFailure);
    }

    enum Interruption {
        Revoke,
        AppendFailure,
        SyncFailure,
    }

    fn interrupt_fetch(stdout: bool, interruption: Interruption) {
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
            w.svc.audit.clone(),
            None,
        )
        .expect("open");
        let f = crate::broker::tests::fixture();
        f.broker.set_secret_service(Arc::clone(&svc));
        f.broker.set_identity_names(["identity-a".into()]);
        let fp = crate::broker::tests::fp(1);
        let q = if stdout {
            read_query(&w.hash_a, "FOO", 1)
        } else {
            query(&w.hash_a, &["FOO"], CMD_A, &"51".repeat(16))
        };
        let mut rx = crate::broker::tests::ask_query(&f.broker, fp, "identity-a", q, "req-slow");
        let grant = stdout.then(|| svc.list_pending().remove(0).id);
        if let Some(id) = &grant {
            assert_eq!(svc.approve(id, "approver"), Decision::Done);
        }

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
        match interruption {
            Interruption::Revoke => assert!(f.broker.deny_list_add(&fp, "approver").expect("deny")),
            Interruption::AppendFailure => f.broker.fail_next_audit(),
            Interruption::SyncFailure => f.broker.fail_next_audit_sync(),
        }
        go.store(true, std::sync::atomic::Ordering::SeqCst);
        let reply = rx.blocking_recv().expect("a reply");
        assert!(!reply.approved);
        assert!(reply.credential.is_none() && reply.credential_id.is_none());
        assert_eq!(svc.metrics.released.get(), 0);
        assert_eq!(svc.metrics.refused.get(), 1);
        if let Some(id) = grant {
            assert_ne!(svc.approve(&id, "approver"), Decision::Done);
        }
        let log = std::fs::read_to_string(f.dir.join(crate::audit::AUDIT_FILE)).expect("audit");
        assert!(!log.contains("value-foo"));
        // A failed sync may still leave a complete line, unlike a revoke
        // (which must not attempt authorization) or our partial append.
        assert_eq!(
            log.contains("secret_read_release_authorized"),
            matches!(interruption, Interruption::SyncFailure)
        );
        if !matches!(interruption, Interruption::Revoke) {
            assert_eq!(f.broker.audit_health(), "audit writable: no\n");
        }
    }
}
