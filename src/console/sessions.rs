//! Agent sessions. The token is shown once and only its SHA-256 is stored.
//!
//! One session belongs to one vault and lists services from that vault. A
//! grant changes the permission for that session only. Ending a session is
//! final; moving the end time reopens a session that merely expired.

use rustix::fs::{FlockOperation, flock};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::config::{Permission, Service, TrustConfig};
use super::spend::{Budget, Shared};
use crate::secrets::valid_name;
use crate::util::{ct_eq, random_hex};

pub const SESSION_FILE: &str = "sessions.json";
const ROLLBACK: &str = "sessions.rollback";
const VERSION: u32 = 1;
const MAX_SESSIONS: usize = 200;
pub(super) const PER_MACHINE: usize = 16;
// Do not let unattended issuers take the last slots from interactive callers.
const INTERACTIVE_RESERVE: usize = 20;
pub(super) const MAX_HOURS: u64 = 2160;
const MAX_BYTES: u64 = 1024 * 1024;
const KEEP_CLOSED_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub service: String,
    pub tool: Option<String>,
    pub permission: Permission,
    /// Absent in session files written before grants were bound to policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) basis: Option<String>,
}

impl Grant {
    pub(super) fn bound_to(&self, service: &Service) -> bool {
        self.service == service.name && self.basis.as_ref() == Some(&service.basis)
    }

    pub(super) fn label(&self) -> String {
        match &self.tool {
            Some(tool) => format!("{}/{tool}", self.service),
            None => self.service.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub token_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    // Never redeemable as a bearer, even after a crash or restore. Older
    // readers reject the additional field rather than weakening the binding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) process_bound: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) spend: Option<Budget>,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_keys: Vec<String>,
    pub grants: Vec<Grant>,
    pub ends_unix: u64,
    /// Set when someone ends the session. An expired end time is not this.
    pub stopped: bool,
    pub closed_unix: Option<u64>,
    pub created_unix: u64,
}

impl Session {
    pub fn is_open(&self, now: u64) -> bool {
        !self.stopped && now < self.ends_unix
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionFile {
    version: u32,
    sessions: Vec<Session>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    shared_spend: Vec<Shared>,
}

impl Default for SessionFile {
    fn default() -> Self {
        Self {
            version: VERSION,
            sessions: Vec::new(),
            shared_spend: Vec::new(),
        }
    }
}

impl SessionFile {
    fn encode(&self) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|_| "sessions: cannot encode")?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_BYTES {
            return Err("sessions.json exceeds 1 MiB".into());
        }
        Ok(bytes)
    }

    pub(crate) fn snapshot(dir: &std::os::fd::OwnedFd) -> Result<Self, String> {
        // Export may run alongside the console. Never snapshot a provisional
        // grant, including after a crash but before startup recovery.
        let guard = rustix::fs::openat(
            dir,
            ".",
            rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "cannot open session directory")?;
        flock(&guard, FlockOperation::NonBlockingLockShared)
            .map_err(|_| "session update in progress")?;
        if !matches!(
            crate::safe_file::read_in_dir(dir, ROLLBACK, MAX_BYTES)?,
            crate::safe_file::ReadFile::Missing
        ) {
            return Err("session recovery required".into());
        }
        let file: Self = crate::state_backup::read(dir, SESSION_FILE, MAX_BYTES)?;
        file.validate_backup(None)?;
        Ok(file)
    }

    fn validate_backup(&self, config: Option<&TrustConfig>) -> Result<(), String> {
        if self.version != VERSION || self.sessions.len() > MAX_SESSIONS {
            return Err("unsupported sessions version or too many sessions".into());
        }
        if self
            .sessions
            .iter()
            .any(|s| s.stopped != s.closed_unix.is_some())
        {
            return Err("inconsistent session end state".into());
        }
        // Live validation diagnostics include row data. Do not echo backup input.
        Shared::validate(&self.shared_spend)?;
        validate_loaded(&self.sessions, config)
            .map_err(|_| "invalid sessions or incompatible trust configuration".into())
    }

    pub(crate) fn restore(
        self,
        dir: &std::os::fd::OwnedFd,
        config: &TrustConfig,
    ) -> Result<crate::state_backup::Plan, String> {
        use serde_json::json;
        self.validate_backup(Some(config))?;
        let mut current = Self::snapshot(dir)?;
        // An offline import, like startup, must not write over a rollback
        // whose removal was never durably recorded by the previous process.
        rustix::fs::fsync(dir).map_err(|_| "cannot sync session directory")?;
        let now = crate::util::unix_now();
        let previous = current.sessions.len();
        let open_before = current.sessions.iter().filter(|s| s.is_open(now)).count();
        for mut row in self.sessions {
            // Never change an existing session, even if the backup has more
            // grants, a later end time, or predates an explicit stop.
            if current.sessions.iter().any(|s| s.id == row.id) {
                continue;
            }
            // Absence is not proof of access: a revoked session may have
            // been purged since export, or this may be a fresh host.
            row.stopped = true;
            row.closed_unix = Some(now);
            current.sessions.push(row);
        }
        Shared::restore(&mut current.shared_spend, self.shared_spend);
        // Recheck the combined file: distinct ids can still share a token hash.
        current.validate_backup(Some(config))?;
        let mut plan = crate::state_backup::Plan::default();
        plan.summary = json!({
            "sessions": current.sessions.len(),
            "imported_ended": current.sessions.len() - previous,
            "open_before": open_before,
            "open_after": current.sessions.iter().filter(|s| s.is_open(now)).count(),
        });
        plan.stage_bytes(SESSION_FILE, current.encode()?);
        Ok(plan)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CleanupFailure {
    Unlink,
    Sync,
}

impl CleanupFailure {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Unlink => "rollback_unlink_failed",
            Self::Sync => "rollback_sync_failed",
        }
    }
}

pub struct SessionStore {
    path: PathBuf,
    sessions: Vec<Session>,
    pub(super) shared_spend: Vec<Shared>,
    // A failed sync can leave no visible marker. Keep writes disabled until
    // startup has recovered and synced the directory, even in that case.
    pub(super) cleanup_warning: Option<(String, CleanupFailure)>,
    #[cfg(test)]
    pub(super) before_retire: Option<Box<dyn FnOnce() -> Option<CleanupFailure> + Send>>,
}

/// A synced, private candidate. It is never an input to startup or export.
struct Staged(Option<PathBuf>);

impl Staged {
    fn publish(&mut self, live: &Path) -> std::io::Result<()> {
        fs::rename(self.0.as_ref().expect("unpublished candidate"), live)?;
        // The temporary name no longer belongs to this candidate.
        self.0 = None;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(tmp) = &self.0 {
            let _ = fs::remove_file(tmp);
        }
    }
}

/// The console lock excludes other writers. The directory lock also excludes
/// snapshots while sessions.json is provisional. A crash at any point before
/// retirement of the rollback file favors the previous restrictions.
pub(super) struct Remember {
    next: Vec<Session>,
    staged: Staged,
    dir: File,
    live: PathBuf,
    rollback: PathBuf,
    restore: bool,
}

impl Remember {
    /// Both renames are reversible until the caller has rechecked liveness.
    pub(super) fn install(&mut self) -> std::io::Result<()> {
        fs::rename(&self.live, &self.rollback)?;
        self.restore = true;
        self.dir.sync_all()?;
        self.staged.publish(&self.live)?;
        self.dir.sync_all()
    }

    /// The in-memory commit runs under the request lock, with no blocking
    /// operations between the last live check and the grant taking effect.
    pub(super) fn commit(&mut self, store: &mut SessionStore) {
        store.sessions = std::mem::take(&mut self.next);
        self.restore = false;
    }

    /// Post-commit cleanup only. Until retirement completes, a restart may
    /// lose the new grant but can never acquire an unapproved one.
    pub(super) fn retire(self, store: &mut SessionStore, id: &str) -> Result<(), CleanupFailure> {
        #[cfg(test)]
        let fault = store.before_retire.take().and_then(|hook| hook());
        let cleanup = || {
            #[cfg(test)]
            if fault == Some(CleanupFailure::Unlink) {
                return Err(CleanupFailure::Unlink);
            }
            fs::remove_file(&self.rollback).map_err(|_| CleanupFailure::Unlink)?;
            #[cfg(test)]
            if fault == Some(CleanupFailure::Sync) {
                return Err(CleanupFailure::Sync);
            }
            self.dir.sync_all().map_err(|_| CleanupFailure::Sync)
        };
        cleanup().inspect_err(|&failure| store.cleanup_warning = Some((id.to_owned(), failure)))
    }
}

impl Drop for Remember {
    fn drop(&mut self) {
        if self.restore
            && fs::rename(&self.rollback, &self.live)
                .and_then(|()| self.dir.sync_all())
                .is_err()
        {
            eprintln!("boopie: session rollback incomplete; restart to recover");
        }
    }
}

impl SessionStore {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(SESSION_FILE);
        // An interrupted publication must be undone *before* loading the
        // file. Refuse to start rather than guess at an unsafe journal.
        let rollback = dir.join(ROLLBACK);
        let directory = File::open(dir).map_err(|_| "cannot open session directory")?;
        match crate::safe_file::read_path(&rollback, MAX_BYTES)? {
            // A previous process may have unlinked the recovery file but
            // failed to sync that unlink. Establish a durable baseline first.
            crate::safe_file::ReadFile::Missing => directory
                .sync_all()
                .map_err(|_| "cannot sync session directory")?,
            crate::safe_file::ReadFile::Skip(_) => return Err("unsafe session rollback".into()),
            crate::safe_file::ReadFile::Bytes(_) => {
                flock(&directory, FlockOperation::NonBlockingLockExclusive)
                    .map_err(|_| "cannot lock session directory")?;
                fs::rename(rollback, &path)
                    .and_then(|()| directory.sync_all())
                    .map_err(|_| "cannot recover previous sessions")?;
            }
        }
        let _ = fs::remove_file(path.with_extension("tmp"));
        let file = match std::fs::read(&path) {
            Ok(bytes) => {
                if bytes.len() as u64 > MAX_BYTES {
                    return Err(format!("{SESSION_FILE}: larger than 1 MiB"));
                }
                let file: SessionFile = serde_json::from_slice(&bytes).map_err(|e| {
                    format!(
                        "{SESSION_FILE}: not the expected JSON shape (line {}, column {})",
                        e.line(),
                        e.column()
                    )
                })?;
                if file.version != VERSION {
                    return Err(format!(
                        "{SESSION_FILE}: version {} is not {VERSION}",
                        file.version
                    ));
                }
                validate_loaded(&file.sessions, None)?;
                Shared::validate(&file.shared_spend)?;
                file
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SessionFile::default(),
            Err(e) => return Err(format!("{SESSION_FILE}: cannot read ({})", e.kind())),
        };
        Ok(Self {
            path,
            sessions: file.sessions,
            shared_spend: file.shared_spend,
            cleanup_warning: None,
            #[cfg(test)]
            before_retire: None,
        })
    }

    /// Startup reports every limit. Reload reports only newly stale grants.
    pub fn reconcile(
        &mut self,
        config: &TrustConfig,
        previous: Option<&TrustConfig>,
    ) -> Result<Vec<(String, Pruned)>, String> {
        let mut next = self.sessions.clone();
        let mut changes = Vec::new();
        for session in &mut next {
            // No kernel peer survives a console restart. Never restore a PID.
            if previous.is_none() && session.process_bound && !session.stopped {
                stop(session, crate::util::unix_now())?;
            }
            let pruned = prune_to_config(session, config, previous);
            check_session_shape(session, config)?;
            if !pruned.is_empty() {
                changes.push((session.id.clone(), pruned));
            }
        }
        let mut shared = self.shared_spend.clone();
        Shared::reconcile(&mut shared, &mut next, config, previous.is_none())?;
        if next != self.sessions || shared != self.shared_spend {
            self.replace_spend(next, shared)?;
        }
        Ok(changes)
    }

    pub fn list(&self) -> &[Session] {
        &self.sessions
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }

    pub fn find_token(&self, token: &str) -> Option<&Session> {
        self.find_proxy(token, false)
    }

    pub(super) fn find_proxy(&self, token: &str, process_bound: bool) -> Option<&Session> {
        if token.len() != 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        let hash = hash_token(token);
        let mut found = None;
        for session in &self.sessions {
            if ct_eq(session.token_hash.as_bytes(), hash.as_bytes())
                && session.process_bound == process_bound
            {
                found = Some(session);
            }
        }
        found
    }

    fn stage(&self, sessions: &[Session]) -> Result<Staged, String> {
        // Never overwrite a previous recovery point or let it resurrect
        // state after a subsequent revocation.
        if self.cleanup_warning.is_some()
            || self
                .path
                .with_file_name(ROLLBACK)
                .try_exists()
                .unwrap_or(true)
        {
            return Err("session recovery required".into());
        }
        let bytes = SessionFile {
            version: VERSION,
            sessions: sessions.to_vec(),
            shared_spend: self.shared_spend.clone(),
        }
        .encode()?;
        let tmp = self.path.with_extension("tmp");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| "cannot stage sessions")?;
        let staged = Staged(Some(tmp));
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|_| "cannot sync sessions")?;
        Ok(staged)
    }

    fn save(&self) -> Result<(), String> {
        let mut staged = self.stage(&self.sessions)?;
        staged
            .publish(&self.path)
            .map_err(|e| format!("{SESSION_FILE}: cannot write ({})", e.kind()))
    }

    // Both scopes and any session stop share a single durable rename. On
    // failure no dispatch is authorized, or the prior hold remains in force.
    pub(super) fn replace_spend(
        &mut self,
        next: Vec<Session>,
        shared: Vec<Shared>,
    ) -> Result<(), String> {
        let parent = self.path.parent().ok_or("missing state directory")?;
        let dir = File::open(parent).map_err(|_| "cannot open session directory")?;
        let old = std::mem::replace(&mut self.shared_spend, shared);
        let result = self.stage(&next).and_then(|mut staged| {
            staged
                .publish(&self.path)
                .and_then(|()| dir.sync_all())
                .map_err(|_| String::from("cannot sync spend state"))
        });
        if result.is_err() {
            self.shared_spend = old;
        } else {
            self.sessions = next;
        }
        result
    }

    pub(super) fn prepare_remember(
        &self,
        config: &TrustConfig,
        id: &str,
        grant: Grant,
    ) -> Result<Remember, String> {
        let mut next = self.sessions.clone();
        let session = next
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or("unknown session")?;
        apply_grant(config, session, grant)?;
        check_session_shape(session, config)?;
        let dir = File::open(self.path.parent().ok_or("missing state directory")?)
            .map_err(|_| "cannot open session directory")?;
        flock(&dir, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "cannot lock session directory")?;
        Ok(Remember {
            staged: self.stage(&next)?,
            next,
            dir,
            live: self.path.clone(),
            rollback: self.path.with_file_name(ROLLBACK),
            restore: false,
        })
    }
}

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

fn validate_loaded(sessions: &[Session], config: Option<&TrustConfig>) -> Result<(), String> {
    let mut ids = std::collections::HashSet::new();
    let mut hashes = std::collections::HashSet::new();
    for session in sessions {
        if let Some(budget) = &session.spend {
            budget.validate()?;
        }
        if session.machine_id.as_ref().is_some_and(|id| !valid_id(id)) {
            return Err("invalid session machine id".into());
        }
        if !valid_id(&session.id) {
            return Err(format!(
                "{SESSION_FILE}: a session id is not 32 hex characters"
            ));
        }
        if !ids.insert(session.id.clone()) {
            return Err(format!(
                "{SESSION_FILE}: session {} is listed twice",
                session.id
            ));
        }
        if session.token_hash.len() != 64
            || !session
                .token_hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!(
                "{SESSION_FILE}: session {} has a bad token hash",
                session.id
            ));
        }
        if !hashes.insert(session.token_hash.clone()) {
            return Err(format!("{SESSION_FILE}: two sessions share a token hash"));
        }
        // Removed tools can leave valid restrictions behind. Keep their
        // original names usable by the revoke form and the operator CLI.
        if session
            .grants
            .iter()
            .any(|g| g.tool.as_deref().is_some_and(|name| !valid_name(name)))
        {
            return Err(format!(
                "{SESSION_FILE}: session {} has an invalid tool name",
                session.id
            ));
        }
        // Reject an inconsistent file before pruning obsolete targets.
        if session
            .grants
            .iter()
            .any(|g| !session.services.contains(&g.service))
        {
            return Err(format!(
                "{SESSION_FILE}: session {} grants an unlisted service",
                session.id
            ));
        }
        if let Some(config) = config {
            check_session_shape(session, config)?;
        }
    }
    Ok(())
}

pub fn check_session_shape(session: &Session, config: &TrustConfig) -> Result<(), String> {
    if session.label.is_empty() || session.started_by.is_empty() || session.ends_unix == 0 {
        return Err(format!(
            "{SESSION_FILE}: session {} is incomplete",
            session.id
        ));
    }
    let Some(vault) = config.vault(&session.vault) else {
        // A reload that drops a vault leaves its sessions with nothing in
        // them. Such a session loads; one that still lists something does not.
        if session.services.is_empty() && session.grants.is_empty() && session.ssh_keys.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "{SESSION_FILE}: session {} names unknown vault {}",
            session.id, session.vault
        ));
    };
    for name in &session.ssh_keys {
        if !vault.ssh_keys.iter().any(|k| k.name == *name) {
            return Err(format!(
                "{SESSION_FILE}: session {} lists unknown SSH key {name}",
                session.id
            ));
        }
    }
    for name in &session.services {
        if !vault.services.iter().any(|s| s.name == *name) {
            return Err(format!(
                "{SESSION_FILE}: session {} lists unknown service {name}",
                session.id
            ));
        }
    }
    for grant in &session.grants {
        if !session.services.iter().any(|s| s == &grant.service) {
            return Err(format!(
                "{SESSION_FILE}: session {} grants {} without listing it",
                session.id, grant.service
            ));
        }
        let Some(service) = vault.services.iter().find(|s| s.name == grant.service) else {
            return Err(format!(
                "{SESSION_FILE}: session {} grants unknown service {}",
                session.id, grant.service
            ));
        };
        if let Some(tool) = &grant.tool
            && grant.bound_to(service)
            && !service.tools.iter().any(|t| t.name == *tool)
        {
            return Err(format!(
                "{SESSION_FILE}: session {} grants unknown tool {tool}",
                session.id
            ));
        }
    }
    Ok(())
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Operations that change the session list. The store saves before it
/// publishes the new list, so a failed write leaves the previous list.
impl SessionStore {
    pub fn insert(&mut self, session: Session) -> Result<(), String> {
        let mut next = self.sessions.clone();
        if let Some(machine) = &session.machine_id {
            let now = session.created_unix;
            let own = |s: &&Session| s.machine_id.as_ref() == Some(machine);
            let count = next.iter().filter(own).count();
            if count >= PER_MACHINE || next.len() >= MAX_SESSIONS - INTERACTIVE_RESERVE {
                // Recycle only this machine's inactive rows. Never evict a
                // human session or another machine's history to admit a call.
                if next.iter().filter(own).filter(|s| s.is_open(now)).count() >= PER_MACHINE {
                    return Err("machine session limit reached".into());
                }
                let before = next.len();
                next.retain(|s| s.machine_id.as_ref() != Some(machine) || s.is_open(now));
                if next.len() == before {
                    return Err("machine session capacity exhausted".into());
                }
            }
        }
        if next.len() >= MAX_SESSIONS {
            return Err("200 sessions are already stored".into());
        }
        next.push(session);
        self.replace_all(next)
    }

    pub fn update<F>(&mut self, id: &str, change: F) -> Result<(), String>
    where
        F: FnOnce(&mut Session) -> Result<(), String>,
    {
        let Some(pos) = self.sessions.iter().position(|s| s.id == id) else {
            return Err("unknown session".into());
        };
        let mut next = self.sessions.clone();
        change(&mut next[pos])?;
        // Even a grant can implicitly add a service. Machine sessions may
        // only narrow their original scope, through any editing interface.
        let before = &self.sessions[pos];
        if before.machine_id.is_some()
            && (next[pos].ends_unix > before.ends_unix
                || next[pos]
                    .services
                    .iter()
                    .any(|s| !before.services.contains(s)))
        {
            return Err("cannot expand a machine session; request a new one".into());
        }
        let old = self.sessions.clone();
        self.sessions = next;
        if let Err(e) = self.save() {
            self.sessions = old;
            return Err(e);
        }
        Ok(())
    }

    /// Expired sessions can still be extended; end them too. Sync the directory
    /// before the switch can be cleared, even when retrying a previous save.
    pub(super) fn stop_all(&mut self, now: u64) -> Result<usize, String> {
        let mut next = self.sessions.clone();
        let mut count = 0;
        for session in next.iter_mut().filter(|s| !s.stopped) {
            stop(session, now)?;
            count += 1;
        }
        if count != 0 {
            self.replace_all(next)?;
        }
        let parent = self.path.parent().ok_or("missing state directory")?;
        rustix::fs::fsync(crate::safe_file::open_dir(parent)?)
            .map_err(|_| "cannot sync sessions")?;
        Ok(count)
    }

    /// Replace every session at once, as a config reload does. Saved first,
    /// so a failed write leaves the previous list.
    pub fn replace_all(&mut self, next: Vec<Session>) -> Result<(), String> {
        let old = std::mem::replace(&mut self.sessions, next);
        if let Err(e) = self.save() {
            self.sessions = old;
            return Err(e);
        }
        Ok(())
    }

    /// Drop sessions that have been closed for a week. Returns whether
    /// anything was removed.
    pub fn purge(&mut self, now: u64) -> Result<bool, String> {
        let before = self.sessions.len();
        let mut next = self.sessions.clone();
        next.retain(|s| {
            if s.is_open(now) {
                return true;
            }
            let closed = if s.stopped {
                s.closed_unix.unwrap_or(s.ends_unix)
            } else {
                s.ends_unix
            };
            now.saturating_sub(closed) < KEEP_CLOSED_SECS
        });
        if next.len() == before {
            return Ok(false);
        }
        let old = self.sessions.clone();
        self.sessions = next;
        if let Err(e) = self.save() {
            self.sessions = old;
            return Err(e);
        }
        Ok(true)
    }
}

pub fn new_session(
    config: &TrustConfig,
    label: &str,
    started_by: &str,
    vault: &str,
    services: &[String],
    hours: u64,
    now: u64,
) -> Result<(Session, String), String> {
    if config.vault(vault).is_none() {
        return Err(format!("unknown vault {vault}"));
    }
    if services.is_empty() {
        return Err("pick at least one service".into());
    }
    let mut names = Vec::new();
    for name in services {
        if !valid_name(name) || config.service(vault, name).is_none() {
            return Err(format!("{name} is not a service in vault {vault}"));
        }
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err("hours must be 1 to 2160".into());
    }
    let token = random_hex(32);
    let session = Session {
        id: random_hex(16),
        token_hash: hash_token(&token),
        machine_id: None,
        process_bound: false,
        spend: None,
        label: label.to_string(),
        started_by: started_by.to_string(),
        vault: vault.to_string(),
        services: names,
        ssh_keys: Vec::new(),
        grants: Vec::new(),
        ends_unix: now.saturating_add(hours.saturating_mul(3600)),
        stopped: false,
        closed_unix: None,
        created_unix: now,
    };
    Ok((session, token))
}

pub struct Picked {
    pub services: Vec<String>,
    pub ssh_keys: Vec<String>,
}

impl Picked {
    pub fn services(services: &[String]) -> Self {
        Self {
            services: services.to_vec(),
            ssh_keys: Vec::new(),
        }
    }
}

pub fn new_session_with_keys(
    config: &TrustConfig,
    label: &str,
    started_by: &str,
    vault: &str,
    picked: &Picked,
    hours: u64,
    now: u64,
) -> Result<(Session, String), String> {
    if config.vault(vault).is_none() {
        return Err(format!("unknown vault {vault}"));
    }
    if picked.services.is_empty() && picked.ssh_keys.is_empty() {
        return Err("pick at least one service or SSH key".into());
    }
    let mut names = Vec::new();
    for name in &picked.services {
        if !valid_name(name) || config.service(vault, name).is_none() {
            return Err(format!("{name} is not a service in vault {vault}"));
        }
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    let keys = check_ssh_keys(config, vault, &picked.ssh_keys)?;
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err("hours must be 1 to 2160".into());
    }
    let token = random_hex(32);
    let session = Session {
        id: random_hex(16),
        token_hash: hash_token(&token),
        machine_id: None,
        process_bound: false,
        spend: None,
        label: label.to_string(),
        started_by: started_by.to_string(),
        vault: vault.to_string(),
        services: names,
        ssh_keys: keys,
        grants: Vec::new(),
        ends_unix: now.saturating_add(hours.saturating_mul(3600)),
        stopped: false,
        closed_unix: None,
        created_unix: now,
    };
    Ok((session, token))
}

fn check_ssh_keys(config: &TrustConfig, vault: &str, keys: &[String]) -> Result<Vec<String>, String> {
    let Some(found) = config.vault(vault) else {
        return Err(format!("unknown vault {vault}"));
    };
    let mut names = Vec::new();
    for name in keys {
        if !found.ssh_keys.iter().any(|k| k.name == *name) {
            return Err(format!("{name} is not an SSH key in vault {vault}"));
        }
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    Ok(names)
}

pub fn set_ssh_keys(
    config: &TrustConfig,
    session: &mut Session,
    keys: &[String],
) -> Result<(), String> {
    if session.stopped {
        return Err("this session has ended".into());
    }
    session.ssh_keys = check_ssh_keys(config, &session.vault, keys)?;
    if session.services.is_empty() && session.ssh_keys.is_empty() {
        return Err("pick at least one service or SSH key".into());
    }
    Ok(())
}

/// Build the complete grant set before the session is visible or saved.
pub(super) fn from_template(
    config: &TrustConfig,
    vault: &str,
    template: &super::config::SessionTemplate,
    by: &str,
) -> Result<(Session, String), String> {
    let (mut session, token) = new_session(
        config,
        &template.name,
        by,
        vault,
        &template.services,
        template.hours,
        crate::util::unix_now(),
    )?;
    for grant in &template.grants {
        // Interactive grant edits can add services; a template must not.
        if !session.services.contains(&grant.service) {
            return Err("template grant outside selected services".into());
        }
        apply_grant(
            config,
            &mut session,
            Grant {
                service: grant.service.clone(),
                tool: grant.tool.clone(),
                permission: grant.permission,
                basis: None,
            },
        )?;
    }
    Ok((session, token))
}

pub fn apply_grant(
    config: &TrustConfig,
    session: &mut Session,
    mut grant: Grant,
) -> Result<(), String> {
    if session.stopped {
        return Err("this session has ended".into());
    }
    let Some(service) = config.service(&session.vault, &grant.service) else {
        return Err("that service is not in this session's vault".into());
    };
    if let Some(tool) = &grant.tool
        && !service.tools.iter().any(|t| t.name == *tool)
    {
        return Err("that tool is not on the service".into());
    }
    if !session.services.iter().any(|s| s == &grant.service) {
        session.services.push(grant.service.clone());
    }
    session
        .grants
        .retain(|g| !(g.service == grant.service && g.tool == grant.tool));
    grant.basis = Some(service.basis.clone());
    session.grants.push(grant);
    Ok(())
}

pub fn revoke_grant(
    session: &mut Session,
    service: &str,
    tool: Option<&str>,
) -> Result<(), String> {
    let before = session.grants.len();
    session
        .grants
        .retain(|g| !(g.service == service && g.tool.as_deref() == tool));
    if session.grants.len() == before {
        return Err("that grant is not on the session".into());
    }
    Ok(())
}

pub fn set_services(
    config: &TrustConfig,
    session: &mut Session,
    services: &[String],
) -> Result<(), String> {
    if session.stopped {
        return Err("this session has ended".into());
    }
    let mut names = Vec::new();
    for name in services {
        if config.service(&session.vault, name).is_none() {
            return Err(format!("{name} is not a service in this vault"));
        }
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    session.services = names;
    session
        .grants
        .retain(|g| session.services.iter().any(|s| s == &g.service));
    Ok(())
}

pub fn set_hours(session: &mut Session, hours: u64, now: u64) -> Result<(), String> {
    if session.stopped {
        return Err("this session has ended".into());
    }
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err("hours must be 1 to 2160".into());
    }
    session.ends_unix = now.saturating_add(hours.saturating_mul(3600));
    Ok(())
}

pub fn stop(session: &mut Session, now: u64) -> Result<(), String> {
    if session.stopped {
        return Err("this session has ended".into());
    }
    session.stopped = true;
    session.closed_unix = Some(now);
    Ok(())
}

/// Revocations and newly service-wide restrictions for one session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub services: Vec<String>,
    pub grants: Vec<Grant>,
    pub limited: Vec<Grant>,
}

impl Pruned {
    pub fn is_empty(&self) -> bool {
        self.services.is_empty() && self.grants.is_empty() && self.limited.is_empty()
    }
}

/// A changed service cannot inherit an old exception. Keep restrictions
/// with their original basis even if their tool moved or disappeared.
fn prune_to_config(
    session: &mut Session,
    config: &TrustConfig,
    previous: Option<&TrustConfig>,
) -> Pruned {
    let mut pruned = Pruned::default();
    let vault = config.vault(&session.vault);
    let (keep, gone): (Vec<String>, Vec<String>) = std::mem::take(&mut session.services)
        .into_iter()
        .partition(|name| vault.is_some_and(|v| v.services.iter().any(|s| s.name == *name)));
    session.services = keep;
    pruned.services = gone;
    session.ssh_keys.retain(|name| {
        vault.is_some_and(|v| v.ssh_keys.iter().any(|k| k.name == *name))
    });
    for grant in std::mem::take(&mut session.grants) {
        let Some(service) = config
            .service(&session.vault, &grant.service)
            .filter(|_| session.services.contains(&grant.service))
        else {
            pruned.grants.push(grant);
            continue;
        };
        if !grant.bound_to(service) {
            if grant.permission == Permission::Always {
                pruned.grants.push(grant);
                continue;
            }
            if previous.is_none_or(|old| {
                old.service(&session.vault, &grant.service)
                    .is_some_and(|s| grant.bound_to(s))
            }) {
                pruned.limited.push(grant.clone());
            }
        }
        session.grants.push(grant);
    }
    pruned
}
