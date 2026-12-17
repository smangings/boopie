//! Agent sessions. The token is shown once and only its SHA-256 is stored.
//!
//! One session belongs to one vault and lists services from that vault. A
//! grant changes the permission for that session only. Ending a session is
//! final; moving the end time reopens a session that merely expired.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::config::{Permission, TrustConfig};
use crate::secrets::valid_name;
use crate::util::{ct_eq, random_hex};

pub const SESSION_FILE: &str = "sessions.json";
const VERSION: u32 = 1;
const MAX_SESSIONS: usize = 200;
const MAX_HOURS: u64 = 2160;
const MAX_BYTES: u64 = 1024 * 1024;
const KEEP_CLOSED_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub service: String,
    pub tool: Option<String>,
    pub permission: Permission,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub token_hash: String,
    pub label: String,
    pub started_by: String,
    pub vault: String,
    pub services: Vec<String>,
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
}

impl Default for SessionFile {
    fn default() -> Self {
        Self {
            version: VERSION,
            sessions: Vec::new(),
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
        validate_loaded(&self.sessions, config)
            .map_err(|_| "invalid sessions or incompatible trust configuration".into())
    }

    pub(crate) fn restore(
        self,
        dir: &std::os::fd::OwnedFd,
        config: &TrustConfig,
        open: bool,
    ) -> Result<crate::state_backup::Plan, String> {
        use serde_json::json;
        self.validate_backup(Some(config))?;
        let mut current = Self::snapshot(dir)?;
        let now = crate::util::unix_now();
        for mut row in self.sessions {
            // Never change an existing session, even if the backup has more
            // grants, a later end time, or predates an explicit stop.
            if current.sessions.iter().any(|s| s.id == row.id) {
                continue;
            }
            if open && row.is_open(now) {
                if row.ends_unix > now.saturating_add(MAX_HOURS * 3600) {
                    return Err("restored session exceeds maximum lifetime".into());
                }
            } else if !row.stopped {
                stop(&mut row, now)?;
            }
            current.sessions.push(row);
        }
        // Recheck the combined file: distinct ids can still share a token hash.
        current.validate_backup(Some(config))?;
        let active: Vec<_> = current
            .sessions
            .iter()
            .filter(|s| s.is_open(now))
            .map(|s| {
                json!({
                    "id": s.id, "label": s.label, "started_by": s.started_by,
                    "vault": s.vault, "ends_unix": s.ends_unix,
                })
            })
            .collect();
        let mut plan = crate::state_backup::Plan::default();
        plan.summary = json!({"sessions": current.sessions.len(), "open": active.len()});
        plan.open_sessions = serde_json::Value::Array(active);
        plan.stage_bytes(SESSION_FILE, current.encode()?);
        Ok(plan)
    }
}

pub struct SessionStore {
    path: PathBuf,
    sessions: Vec<Session>,
}

impl SessionStore {
    pub fn load(dir: &Path, config: &TrustConfig) -> Result<Self, String> {
        let path = dir.join(SESSION_FILE);
        let sessions = match std::fs::read(&path) {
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
                validate_loaded(&file.sessions, Some(config))?;
                file.sessions
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("{SESSION_FILE}: cannot read ({})", e.kind())),
        };
        Ok(Self { path, sessions })
    }

    pub fn list(&self) -> &[Session] {
        &self.sessions
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }

    pub fn find_token(&self, token: &str) -> Option<&Session> {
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
            if ct_eq(session.token_hash.as_bytes(), hash.as_bytes()) {
                found = Some(session);
            }
        }
        found
    }

    fn save(&self) -> Result<(), String> {
        let file = SessionFile {
            version: VERSION,
            sessions: self.sessions.clone(),
        };
        let bytes = file.encode()?;
        let tmp = self.path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)
        };
        write().map_err(|e| format!("{SESSION_FILE}: cannot write ({})", e.kind()))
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
        if let Some(config) = config {
            check_session_shape(session, config)?;
        }
    }
    Ok(())
}

pub fn check_session_shape(session: &Session, config: &TrustConfig) -> Result<(), String> {
    let Some(vault) = config.vault(&session.vault) else {
        return Err(format!(
            "{SESSION_FILE}: session {} names unknown vault {}",
            session.id, session.vault
        ));
    };
    if session.label.is_empty() || session.started_by.is_empty() || session.ends_unix == 0 {
        return Err(format!(
            "{SESSION_FILE}: session {} is incomplete",
            session.id
        ));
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
        if self.sessions.len() >= MAX_SESSIONS {
            return Err("200 sessions are already stored; end one first".into());
        }
        let mut next = self.sessions.clone();
        next.push(session);
        self.sessions = next;
        if let Err(e) = self.save() {
            self.sessions.pop();
            return Err(e);
        }
        Ok(())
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
        let old = self.sessions.clone();
        self.sessions = next;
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
        label: label.to_string(),
        started_by: started_by.to_string(),
        vault: vault.to_string(),
        services: names,
        grants: Vec::new(),
        ends_unix: now.saturating_add(hours.saturating_mul(3600)),
        stopped: false,
        closed_unix: None,
        created_unix: now,
    };
    Ok((session, token))
}

pub fn apply_grant(
    config: &TrustConfig,
    session: &mut Session,
    grant: Grant,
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
