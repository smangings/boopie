//! Machine keys authorize issuance, never proxy requests. The machine id, not
//! its reusable display name, is the durable link to the sessions it issued.
use std::os::fd::OwnedFd;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::{Console, OpError, Session, SessionStore, lock, sessions};
use crate::safe_file::{self, ReadFile};
use crate::secrets::valid_name;
use crate::session_client::RunScope;
use crate::util::{ct_eq, random_hex, unix_now};

const FILE: &str = "machines.json";
const LIMIT: u64 = 1024 * 1024;
const CAPACITY: usize = 200;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Machine {
    pub id: String,
    pub name: String,
    pub vault: String,
    pub services: Vec<String>,
    pub hours: u64,
    pub expires: u64,
    pub paused: bool,
    // Missing on older machines: absence of retained children doesn't mean
    // the key was never used. Do not invent a first use on upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    // All clones of this machine share one in-memory admission lifetime,
    // independent of child retention and of other keys with the same name.
    #[serde(skip, default = "dispatch_channel")]
    dispatches: watch::Sender<bool>,
    created: u64,
    key_hash: String,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Usage {
    Never,
    Issued { first: Option<u64>, last: u64 },
}

fn dispatch_channel() -> watch::Sender<bool> {
    watch::channel(false).0
}

impl Machine {
    fn covers(&self, session: &Session) -> bool {
        self.vault == session.vault
            && session
                .services
                .iter()
                .all(|name| self.services.contains(name))
            && session.created_unix >= self.created
            && session.ends_unix <= self.expires
            && session.ends_unix <= session.created_unix.saturating_add(self.hours * 3600)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    machines: Vec<Machine>,
}

pub(super) struct Machines {
    dir: OwnedFd,
    rows: Vec<Machine>,
}

impl Machines {
    fn find_key(&self, key: &str) -> Option<&Machine> {
        let hash = sessions::hash_token(key);
        let mut found = None;
        for m in &self.rows {
            if ct_eq(hash.as_bytes(), m.key_hash.as_bytes()) {
                found = Some(m);
            }
        }
        found
    }

    pub(super) fn authenticates(&self, key: &str) -> bool {
        let now = unix_now();
        self.find_key(key)
            .is_some_and(|m| !m.paused && m.created <= now && now < m.expires)
    }

    pub(super) fn subscribe(&self, id: &str) -> Option<watch::Receiver<bool>> {
        let machine = self.rows.iter().find(|m| m.id == id)?;
        Some(machine.dispatches.subscribe())
    }

    pub fn load(dir: OwnedFd, sessions: &SessionStore) -> Result<Self, String> {
        let invalid = "machines.json: invalid or unsafe machine state";
        let rows = match safe_file::read_in_dir(&dir, FILE, LIMIT)? {
            ReadFile::Missing => Vec::new(),
            ReadFile::Skip(_) => return Err(invalid.into()),
            ReadFile::Bytes(bytes) => {
                let state: State = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
                if state.version != 1 || state.machines.len() > CAPACITY {
                    return Err(invalid.into());
                }
                state.machines
            }
        };
        for (i, m) in rows.iter().enumerate() {
            if !sessions::valid_id(&m.id)
                || !valid_name(&m.name)
                || !valid_name(&m.vault)
                || m.services.is_empty()
                || !m.services.iter().all(|s| valid_name(s))
                || !(1..=2160).contains(&m.hours)
                || !(86400..=365 * 86400).contains(&m.expires.saturating_sub(m.created))
                || matches!(m.usage, Some(Usage::Issued { first, last })
                    if !(m.created..m.expires).contains(&last)
                        || first.is_some_and(|t| !(m.created..=last).contains(&t)))
                || !crate::session_client::valid_token(&m.key_hash)
                || rows[..i].iter().any(|other| {
                    other.id == m.id || other.key_hash == m.key_hash || other.name == m.name
                })
            {
                return Err(invalid.into());
            }
        }
        let now = unix_now();
        for s in sessions.list() {
            if let Some(id) = &s.machine_id
                && s.is_open(now)
                && !rows.iter().any(|m| m.id == *id && m.covers(s))
            {
                return Err("open session without a matching machine ceiling".into());
            }
        }
        Ok(Self { dir, rows })
    }

    /// Under the issuance lock, before the success audit or token release.
    /// Save the child first so a rejected insertion never counts as use. If
    /// the second write fails, also restore any rows recycled by insertion.
    pub(super) fn issue(
        &mut self,
        sessions: &mut SessionStore,
        session: Session,
    ) -> Result<(), OpError> {
        let mut rows = self.rows.clone();
        let machine = rows
            .iter_mut()
            .find(|m| Some(&m.id) == session.machine_id.as_ref())
            .ok_or_else(|| OpError::failed("unknown issuing machine"))?;
        let now = session.created_unix;
        let (first, last) = match machine.usage {
            Some(Usage::Never) => (Some(now), now),
            Some(Usage::Issued { first, last }) => (first, last.max(now)),
            None => (None, now),
        };
        machine.usage = Some(Usage::Issued { first, last });
        let previous = sessions.list().to_vec();
        sessions.insert(session).map_err(OpError::failed)?;
        if let Err(error) = self.save(rows) {
            sessions.replace_all(previous).map_err(|_| {
                OpError::failed("cannot restore sessions after machine update failure")
            })?;
            return Err(error);
        }
        Ok(())
    }

    fn save(&mut self, machines: Vec<Machine>) -> Result<(), OpError> {
        let state = State {
            version: 1,
            machines,
        };
        let bytes =
            serde_json::to_vec(&state).map_err(|_| OpError::failed("cannot encode machines"))?;
        if bytes.len() as u64 > LIMIT || state.machines.len() > CAPACITY {
            return Err(OpError::invalid("machine store full"));
        }
        safe_file::write_in_dir(&self.dir, FILE, &bytes).map_err(OpError::failed)?;
        self.rows = state.machines;
        Ok(())
    }
}

enum Request<'a> {
    File(&'a [String], u64),
    Run {
        scope: RunScope,
        process_bound: bool,
    },
}

impl Console {
    pub(super) fn machines(&self) -> Vec<Machine> {
        lock(&self.inner).machines.rows.clone()
    }

    pub(super) fn create_machine(
        &self,
        by: &str,
        name: &str,
        vault: String,
        services: Vec<String>,
        hours: u64,
        days: u64,
    ) -> Result<Zeroizing<String>, OpError> {
        let mut inner = lock(&self.inner);
        self.require_running(&inner)?;
        let now = unix_now();
        let mut rows = inner.machines.rows.clone();
        rows.retain(|m| m.expires > now);
        if !valid_name(name) || rows.iter().any(|m| m.name == name) {
            return Err(OpError::invalid("choose a unique machine name"));
        }
        if !(1..=365).contains(&days)
            || !(1..=2160).contains(&hours)
            || services.is_empty()
            || services
                .iter()
                .any(|s| inner.config.service(&vault, s).is_none())
        {
            return Err(OpError::invalid("invalid machine scope or lifetime"));
        }
        let key = Zeroizing::new(format!("bmk_{}", random_hex(32)));
        let row = Machine {
            id: random_hex(16),
            name: name.into(),
            vault,
            services,
            hours,
            created: now,
            expires: now + days * 86400,
            paused: false,
            usage: Some(Usage::Never),
            dispatches: dispatch_channel(),
            key_hash: sessions::hash_token(&key),
        };
        let fields = json!({
            "id": row.id, "by": by, "name": name, "vault": row.vault,
            "services": row.services, "hours": hours, "expires": row.expires,
        });
        self.audit
            .write("machine_authorized", fields.clone())
            .map_err(|_| OpError::failed("cannot audit machine creation"))?;
        rows.push(row);
        inner.machines.save(rows)?;
        self.audit("machine_create", fields);
        Ok(key)
    }

    pub(super) async fn change_machine(
        &self,
        by: &str,
        id: &str,
        action: &str,
    ) -> Result<(), OpError> {
        let Some(dispatches) = self.begin_machine_change(by, id, action)? else {
            return Ok(());
        };
        // Registration is closed. Never hold the console lock while waiting
        // for sends to complete or their futures to be cancelled.
        if tokio::time::timeout(super::kill_switch::DRAIN_TIMEOUT, dispatches.closed())
            .await
            .is_err()
        {
            self.audit("machine_revoke_incomplete", json!({"id":id,"by":by}));
            return Err(OpError::failed(
                "Machine key and sessions revoked. Drain incomplete: already registered calls may still be in flight.",
            ));
        }
        self.audit("machine_change", json!({"id":id,"action":action,"by":by}));
        Ok(())
    }

    fn begin_machine_change(
        &self,
        by: &str,
        id: &str,
        action: &str,
    ) -> Result<Option<watch::Sender<bool>>, OpError> {
        let mut inner = lock(&self.inner);
        let mut drain = None;
        let mut rows = inner.machines.rows.clone();
        let pos = rows
            .iter()
            .position(|m| m.id == id)
            .ok_or_else(|| OpError::invalid("unknown machine"))?;
        let now = unix_now();
        match action {
            "pause" if !rows[pos].paused && rows[pos].expires > now => rows[pos].paused = true,
            "resume" if rows[pos].paused && rows[pos].expires > now => {
                self.require_running(&inner)?;
                // Fail closed for access increases. Never prevent an operator
                // from pausing or revoking a key during an audit outage.
                self.audit
                    .write("machine_resume_authorized", json!({"id": id, "by": by}))
                    .map_err(|_| OpError::failed("cannot audit machine resume"))?;
                rows[pos].paused = false;
            }
            "revoke" => {
                // Forget all children before deleting the key, including
                // stopped rows that would otherwise occupy slots for a week.
                let mut sessions = inner.sessions.list().to_vec();
                let mut ended = Vec::new();
                sessions.retain(|s| {
                    if s.machine_id.as_deref() != Some(id) {
                        return true;
                    }
                    if !s.stopped {
                        ended.push(s.id.clone());
                    }
                    false
                });
                if sessions.len() != inner.sessions.list().len() {
                    inner
                        .sessions
                        .replace_all(sessions)
                        .map_err(OpError::failed)?;
                    inner.generation += 1;
                    self.cancel_pending(&mut inner, "machine_revoke", |p| {
                        ended.contains(&p.session_id)
                    });
                    let closed = inner
                        .windows
                        .close(|sid, _, _| ended.iter().any(|s| s == sid));
                    self.audit_closed(&closed, "window_revoke", by, "machine_revoke");
                    for sid in ended {
                        self.audit("session_end", json!({"id":sid,"by":by,"machine":id}));
                    }
                }
                drain = Some(rows.remove(pos).dispatches);
            }
            _ => return Err(OpError::invalid("invalid machine transition")),
        }
        inner.machines.save(rows)?;
        if let Some(dispatches) = &drain {
            dispatches.send_replace(true);
            self.audit("machine_revoke_started", json!({"id":id,"by":by}));
        } else {
            self.audit("machine_change", json!({"id":id,"action":action,"by":by}));
        }
        Ok(drain)
    }

    pub(super) fn machine_session(
        &self,
        key: &str,
        services: &[String],
        hours: u64,
    ) -> Result<Zeroizing<String>, OpError> {
        self.issue_machine(key, Request::File(services, hours))
            .map(|(_, token)| token)
    }

    pub(super) fn run_session(
        &self,
        key: &str,
        scope: RunScope,
    ) -> Result<Zeroizing<String>, OpError> {
        self.issue_machine(
            key,
            Request::Run {
                scope,
                process_bound: false,
            },
        )
        .map(|(_, token)| token)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn bound_session(
        &self,
        key: &str,
        scope: RunScope,
    ) -> Result<(String, Zeroizing<String>), OpError> {
        self.issue_machine(
            key,
            Request::Run {
                scope,
                process_bound: true,
            },
        )
    }

    fn issue_machine(
        &self,
        key: &str,
        request: Request<'_>,
    ) -> Result<(String, Zeroizing<String>), OpError> {
        let mut inner = lock(&self.inner);
        let found = inner.machines.find_key(key);
        let denied = || OpError::invalid("machine session refused");
        let Some(m) = found else {
            self.audit("machine_refused", json!({"reason":"unknown"}));
            return Err(denied());
        };
        let now = unix_now();
        let (services, hours, source) = match &request {
            Request::File(names, hours) => (*names, *hours, "machine"),
            Request::Run {
                scope,
                process_bound,
            } => {
                let names = match scope {
                    RunScope::Services(names) => names.as_slice(),
                    RunScope::VaultDefault => inner
                        .config
                        .vault(&m.vault)
                        .map_or(&[][..], |v| v.run_services.as_slice()),
                };
                (names, 1, if *process_bound { "process" } else { "run" })
            }
        };
        let reason = if now < m.created {
            Some("not yet valid")
        } else if m.expires <= now {
            Some("expired")
        } else if m.paused {
            Some("paused")
        } else if hours == 0
            || hours > m.hours
            || (matches!(request, Request::File(..)) && now + hours * 3600 > m.expires)
            || services.is_empty()
            || services.iter().any(|s| {
                !m.services.contains(s)
                    || inner
                        .config
                        .service(&m.vault, s)
                        .is_none_or(|svc| svc.spend.is_some_and(|meter| !meter.has_shared_cap()))
            })
        {
            Some("scope")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.audit("machine_refused", json!({"id":m.id,"reason":reason}));
            return Err(denied());
        }
        let (mut session, token) = sessions::new_session(
            &inner.config,
            &m.name,
            &format!("{source}:{}", m.id),
            &m.vault,
            services,
            hours,
            now,
        )
        .map_err(|_| denied())?;
        session.machine_id = Some(m.id.clone());
        session.process_bound = matches!(
            request,
            Request::Run {
                process_bound: true,
                ..
            }
        );
        session.ends_unix = session.ends_unix.min(m.expires);
        self.insert_session(&mut inner, session, token, None)
    }
}
