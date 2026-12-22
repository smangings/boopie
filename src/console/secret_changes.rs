//! Write authority is independent of proxy vaults, read grants and windows.
//! One transaction per console, no queue. Only metadata and a one-use sender
//! are shared with the decision page. The submitting future owns the value.
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::{Instant, timeout, timeout_at};

use super::config::Approvers;
use super::{Console, Inner, OpError, Priority, Push, lock, random_hex};
use crate::admin_api::{SecretAction, SecretChange};
use crate::safe_file::{self, ReadFile};
use crate::secret_writer::{Sdk, SecretWriter};

mod ages;
#[cfg(test)]
mod tests;

const STORE_TIMEOUT: Duration = Duration::from_secs(20);
const UNCONFIRMED: &str = "Secret change unconfirmed. Check the store before retrying.";
const REFUSED: &str = "Secret change refused.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    python: PathBuf,
    organization: String,
    scopes: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    scope: String,
    names: Vec<String>,
    #[serde(default)]
    operators: Approvers,
    #[serde(default)]
    uids: Vec<u32>,
    #[serde(default)]
    approvers: Approvers,
    #[serde(default, deserialize_with = "ages::limits")]
    max_age_days: BTreeMap<String, u16>,
}

impl Rule {
    fn permits(&self, actor: &str) -> bool {
        if let Some(uid) = actor.strip_prefix("uid:") {
            return uid.parse().is_ok_and(|uid| self.uids.contains(&uid));
        }
        self.operators.restricted() && self.operators.allows(actor, true)
    }

    fn can_vote(&self, actor: &str, voter: &str) -> bool {
        self.approvers.restricted()
            && self.approvers.allows(voter, true)
            && !actor.eq_ignore_ascii_case(voter)
    }
}

pub(super) struct Writes {
    scopes: BTreeMap<String, (Rule, Box<dyn SecretWriter>)>,
    slot: Arc<Semaphore>,
    ages: Mutex<ages::Ages>,
}

impl Writes {
    pub(super) fn load(dir: Option<&Path>, creds: &Path, state: &Path) -> Result<Self, String> {
        let mut writes = Self {
            scopes: BTreeMap::new(),
            slot: Arc::new(Semaphore::new(1)),
            ages: Mutex::new(ages::Ages::new(state)),
        };
        let Some(dir) = dir else {
            return Ok(writes);
        };
        let fd = safe_file::open_dir(dir)?;
        safe_file::require_private_dir(&fd)?;
        if dir.canonicalize().ok() == creds.canonicalize().ok() || dir == state {
            return Err("use a separate private directory for the secret writer".into());
        }
        let ReadFile::Bytes(bytes) = safe_file::read_in_dir(&fd, "writer.json", 65536)? else {
            return Err("cannot read private writer.json".into());
        };
        let settings: Settings =
            serde_json::from_slice(&bytes).map_err(|_| "invalid writer.json")?;
        let (sdk, mut projects) = Sdk::load(dir, settings.python, settings.organization)?;
        let mut seen = HashSet::new();
        for rule in settings.scopes {
            let mut names = HashSet::new();
            if rule.names.is_empty()
                || rule
                    .names
                    .iter()
                    .any(|name| !crate::identities::valid_env_name(name) || !names.insert(name))
            {
                return Err("writer scopes need a nonempty list of distinct valid names".into());
            }
            if rule.max_age_days.keys().any(|name| !names.contains(name)) {
                return Err("writer age limits must refer to allowed names".into());
            }
            let project = projects
                .remove(&rule.scope)
                .ok_or("unknown or duplicate writer scope")?;
            if !seen.insert(project.to_ascii_lowercase())
                || (!rule.operators.restricted() && rule.uids.is_empty())
            {
                return Err("writer scopes need distinct projects and explicit operators".into());
            }
            writes
                .scopes
                .insert(rule.scope.clone(), (rule, sdk.bind(project)));
        }
        if writes.scopes.is_empty() {
            return Err("no secret writer scopes".into());
        }
        writes.load_ages();
        Ok(writes)
    }
}

#[derive(Clone)]
pub(super) struct Summary {
    pub id: String,
    pub scope: String,
    pub name: String,
    pub action: SecretAction,
    pub actor: String,
}

impl Summary {
    fn fields(&self) -> Value {
        json!({"id":self.id,"scope":self.scope,"name":self.name,"action":self.action,"by":self.actor})
    }
}

pub(super) struct PendingChange {
    summary: Summary,
    deadline: Instant,
    decision: oneshot::Sender<bool>,
}

impl Inner {
    pub(super) fn invalidate_secret_changes(&mut self) {
        self.secret_epoch += 1;
        self.secret_vote = None;
    }
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Cancelled,
    Denied,
    Expired,
    Refused,
    Applied,
    Uncertain,
}

/// Own the slot and the terminal audit record together. No secret material.
/// Once a request is durable, dropping its future must close it even between
/// the vote and dispatch. After dispatch only the commit task owns this guard.
struct ChangeGuard {
    console: Arc<Console>,
    summary: Summary,
    _slot: OwnedSemaphorePermit,
    on_drop: Option<Outcome>,
}

impl ChangeGuard {
    fn finish(&mut self, outcome: Outcome) -> Result<(), OpError> {
        // Disarm before the append: even a failed sync can leave a complete line.
        self.on_drop = None;
        let mut fields = if matches!(outcome, Outcome::Applied | Outcome::Uncertain) {
            self.summary.fields()
        } else {
            let mut inner = lock(&self.console.inner);
            if inner
                .secret_vote
                .as_ref()
                .is_some_and(|v| v.summary.id == self.summary.id)
            {
                inner.secret_vote = None;
            }
            json!({"id": self.summary.id})
        };
        fields["outcome"] = json!(outcome);
        self.console
            .audit
            .write_durable("secret_change_outcome", fields)
            .map_err(|_| OpError::failed(UNCONFIRMED))
    }

    fn check_write(&self, inner: &Inner, epoch: u64) -> Result<(), OpError> {
        let s = &self.summary;
        if self.console.require_running(inner).is_err()
            || inner.secret_epoch != epoch
            || !self.console.writes.scopes[&s.scope].0.permits(&s.actor)
        {
            // An armed guard already owes a correlated cancellation instead.
            if self.on_drop.is_none() {
                self.console
                    .audit_secret_refusal(&s.actor, Some(s.action), "invalidated");
            }
            return Err(OpError::invalid(REFUSED));
        }
        Ok(())
    }

    fn authorize_dispatch(
        &mut self,
        epoch: u64,
        deadline: Instant,
    ) -> Result<tokio::sync::watch::Receiver<()>, OpError> {
        let inner = lock(&self.console.inner);
        self.check_write(&inner, epoch)?;
        self.console
            .audit
            .write_durable("secret_change_intent", self.summary.fields())
            .map_err(|_| OpError::failed("Cannot audit secret change."))?;
        self.on_drop = Some(Outcome::Cancelled);
        if Instant::now() >= deadline || self.console.require_running(&inner).is_err() {
            return Err(OpError::invalid(REFUSED));
        }
        self.on_drop = Some(Outcome::Uncertain);
        Ok(inner.dispatches.subscribe())
    }
}

impl Drop for ChangeGuard {
    fn drop(&mut self) {
        if let Some(outcome) = self.on_drop {
            let _ = self.finish(outcome);
        }
    }
}

impl Console {
    /// Rejected targets and parser diagnostics may contain pasted secrets.
    /// Accept only the authenticated principal and bounded, typed metadata.
    pub(super) fn audit_secret_refusal(
        &self,
        actor: &str,
        action: Option<SecretAction>,
        reason: &'static str,
    ) {
        self.audit(
            "secret_change_refused",
            json!({
                "id": random_hex(16), "by": actor, "action": action, "reason": reason,
            }),
        );
    }

    pub(super) fn secret_vote_for(&self, email: &str) -> Option<Summary> {
        let inner = lock(&self.inner);
        let pending = inner.secret_vote.as_ref()?;
        let s = &pending.summary;
        let (rule, _) = self.writes.scopes.get(&s.scope)?;
        (Instant::now() < pending.deadline && rule.can_vote(&s.actor, email)).then(|| s.clone())
    }

    pub(super) fn decide_secret(
        &self,
        id: &str,
        voter: &str,
        approve: bool,
    ) -> Result<(), OpError> {
        let mut inner = lock(&self.inner);
        let pending = inner
            .secret_vote
            .as_ref()
            .ok_or_else(|| OpError::invalid(REFUSED))?;
        let s = &pending.summary;
        let (rule, _) = &self.writes.scopes[&s.scope];
        if s.id != id || !rule.can_vote(&s.actor, voter) || Instant::now() >= pending.deadline {
            return Err(OpError::invalid(REFUSED));
        }
        let pending = inner.secret_vote.take().expect("verified under lock");
        self.audit
            .write_durable(
                "secret_change_decision",
                json!({"id":id,"by":voter,"approved":approve}),
            )
            .map_err(|_| OpError::failed("Cannot audit decision."))?;
        pending
            .decision
            .send(approve)
            .map_err(|_| OpError::invalid(REFUSED))
    }

    async fn await_secret_vote(
        &self,
        guard: &mut ChangeGuard,
        epoch: u64,
        deadline: Instant,
    ) -> Result<(), OpError> {
        let summary = &guard.summary;
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = lock(&self.inner);
            guard.check_write(&inner, epoch)?;
            self.audit
                .write_durable("secret_change_requested", summary.fields())
                .map_err(|_| OpError::failed("Cannot audit request."))?;
            guard.on_drop = Some(Outcome::Cancelled);
            inner.secret_vote = Some(PendingChange {
                summary: summary.clone(),
                deadline,
                decision: tx,
            });
        }
        if let Some(notifier) = &self.notifier {
            notifier.send(Push {
                title: "boopie: secret change".into(),
                body: "Review the pending change on the console.".into(),
                click: Some(format!("{}/", self.origin)),
                priority: Priority::High,
            });
        }
        let outcome = match timeout_at(deadline, rx).await {
            Ok(Ok(true)) => return Ok(()),
            Ok(Ok(false)) => Outcome::Denied,
            Ok(Err(_)) => Outcome::Cancelled,
            Err(_) => Outcome::Expired,
        };
        guard.finish(outcome)?;
        Err(OpError::invalid(REFUSED))
    }

    pub(super) async fn change_secret(
        self: &Arc<Self>,
        change: SecretChange,
        actor: &str,
    ) -> Result<(), OpError> {
        let refuse = |reason| {
            self.audit_secret_refusal(actor, Some(change.action), reason);
            OpError::invalid(REFUSED)
        };
        let scope = change.scope.as_deref().unwrap_or_default();
        let Some((rule, writer)) = self.writes.scopes.get(scope) else {
            return Err(refuse("unknown_scope"));
        };
        if !rule.permits(actor) {
            return Err(refuse("unauthorized"));
        }
        if !crate::identities::valid_env_name(&change.name)
            || change.scope.as_deref() == Some("")
            || match change.action {
                SecretAction::Delete => !change.value.is_empty(),
                _ => !crate::bws::acceptable(&change.value),
            }
        {
            return Err(refuse("invalid_payload"));
        }
        if !rule.names.contains(&change.name) {
            return Err(refuse("unauthorized"));
        }
        let slot = self
            .writes
            .slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| refuse("busy"))?;
        let summary = Summary {
            id: random_hex(16),
            scope: scope.into(),
            name: change.name,
            action: change.action,
            actor: actor.into(),
        };
        let epoch = {
            let inner = lock(&self.inner);
            self.require_running(&inner)
                .map_err(|_| refuse("unavailable"))?;
            inner.secret_epoch
        };
        let Ok(Ok(mut prepared)) =
            timeout(STORE_TIMEOUT, writer.prepare(summary.action, &summary.name)).await
        else {
            return Err(refuse("store_target"));
        };
        let mut guard = ChangeGuard {
            console: self.clone(),
            summary,
            _slot: slot,
            on_drop: None,
        };
        let deadline = Instant::now() + self.approval_wait;
        if rule.approvers.restricted() {
            self.await_secret_vote(&mut guard, epoch, deadline).await?;
        }
        if !matches!(timeout(STORE_TIMEOUT, prepared.recheck()).await, Ok(Ok(()))) {
            if guard.on_drop.is_some() {
                guard.finish(Outcome::Refused)?;
                return Err(OpError::invalid(REFUSED));
            }
            return Err(refuse("recheck"));
        }
        // Once dispatched, keep the slot and the pause drain permit through
        // the outcome record, even if the submitting client disconnects.
        tokio::spawn(async move {
            let _dispatch = guard.authorize_dispatch(epoch, deadline)?;
            let success = matches!(
                timeout(STORE_TIMEOUT, prepared.commit(&change.value)).await,
                Ok(Ok(()))
            );
            if !success {
                guard.finish(Outcome::Uncertain)?;
                return Err(OpError::failed(UNCONFIRMED));
            }
            // The store confirmed the change. Keep the audit result independent
            // of age persistence, and hold the slot until both have finished.
            let outcome = guard.finish(Outcome::Applied);
            guard.console.record_secret_change(&guard.summary);
            outcome
        })
        .await
        .map_err(|_| OpError::failed(UNCONFIRMED))?
    }
}
