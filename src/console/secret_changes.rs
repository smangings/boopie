//! Write authority is independent of proxy vaults, read grants and windows.
//! One transaction per console, no queue. Only metadata and a one-use sender
//! are shared with the decision page. The submitting future owns the value.
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Instant, timeout, timeout_at};

use super::config::Approvers;
use super::{Console, Inner, OpError, Priority, Push, lock, random_hex};
use crate::admin_api::{SecretAction, SecretChange};
use crate::gate::voter_key;
use crate::safe_file::{self, ReadFile};
use crate::secret_writer::{Sdk, SecretWriter};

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
    #[serde(default)]
    operators: Approvers,
    #[serde(default)]
    uids: Vec<u32>,
    #[serde(default)]
    approvers: Approvers,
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
}

impl Writes {
    pub(super) fn load(dir: Option<&Path>, creds: &Path, state: &Path) -> Result<Self, String> {
        let mut writes = Self {
            scopes: BTreeMap::new(),
            slot: Arc::new(Semaphore::new(1)),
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

struct Waiter<'a>(&'a Console);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        // Still holding the sole writer slot, even on HTTP cancellation.
        lock(&self.0.inner).secret_vote = None;
    }
}

impl Console {
    pub(super) fn writable_scopes(&self, email: &str) -> impl Iterator<Item = &str> {
        let key = voter_key(email);
        self.writes.scopes.values().filter_map(move |(rule, _)| {
            key.as_ref()
                .is_some_and(|k| rule.permits(k))
                .then_some(rule.scope.as_str())
        })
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
        summary: &Summary,
        epoch: u64,
        deadline: Instant,
    ) -> Result<(), OpError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = lock(&self.inner);
            self.check_write(&inner, epoch, summary)?;
            self.audit
                .write_durable("secret_change_requested", summary.fields())
                .map_err(|_| OpError::failed("Cannot audit request."))?;
            inner.secret_vote = Some(PendingChange {
                summary: summary.clone(),
                deadline,
                decision: tx,
            });
        }
        let _waiter = Waiter(self);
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
            Ok(Ok(false)) => "denied",
            Ok(Err(_)) => "cancelled",
            Err(_) => "expired",
        };
        self.audit(
            "secret_change_outcome",
            json!({"id":summary.id,"outcome":outcome}),
        );
        Err(OpError::invalid(REFUSED))
    }

    fn check_write(&self, inner: &Inner, epoch: u64, s: &Summary) -> Result<(), OpError> {
        self.require_running(inner)?;
        if inner.secret_epoch != epoch || !self.writes.scopes[&s.scope].0.permits(&s.actor) {
            return Err(OpError::invalid(REFUSED));
        }
        Ok(())
    }

    pub(super) async fn change_secret(
        self: &Arc<Self>,
        change: SecretChange,
        actor: &str,
    ) -> Result<(), OpError> {
        let scope = change.scope.as_deref().unwrap_or_default();
        let Some((rule, writer)) = self.writes.scopes.get(scope) else {
            return Err(OpError::invalid(REFUSED));
        };
        if !rule.permits(actor)
            || !crate::identities::valid_env_name(&change.name)
            || change.scope.as_deref() == Some("")
            || match change.action {
                SecretAction::Delete => !change.value.is_empty(),
                _ => !crate::bws::acceptable(&change.value),
            }
        {
            return Err(OpError::invalid(REFUSED));
        }
        let slot = self
            .writes
            .slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| OpError::invalid("Another secret change is in progress."))?;
        let summary = Summary {
            id: random_hex(16),
            scope: scope.into(),
            name: change.name,
            action: change.action,
            actor: actor.into(),
        };
        let epoch = {
            let inner = lock(&self.inner);
            self.require_running(&inner)?;
            inner.secret_epoch
        };
        let Ok(Ok(mut prepared)) =
            timeout(STORE_TIMEOUT, writer.prepare(summary.action, &summary.name)).await
        else {
            self.audit("secret_change_refused", summary.fields());
            return Err(OpError::invalid(
                "Store unavailable or secret target not valid for this operation.",
            ));
        };
        let deadline = Instant::now() + self.approval_wait;
        if rule.approvers.restricted() {
            self.await_secret_vote(&summary, epoch, deadline).await?;
        }
        if !matches!(timeout(STORE_TIMEOUT, prepared.recheck()).await, Ok(Ok(()))) {
            self.audit("secret_change_refused", summary.fields());
            return Err(OpError::invalid(REFUSED));
        }
        // Once dispatched, keep the slot and the pause drain permit through
        // the outcome record, even if the submitting client disconnects.
        let console = self.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _dispatch = {
                let inner = lock(&console.inner);
                if let Err(err) = console.check_write(&inner, epoch, &summary) {
                    console.audit("secret_change_refused", summary.fields());
                    return Err(err);
                }
                console
                    .audit
                    .write_durable("secret_change_intent", summary.fields())
                    .map_err(|_| OpError::failed("Cannot audit secret change."))?;
                if Instant::now() >= deadline || console.require_running(&inner).is_err() {
                    console.audit(
                        "secret_change_outcome",
                        json!({"id":summary.id,"outcome":"cancelled"}),
                    );
                    return Err(OpError::invalid(REFUSED));
                }
                inner.dispatches.subscribe()
            };
            let success = matches!(
                timeout(STORE_TIMEOUT, prepared.commit(&change.value)).await,
                Ok(Ok(()))
            );
            let mut fields = summary.fields();
            fields["outcome"] = json!(if success { "applied" } else { "uncertain" });
            console
                .audit
                .write_durable("secret_change_outcome", fields)
                .map_err(|_| OpError::failed(UNCONFIRMED))?;
            if !success {
                return Err(OpError::failed(UNCONFIRMED));
            }
            Ok(())
        })
        .await
        .map_err(|_| OpError::failed(UNCONFIRMED))?
    }
}
