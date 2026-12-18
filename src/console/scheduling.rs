use super::{Console, Instant, Pending, lock, policy, unix_now};
use crate::schedule::{Audience, recheck};
use std::sync::Arc;

impl Console {
    fn hold_prompt_live(&self, id: &str, deadline: Instant, audience: Audience) -> bool {
        let inner = lock(&self.inner);
        let Some(p) = inner.pending.get(id) else {
            return false;
        };
        p.deadline == deadline
            && self.require_running(&inner).is_ok()
            && eligible(&inner.config, &inner.sessions, &inner.rates, p)
            && self
                .schedule
                .permits(audience, |actor| p.can_notify(&inner.config, actor))
            && p.tx.as_ref().is_some_and(|tx| !tx.is_closed())
            && Instant::now() < deadline
    }

    pub fn schedule_tick(self: &Arc<Self>) {
        if !self.schedule.enabled() {
            return;
        }
        let mut guard = lock(&self.inner);
        let inner = &mut *guard;
        if let Some(primary) = &self.notifier {
            self.schedule.digest(primary.as_ref());
        }
        self.expire_connections(&mut inner.connections);
        if !self.schedule.scheduled() || self.require_running(inner).is_err() {
            return;
        }
        self.prompt_connections(inner);
        self.cancel_pending(inner, "request_ended", |p| {
            p.tx.as_ref().is_none_or(|tx| tx.is_closed())
        });
        if self.schedule.quiet() {
            return;
        }
        let mut cancelled = Vec::new();
        for p in inner.pending.values_mut() {
            if !self.schedule.due(p.prompt) || p.deadline <= Instant::now() {
                continue;
            }
            if !eligible(&inner.config, &inner.sessions, &inner.rates, p) {
                cancelled.push(p.id.clone());
                continue;
            }
            if p.deadline <= Instant::now() || p.tx.as_ref().is_none_or(|tx| tx.is_closed()) {
                continue;
            }
            let mut prompt = p.prompt;
            self.schedule.dispatch(
                &mut prompt,
                self.notifier.as_deref(),
                format!("{}/approvals/{}", self.origin, p.id),
                |actor| p.can_notify(&inner.config, actor),
                recheck(self, &p.id, p.deadline, Self::hold_prompt_live),
            );
            p.prompt = prompt;
        }
        self.cancel_pending(inner, "policy_changed", |p| cancelled.contains(&p.id));
    }
}

impl Pending {
    fn can_notify(&self, config: &super::TrustConfig, actor: &str) -> bool {
        self.first.as_deref() != Some(actor) && self.visible(config, actor)
    }
}

// Do not charge rates or issue a credential just to check a notification.
fn eligible(
    config: &super::TrustConfig,
    sessions: &super::SessionStore,
    rates: &policy::Rates,
    p: &Pending,
) -> bool {
    let Some(session) = sessions.get(&p.session_id) else {
        return false;
    };
    let query = policy::Query {
        method: &p.method,
        host: &p.host,
        path: &p.path,
        now: unix_now(),
        approved: true,
        evidence: Some(&p.evidence),
        standing: false,
    };
    matches!(policy::decide(config, session, query, Some(rates)).0,
        policy::Verdict::Forward(injection) if injection.service == p.service)
}
