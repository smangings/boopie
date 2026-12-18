use super::{Console, Instant, Pending, lock, policy, unix_now};

impl Console {
    pub fn schedule_tick(&self) {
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
            self.schedule.dispatch(
                &mut p.prompt,
                self.notifier.as_deref(),
                format!("{}/approvals/{}", self.origin, p.id),
                |actor| {
                    p.first.as_deref() != Some(actor)
                        && inner
                            .config
                            .vault(&p.vault)
                            .is_some_and(|v| v.approvers.allows(actor, p.two_person))
                },
            );
        }
        self.cancel_pending(inner, "policy_changed", |p| cancelled.contains(&p.id));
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
