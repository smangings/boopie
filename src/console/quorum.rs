//! Approval authority lives on the server, never in a form or socket request.

use super::{
    ApprovalState, ApproveMode, Console, Inner, OpError, Pending, PendingRequest, TrustConfig,
    decision_fields, policy, record,
};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Prepared,
    Audited,
    Installed,
}

#[cfg(test)]
pub(super) type CommitHook = Box<dyn FnMut(Stage, &mut Pending, &crate::audit::AuditFile) + Send>;

pub(super) struct Authorization {
    pub deadline: Instant,
    pub id: String,
    pub revision: u64,
}

impl Inner {
    pub(super) fn cancel_history(&mut self, id: &str) {
        if let Some(item) = self.history.iter_mut().find(|h| h.view.id == id) {
            item.view = super::ApprovalView::status_only(id, ApprovalState::Cancelled);
        }
    }
}

/// Only the receiver for this particular held request can obtain this proof.
/// The proxy keeps the original body, headers and query while it waits. The
/// proof is consumed at release; it cannot be cloned or used for another URL.
pub(super) struct Proof {
    pub evidence: std::sync::Arc<super::body::Evidence>,
    pub vault: String,
    pub id: String,
    pub session_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub revision: u64,
    pub deadline: Instant,
}

impl Pending {
    pub(super) fn mcp(&self) -> Option<&super::proxy::mcp::Operation> {
        match &self.request {
            PendingRequest::Call(call) => call.evidence.mcp.as_ref(),
            PendingRequest::Elevation(_) | PendingRequest::Ssh(_) => None,
        }
    }

    pub(super) fn visible(&self, config: &TrustConfig, by: &str) -> bool {
        config.vault(&self.vault).is_some_and(|v| {
            v.approvers
                .allows(by, self.two_person || self.step_up.is_some())
        })
    }

    pub(super) fn protected(&self, config: &TrustConfig) -> bool {
        self.two_person
            || self.step_up.is_some()
            || config
                .vault(&self.vault)
                .is_none_or(|v| v.approvers.restricted())
    }

    /// On a real config change never carry a vote into a different policy,
    /// nor turn an outstanding ordinary prompt into a protected one.
    pub(super) fn can_carry(&self, old: &TrustConfig, new: &TrustConfig) -> bool {
        let PendingRequest::Call(call) = &self.request else {
            return false;
        };
        call.evidence.mcp.is_none()
            && !self.protected(old)
            && !self.protected(new)
            && new.service(&self.vault, &self.service).is_some_and(|s| {
                !s.two_person
                    && !s.step_up
                    && old
                        .service(&self.vault, &self.service)
                        .is_some_and(|prior| prior.spend == s.spend)
                    && super::config::canonical_host(&call.host).as_ref() == Ok(&s.host)
            })
    }
}

/// Service removal also drops grants. Check the vault inside the same lock
/// as the update, including when the caller is a local socket peer.
pub(super) fn authorize_change(inner: &Inner, id: &str, by: &str) -> Result<(), OpError> {
    if let Some(session) = inner.sessions.get(id)
        && let Some(vault) = inner.config.vault(&session.vault)
        && !vault.approvers.allows(by, false)
    {
        return Err(OpError::invalid("not a vault approver"));
    }
    Ok(())
}

impl Console {
    /// Never carry a first vote or a passkey challenge past removal or
    /// re-grant of its target, even if permissions are then restored.
    pub(super) fn cancel_partial(
        &self,
        inner: &mut Inner,
        session: &str,
        reason: &'static str,
        affected: impl Fn(&str) -> bool,
    ) {
        self.cancel_pending(inner, reason, |p| {
            p.session_id == session
                && (p.first.is_some()
                    || p.step_up.is_some()
                    || p.mcp().is_some()
                    || p.is_elevation())
                && (affected(&p.service)
                    || match p.mcp() {
                        Some(super::proxy::mcp::Operation::HttpConnect(names)) => {
                            names.iter().any(|n| affected(n))
                        }
                        _ => false,
                    })
        });
    }

    /// Removal is final even if the cancellation audit cannot be written.
    /// Keep no request details in cancellation history or the audit event.
    pub(super) fn cancel_pending(
        &self,
        inner: &mut Inner,
        reason: &'static str,
        affected: impl Fn(&Pending) -> bool,
    ) {
        let cancelled: Vec<_> = inner.pending.extract_if(|_, p| affected(p)).collect();
        for (id, pending) in cancelled {
            if reason == "request_ended" {
                inner
                    .abandoned
                    .push((pending.session_id.clone(), pending.deadline));
            }
            self.count_outcome(&pending, "denied");
            record(inner, &pending, ApprovalState::Cancelled, None, "");
            self.audit("approval_cancelled", json!({"id": id, "reason": reason}));
            pending.request.deny();
        }
    }

    /// Blocking preparation, audit and installation may each outlive the
    /// caller. Session expiry is independent of the monotonic hold deadline.
    pub(super) fn check_commit(
        &self,
        inner: &mut Inner,
        id: &str,
        stage: Stage,
    ) -> Result<(), OpError> {
        let pending = inner.pending.get_mut(id).expect("checked under lock");
        #[cfg(test)]
        if let Some(hook) = &mut inner.commit_hook {
            hook(stage, pending, &self.audit);
        }
        let expired = Instant::now() >= pending.deadline;
        if expired && stage == Stage::Prepared {
            self.timeout_locked(inner, id);
            return Err(OpError::invalid("approval expired"));
        }
        let reason = if expired {
            "approval_expired"
        } else if !inner
            .sessions
            .get(&pending.session_id)
            .is_some_and(|s| s.is_open(crate::util::unix_now()))
        {
            "session_ended"
        } else if pending.request.disconnected() {
            "request_ended"
        } else {
            return Ok(());
        };
        self.cancel_pending(inner, reason, |p| p.id == id);
        Err(OpError::invalid("approval no longer live"))
    }

    /// Under the pending lock, before either recording a first vote or
    /// committing any side effect. Returns the fields for the final decision
    /// only at quorum. A vote alone never claims the decision succeeded.
    pub(super) fn vote(
        &self,
        inner: &mut Inner,
        id: &str,
        by: &str,
        mode: ApproveMode,
        answer: Option<crate::passkey::Answer<'_>>,
    ) -> Result<Option<Value>, OpError> {
        let pending = inner
            .pending
            .get_mut(id)
            .ok_or_else(|| OpError::invalid("unknown approval"))?;
        let ssh_hold = matches!(pending.request, PendingRequest::Ssh(_));
        let call_query = match &pending.request {
            PendingRequest::Call(call) => Some((
                call.method.clone(),
                call.host.clone(),
                call.path.clone(),
                Arc::clone(&call.evidence),
            )),
            PendingRequest::Ssh(_) => None,
            PendingRequest::Elevation(_) => {
                return Err(OpError::invalid("not a held call"));
            }
        };
        if let Some(step_up) = &mut pending.step_up
            && (mode != ApproveMode::Once
                || step_up.verify(self.passkeys.as_ref(), by, answer).is_none())
        {
            return Err(OpError::invalid(
                "passkey verification required; reload to retry",
            ));
        }
        if pending.two_person && mode != ApproveMode::Once {
            return Err(OpError::invalid(
                "two-person calls can only be approved once",
            ));
        }
        let key = if pending.two_person {
            Some(crate::gate::voter_key(by).ok_or_else(|| OpError::invalid("invalid voter"))?)
        } else {
            None
        };
        if pending.first.is_some() && pending.first == key {
            return Err(OpError::invalid("a different approver is required"));
        }
        // Protected calls must still be eligible at each tap, not just
        // when the second voter wakes the proxy. Do not charge rates here.
        if pending.protected(&inner.config) {
            let session = inner
                .sessions
                .get(&pending.session_id)
                .ok_or_else(|| OpError::invalid("session ended"))?;
            if ssh_hold {
                let PendingRequest::Ssh(held) = &pending.request else {
                    return Err(OpError::invalid("not a held call"));
                };
                if super::ssh::decide(&inner.config, session, crate::util::unix_now(), &held.job.request)
                    .is_err()
                {
                    return Err(OpError::invalid("call no longer allowed"));
                }
            } else {
                let (method, host, path, evidence) = call_query.expect("call");
                let query = policy::Query {
                    method: &method,
                    host: &host,
                    path: &path,
                    now: crate::util::unix_now(),
                    approved: true,
                    evidence: Some(&evidence),
                    standing: false,
                };
                let (verdict, _) = policy::decide(&inner.config, session, query, Some(&inner.rates));
                if !matches!(verdict, policy::Verdict::Forward(ref injection) if injection.service == pending.service)
                {
                    return Err(OpError::invalid("call no longer allowed"));
                }
            }
        }
        let first = pending.two_person && pending.first.is_none();
        let mut fields = decision_fields(id, by, pending);
        if pending.step_up.is_some() {
            fields["step_up"] = json!(true);
        }
        fields["mode"] = json!(mode.name());
        fields["count"] = json!(1 + u8::from(pending.first.is_some()));
        fields["required"] = json!(if pending.two_person { 2 } else { 1 });
        if let ApproveMode::Window { minutes } = mode {
            fields["minutes"] = json!(minutes);
        }
        let step_up = pending.step_up.is_some();
        self.check_live(inner, id, by)?;
        if step_up {
            self.check_commit(inner, id, Stage::Prepared)?;
        }
        let logged = self.audit_required("approval_vote", fields.clone());
        #[cfg(test)]
        if let Some(p) = inner.pending.get_mut(id)
            && p.expire_during_vote
        {
            p.deadline = Instant::now();
        }
        self.check_live(inner, id, by)?;
        logged?;
        if first && step_up {
            self.check_commit(inner, id, Stage::Audited)?;
        }
        if first {
            inner.pending.get_mut(id).expect("checked under lock").first = key;
            return Ok(None);
        }
        Ok(Some(fields))
    }
}
