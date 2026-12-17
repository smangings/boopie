//! Approval authority lives on the server, never in a form or socket request.

use super::{
    ApprovalState, ApproveMode, Console, Inner, OpError, Pending, TrustConfig, decision_fields,
    policy, record,
};
use serde_json::{Value, json};
use std::time::Instant;

/// Only the receiver for this particular held request can obtain this proof.
/// The proxy keeps the original body, headers and query while it waits. The
/// proof is consumed at release; it cannot be cloned or used for another URL.
pub(super) struct Proof {
    pub id: String,
    pub session_id: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub revision: u64,
    pub deadline: Instant,
}

impl Pending {
    pub(super) fn visible(&self, config: &TrustConfig, by: &str) -> bool {
        config
            .vault(&self.vault)
            .is_some_and(|v| v.approvers.allows(by, self.two_person))
    }

    pub(super) fn protected(&self, config: &TrustConfig) -> bool {
        self.two_person
            || config
                .vault(&self.vault)
                .is_none_or(|v| v.approvers.restricted())
    }

    /// On a real config change never carry a vote into a different policy,
    /// nor turn an outstanding ordinary prompt into a protected one.
    pub(super) fn can_carry(&self, old: &TrustConfig, new: &TrustConfig) -> bool {
        !self.protected(old)
            && !self.protected(new)
            && new.service(&self.vault, &self.service).is_some_and(|s| {
                !s.two_person && super::config::canonical_host(&self.host).as_ref() == Ok(&s.host)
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
    /// Never carry a first vote past removal or re-grant of its target,
    /// even if the previous permissions are then restored.
    pub(super) fn cancel_partial(
        &self,
        inner: &mut Inner,
        session: &str,
        reason: &'static str,
        affected: impl Fn(&str) -> bool,
    ) {
        self.cancel_pending(inner, reason, |p| {
            p.session_id == session && p.first.is_some() && affected(&p.service)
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
            self.count_outcome(&pending, "denied");
            record(inner, &pending, ApprovalState::Cancelled, None, "");
            self.audit("approval_cancelled", json!({"id": id, "reason": reason}));
            let _ = pending.tx.send(None);
        }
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
    ) -> Result<Option<Value>, OpError> {
        let pending = inner
            .pending
            .get(id)
            .ok_or_else(|| OpError::invalid("unknown approval"))?;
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
            let query = policy::Query {
                method: &pending.method,
                host: &pending.host,
                path: &pending.path,
                now: crate::util::unix_now(),
                approved: true,
                standing: false,
            };
            let (verdict, _) = policy::decide(&inner.config, session, query, Some(&inner.rates));
            if !matches!(verdict, policy::Verdict::Forward(ref injection) if injection.service == pending.service)
            {
                return Err(OpError::invalid("call no longer allowed"));
            }
        }
        let first = pending.two_person && pending.first.is_none();
        let mut fields = decision_fields(id, by, pending);
        fields["mode"] = json!(mode.name());
        fields["count"] = json!(1 + u8::from(pending.first.is_some()));
        fields["required"] = json!(if pending.two_person { 2 } else { 1 });
        if let ApproveMode::Window { minutes } = mode {
            fields["minutes"] = json!(minutes);
        }
        self.check_live(inner, id, by)?;
        let logged = self.audit_required("approval_vote", fields.clone());
        #[cfg(test)]
        if let Some(p) = inner.pending.get_mut(id)
            && p.expire_during_vote
        {
            p.deadline = Instant::now();
        }
        self.check_live(inner, id, by)?;
        logged?;
        if first {
            inner.pending.get_mut(id).expect("checked under lock").first = key;
            return Ok(None);
        }
        Ok(Some(fields))
    }
}
