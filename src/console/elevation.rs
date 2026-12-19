//! A request for a window, not a synthetic service call. No credential, URL,
//! body evidence, persistent grant or one-shot dispatch proof is involved.

use super::*;
use crate::agent_api::{ElevationReport, ElevationRequest, REQUEST_ROUTE};

pub(super) struct Request {
    pub minutes: u32,
    pub reason: String,
    pub tx: Option<oneshot::Sender<Option<ElevationReport>>>,
}

pub(super) struct Wait {
    pub id: String,
    pub deadline: Instant,
    pub rx: oneshot::Receiver<Option<ElevationReport>>,
}

// Reject opaque values, including any session token, *after* JSON decoding.
// This is a guardrail, not a way to identify arbitrary secrets in prose.
pub(crate) fn safe_request_text(text: &str) -> bool {
    let safe = |s: &str| !scrub::contains_token(s) && redact_url_text(s) == s;
    safe(text)
        && (!text.contains('%') || safe(&proxy::decode_unreserved(text)))
        && !text.to_ascii_lowercase().contains("bearer ")
}

impl Inner {
    pub(super) fn check_capacity(&mut self, session: &str) -> Result<(), Stop> {
        let now = Instant::now();
        self.abandoned.retain(|(_, deadline)| *deadline > now);
        let waiting = self
            .abandoned
            .iter()
            .filter(|(id, _)| id == session)
            .count()
            + self
                .pending
                .values()
                .filter(|p| p.session_id == session)
                .count();
        let message = if waiting >= MAX_PENDING_PER_SESSION {
            "too many approvals are already waiting for this session"
        } else if self.pending.len() + self.abandoned.len() >= MAX_PENDING {
            "too many approvals are already waiting"
        } else {
            return Ok(());
        };
        Err(Stop {
            status: 503,
            message: message.into(),
            retry_after: None,
            decision: Decision::Busy,
        })
    }
}

// Only an existing permission hold can be lifted. Specific call rules,
// including mandatory per-call votes, remain in decide_with_windows.
fn basis(config: &TrustConfig, session: &Session, target: &Target) -> Option<String> {
    if !session.is_open(unix_now()) {
        return None;
    }
    let basis = target.basis(config, session)?;
    let service = config.service(&session.vault, &target.service)?;
    if service.credential().is_none()
        || service.mcp_path.is_some()
        || service.step_up
        || service.two_person
    {
        return None;
    }
    let tool = target
        .tool
        .as_ref()
        .and_then(|name| service.tools.iter().find(|t| &t.name == name));
    (policy::listed_permission(session, service, tool) == Permission::Approval).then_some(basis)
}

impl Pending {
    pub(super) fn is_elevation(&self) -> bool {
        matches!(self.request, PendingRequest::Elevation(_))
    }

    pub(super) fn elevation_fits(&self, config: &TrustConfig, session: &Session) -> bool {
        session.vault == self.vault
            && self.target.as_ref().is_some_and(|target| {
                basis(config, session, target).is_some_and(|b| self.basis.as_ref() == Some(&b))
            })
    }
}

impl Console {
    pub(super) fn request_window(
        &self,
        token: &str,
        input: ElevationRequest,
    ) -> Result<Wait, Stop> {
        if !input.valid() {
            return Err(Stop {
                status: 400,
                message: "invalid window request".into(),
                retry_after: None,
                decision: Decision::BadRequest,
            });
        }
        let mut inner = lock(&self.inner);
        let refused = || deny_stop(403, "window request refused".into());
        self.require_running(&inner).map_err(|_| refused())?;
        let Some(session) = inner.sessions.find_token(token) else {
            drop(inner);
            self.audit_throttled(
                "proxy_deny",
                "anon\tsession refused",
                json!({"route": REQUEST_ROUTE, "message": "session refused"}),
            );
            return Err(Stop {
                status: 407,
                message: "session refused".into(),
                retry_after: None,
                decision: Decision::Unauthenticated,
            });
        };
        let target = Target {
            service: input.service,
            tool: input.tool,
        };
        let Some(basis) = basis(&inner.config, session, &target).filter(|b| {
            inner
                .windows
                .covering(&session.id, &target, b, Instant::now())
                .is_none_or(|window| window.until_unix <= unix_now())
                && !inner.pending.values().any(|p| {
                    p.is_elevation()
                        && p.session_id == session.id
                        && p.target.as_ref() == Some(&target)
                })
        }) else {
            let id = session.id.clone();
            drop(inner);
            self.audit_throttled(
                "proxy_deny",
                &format!("{id}\twindow"),
                json!({"session":id,"route":REQUEST_ROUTE,"message":"window request refused"}),
            );
            return Err(refused());
        };
        let Some(prompt) = self.schedule.start() else {
            let id = session.id.clone();
            drop(inner);
            self.schedule.record(crate::schedule::Outcome::Denied, None);
            self.metrics.denied.inc();
            self.audit_throttled(
                "proxy_deny",
                &format!("{id}\tquiet"),
                json!({"session":id,"route":REQUEST_ROUTE,"message":"quiet hours"}),
            );
            return Err(refused());
        };
        let id = random_hex(16);
        let remaining = Duration::from_secs(session.ends_unix.saturating_sub(unix_now()));
        let wait = self.approval_wait.min(remaining);
        let deadline = Instant::now() + wait;
        let (tx, rx) = oneshot::channel();
        let pending = Pending {
            id: id.clone(),
            prompt,
            public_label: false,
            vault: session.vault.clone(),
            session_id: session.id.clone(),
            session_label: session.label.clone(),
            service: target.service.clone(),
            target: Some(target),
            basis: Some(basis),
            two_person: false,
            step_up: None,
            first: None,
            wait,
            deadline,
            #[cfg(test)]
            expire_during_vote: false,
            request: PendingRequest::Elevation(Request {
                minutes: input.minutes,
                reason: input.reason,
                tx: Some(tx),
            }),
        };
        inner.check_capacity(&pending.session_id)?;
        self.audit_required("approval_request", decision_fields(&id, "", &pending))
            .map_err(|_| refused())?;
        inner.pending.insert(id.clone(), pending);
        self.metrics.requested.inc();
        if !prompt.queued()
            && let Some(notifier) = &self.notifier
        {
            notifier.send(Push {
                title: "boopie: approval window requested".into(),
                body: "Open the approval page to review temporary access.".into(),
                priority: Priority::High,
                click: Some(format!("{}/approvals/{id}", self.origin)),
            });
        }
        Ok(Wait { id, deadline, rx })
    }

    pub(super) fn cancel_elevations(&self, inner: &mut Inner, session: &str, target: &Target) {
        self.cancel_pending(inner, "access_changed", |p| {
            p.is_elevation() && p.session_id == session && p.target.as_ref() == Some(target)
        });
    }

    /// Only the gated form can choose this action. Neither target nor time
    /// comes from the form. The session and grant snapshot stay locked through
    /// audit, the final waiter check and publication.
    pub(super) fn approve_requested(&self, id: &str, by: &str) -> Result<(), OpError> {
        let mut inner = lock(&self.inner);
        self.require_running(&inner)?;
        self.check_live(&mut inner, id, by)?;
        let p = &inner.pending[id];
        let PendingRequest::Elevation(request) = &p.request else {
            return Err(OpError::invalid("not a window request"));
        };
        let Some(session) = inner
            .sessions
            .get(&p.session_id)
            .filter(|s| p.elevation_fits(&inner.config, s))
        else {
            self.cancel_pending(&mut inner, "policy_changed", |p| p.id == id);
            return Err(OpError::invalid("approval no longer live"));
        };
        let minutes = request.minutes;
        let target = p.target.clone().expect("checked target");
        let now = unix_now();
        let secs = (u64::from(minutes) * 60).min(session.ends_unix.saturating_sub(now));
        let window = Window {
            approval: id.to_owned(),
            basis: p.basis.clone().expect("checked basis"),
            opened_unix: now,
            until_unix: now + secs,
            until: Instant::now() + Duration::from_secs(secs),
            by: by.to_owned(),
        };
        let until_unix = window.until_unix;
        let mut fields = decision_fields(id, by, p);
        fields["until"] = json!(until_unix);
        self.check_commit(&mut inner, id, quorum::Stage::Prepared)?;
        if let Err(err) = self.audit_required("approve", fields) {
            self.cancel_pending(&mut inner, "completion_audit_failed", |p| p.id == id);
            return Err(err);
        }
        self.check_commit(&mut inner, id, quorum::Stage::Audited)?;
        if window.until <= Instant::now() || until_unix <= unix_now() {
            self.cancel_pending(&mut inner, "approval_expired", |p| p.id == id);
            return Err(OpError::invalid("approval expired"));
        }
        let p = inner.pending.get_mut(id).expect("checked under lock");
        let PendingRequest::Elevation(request) = &mut p.request else {
            unreachable!("checked under lock")
        };
        if request
            .tx
            .take()
            .expect("live waiter")
            .send(Some(ElevationReport { until_unix }))
            .is_err()
        {
            self.cancel_pending(&mut inner, "request_ended", |p| p.id == id);
            return Err(OpError::invalid("approval no longer live"));
        }
        let pending = inner.pending.remove(id).expect("checked under lock");
        let replaced = inner
            .windows
            .open(&pending.session_id, target.clone(), window);
        self.count_outcome(&pending, "approved");
        record(
            &mut inner,
            &pending,
            ApprovalState::Approved,
            Some(ApproveMode::Window { minutes }),
            by,
        );
        if let Some(old) = replaced {
            self.audit_closed(&[old], "window_end", by, "expired");
        }
        self.audit(
            "window_open",
            json!({"session":pending.session_id, "service":target.service,
            "tool":target.tool, "minutes":minutes, "until":until_unix, "by":by, "approval":id}),
        );
        Ok(())
    }
}
