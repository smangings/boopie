//! Anonymous starts give no authority. Approval records a scope, not a token;
//! only the original client can consume it, once, before the deadline.
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use serde_json::json;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{Console, OpError, TrustConfig, issuance::Budget, lock, sessions};
use crate::push::{Priority, Push};
use crate::schedule::{Audience, Outcome, Prompt, recheck};
use crate::util::{ct_eq, random_hex, unix_now};

#[derive(Debug)]
pub(super) enum StartError {
    Limited,
    Unavailable,
}

pub(super) struct Ticket {
    pub id: String,
    pub code: String,
    pub secret: Zeroizing<String>,
}

struct Request {
    prompt: Prompt,
    peer: IpAddr,
    code: String,
    hash: String,
    deadline: Instant,
    config: Weak<TrustConfig>,
    decision: Option<Approval>,
}

pub(super) struct Scope {
    pub vault: String,
    pub services: Vec<String>,
    pub hours: u64,
}

struct Approval {
    scope: Scope,
    by: String,
    ends: u64,
}

#[derive(Default)]
pub(super) struct Connections {
    pending: HashMap<String, Request>,
    starts: Budget<4, 2>,
}

impl Connections {
    pub(super) fn authenticates(&self, id: &str, secret: &str) -> bool {
        self.pending.get(id).is_some_and(|req| {
            req.deadline > Instant::now()
                && ct_eq(req.hash.as_bytes(), sessions::hash_token(secret).as_bytes())
        })
    }
}

impl Console {
    pub(super) fn expire_connections(&self, requests: &mut Connections) {
        let now = Instant::now();
        requests.pending.retain(|id, request| {
            if request.deadline > now {
                return true;
            }
            if request.decision.is_none() {
                self.schedule.record(Outcome::Expired, Some("connection"));
            }
            self.audit("connect_expire", json!({"id":id}));
            false
        });
    }

    fn connection_prompt_live(&self, id: &str, deadline: Instant, audience: Audience) -> bool {
        let inner = lock(&self.inner);
        let Some(req) = inner.connections.pending.get(id) else {
            return false;
        };
        // Approval retains a ticket until redemption, but ends notification.
        req.decision.is_none()
            && req.deadline == deadline
            && req.config.ptr_eq(&Arc::downgrade(&inner.config))
            && self.require_running(&inner).is_ok()
            && self.schedule.permits(audience, |_| true)
            && Instant::now() < deadline
    }

    pub(super) fn prompt_connections(self: &Arc<Self>, inner: &mut super::Inner) {
        inner.connections.pending.retain(|id, req| {
            if !req.config.ptr_eq(&Arc::downgrade(&inner.config)) {
                if req.decision.is_none() {
                    self.schedule.record(Outcome::Denied, Some("connection"));
                }
                self.audit("connect_invalidated", json!({"id":id}));
                return false;
            }
            if req.decision.is_none()
                && req.deadline > Instant::now()
                && self.schedule.due(req.prompt)
            {
                self.schedule.dispatch(
                    &mut req.prompt,
                    self.notifier.as_deref(),
                    format!("{}/connect/{id}", self.origin()),
                    |_| true,
                    recheck(self, id, req.deadline, Self::connection_prompt_live),
                );
            }
            true
        });
    }

    pub(super) fn cancel_connections(&self, requests: &mut Connections) {
        for _ in requests
            .pending
            .values()
            .filter(|req| req.decision.is_none())
        {
            self.schedule.record(Outcome::Denied, Some("connection"));
        }
        *requests = Connections::default();
    }

    pub(super) fn start_connection(&self, peer: IpAddr) -> Result<Ticket, StartError> {
        let notifier = self.notifier.as_ref().ok_or(StartError::Unavailable)?;
        let mut inner = lock(&self.inner);
        self.require_running(&inner)
            .map_err(|_| StartError::Unavailable)?;
        let connections = &mut inner.connections;
        self.expire_connections(connections);
        let outstanding = connections
            .pending
            .values()
            .filter(|req| req.peer == peer)
            .count();
        // Charge the shared start budget only if a pending slot is available.
        if connections.pending.len() >= 16 || outstanding >= 4 || !connections.starts.admit(peer) {
            return Err(StartError::Limited);
        }
        let Some(prompt) = self.schedule.start() else {
            self.schedule.record(Outcome::Denied, Some("connection"));
            self.audit("connect_deny", json!({"reason":"quiet hours"}));
            return Err(StartError::Unavailable);
        };
        let id = random_hex(16);
        let code = random_hex(4);
        let secret = Zeroizing::new(random_hex(32));
        let mut request = Request {
            prompt,
            peer,
            code: code.clone(),
            hash: sessions::hash_token(&secret),
            deadline: Instant::now() + self.schedule.wait(Duration::from_secs(300)),
            config: Arc::downgrade(&inner.config),
            decision: None,
        };
        self.audit
            .write("connect_start", json!({"id":id}))
            .map_err(|_| StartError::Unavailable)?;
        if request.deadline <= Instant::now() {
            self.schedule.record(Outcome::Expired, Some("connection"));
            self.audit("connect_expire", json!({"id":id}));
            return Err(StartError::Unavailable);
        }
        if !prompt.queued() {
            request.prompt = Prompt::Sent(Instant::now());
            notifier.send(Push {
                title: "Agent connection requested".into(),
                body: "Only approve if you requested a session and the comparison codes match."
                    .into(),
                priority: Priority::High,
                click: Some(format!("{}/connect/{id}", self.origin())),
            });
        }
        inner.connections.pending.insert(id.clone(), request);
        Ok(Ticket { id, code, secret })
    }

    pub(super) fn connection_code(&self, id: &str) -> Option<String> {
        let inner = lock(&self.inner);
        let req = inner.connections.pending.get(id)?;
        (!req.prompt.queued() && req.deadline > Instant::now() && req.decision.is_none())
            .then(|| req.code.clone())
    }

    pub(super) fn decide_connection(
        &self,
        id: &str,
        by: &str,
        scope: Option<Scope>,
    ) -> Result<(), OpError> {
        let mut inner = lock(&self.inner);
        self.expire_connections(&mut inner.connections);
        let config = inner.config.clone();
        let req = inner
            .connections
            .pending
            .get_mut(id)
            .filter(|r| !r.prompt.queued() && r.decision.is_none())
            .ok_or_else(|| OpError::invalid("not a pending connection"))?;
        let Some(scope) = scope else {
            inner.connections.pending.remove(id);
            self.schedule.record(Outcome::Denied, Some("connection"));
            self.audit("connect_deny", json!({"id":id,"by":by}));
            return Ok(());
        };
        if !req.config.ptr_eq(&Arc::downgrade(&config))
            || !(1..=2160).contains(&scope.hours)
            || scope.services.is_empty()
            || scope
                .services
                .iter()
                .any(|s| config.service(&scope.vault, s).is_none())
        {
            return Err(OpError::invalid(
                "invalid scope or changed trust; reconnect",
            ));
        }
        let ends = unix_now() + scope.hours * 3600;
        self.audit
            .write(
                "connect_approve",
                json!({
                    "id": id, "by": by, "vault": scope.vault,
                    "services": scope.services, "ends_unix": ends,
                }),
            )
            .map_err(OpError::failed)?;
        if req.deadline <= Instant::now() {
            self.expire_connections(&mut inner.connections);
            return Err(OpError::invalid("connection expired"));
        }
        self.schedule.record(Outcome::Approved, Some("connection"));
        req.decision = Some(Approval {
            scope,
            by: by.into(),
            ends,
        });
        Ok(())
    }

    pub(super) fn poll_connection(
        &self,
        id: &str,
        secret: &str,
    ) -> Result<Option<Zeroizing<String>>, OpError> {
        let mut inner = lock(&self.inner);
        self.expire_connections(&mut inner.connections);
        let refused = || OpError::invalid("connection refused");
        let req = inner.connections.pending.get(id).ok_or_else(refused)?;
        if !ct_eq(req.hash.as_bytes(), sessions::hash_token(secret).as_bytes()) {
            self.audit("connect_bad_secret", json!({"id":id}));
            return Err(refused());
        }
        if req.decision.is_none() {
            return Ok(None);
        }
        let req = inner.connections.pending.remove(id).ok_or_else(refused)?;
        let approval = req.decision.ok_or_else(refused)?;
        let now = unix_now();
        if !req.config.ptr_eq(&Arc::downgrade(&inner.config))
            || req.deadline <= Instant::now()
            || approval.ends <= now
        {
            self.audit("connect_invalidated", json!({"id":id}));
            return Err(refused());
        }
        let scope = approval.scope;
        let (mut session, token) = sessions::new_session(
            &inner.config,
            "Connected agent",
            &approval.by,
            &scope.vault,
            &scope.services,
            scope.hours,
            now,
        )
        .map_err(|_| refused())?;
        session.ends_unix = approval.ends.min(session.ends_unix);
        let (sid, token) = self.insert_session(&mut inner, session, token, None)?;
        self.audit("connect_redeem", json!({"id":id,"session":sid}));
        Ok(Some(token))
    }
}
