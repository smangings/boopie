//! Anonymous starts give no authority. Approval records a scope, not a token;
//! only the original client can consume it, once, before the deadline.
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::time::Instant;

use serde_json::json;
use zeroize::Zeroizing;

use super::{Console, OpError, TrustConfig, lock, sessions};
use crate::push::{Priority, Push};
use crate::util::{ct_eq, random_hex, unix_now};

pub(super) struct Ticket {
    pub id: String,
    pub code: String,
    pub secret: Zeroizing<String>,
}

struct Request {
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
pub(super) struct Connections(HashMap<String, Request>);

impl Console {
    pub(super) fn expire_connections(&self, requests: &mut Connections) {
        let now = Instant::now();
        requests.0.retain(|id, request| {
            if request.deadline > now {
                return true;
            }
            self.audit("connect_expire", json!({"id":id}));
            false
        });
    }

    pub(super) fn start_connection(&self) -> Result<Ticket, OpError> {
        let notifier = self
            .notifier
            .as_ref()
            .ok_or_else(|| OpError::invalid("notifier required"))?;
        let mut inner = lock(&self.inner);
        self.expire_connections(&mut inner.connections);
        if inner.connections.0.len() >= 16 {
            return Err(OpError::invalid("too many requests"));
        }
        let id = random_hex(16);
        let code = random_hex(4);
        let secret = Zeroizing::new(random_hex(32));
        let request = Request {
            code: code.clone(),
            hash: sessions::hash_token(&secret),
            deadline: Instant::now() + Duration::from_secs(300),
            config: Arc::downgrade(&inner.config),
            decision: None,
        };
        self.audit
            .write("connect_start", json!({"id":id}))
            .map_err(OpError::failed)?;
        inner.connections.0.insert(id.clone(), request);
        drop(inner);
        notifier.send(Push {
            title: "Agent connection requested".into(),
            body: "Only approve if you requested a session and the comparison codes match.".into(),
            priority: Priority::High,
            click: Some(format!("{}/connect/{id}", self.origin())),
        });
        Ok(Ticket { id, code, secret })
    }

    pub(super) fn connection_code(&self, id: &str) -> Option<String> {
        let inner = lock(&self.inner);
        let req = inner.connections.0.get(id)?;
        (req.deadline > Instant::now() && req.decision.is_none()).then(|| req.code.clone())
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
            .0
            .get_mut(id)
            .filter(|r| r.decision.is_none())
            .ok_or_else(|| OpError::invalid("not a pending connection"))?;
        let Some(scope) = scope else {
            inner.connections.0.remove(id);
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
        let req = inner.connections.0.get(id).ok_or_else(refused)?;
        if !ct_eq(req.hash.as_bytes(), sessions::hash_token(secret).as_bytes()) {
            self.audit("connect_bad_secret", json!({"id":id}));
            return Err(refused());
        }
        if req.decision.is_none() {
            return Ok(None);
        }
        let req = inner.connections.0.remove(id).ok_or_else(refused)?;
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
        let (sid, token) = self.insert_session(&mut inner, session, token)?;
        self.audit("connect_redeem", json!({"id":id,"session":sid}));
        Ok(Some(token))
    }
}
