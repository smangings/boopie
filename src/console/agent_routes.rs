//! What the proxy answers about the caller's own session: its state,
//! services, and SSH keys (`GET /.boopie/v1/session`), and what the policy
//! would do with one call (`POST /.boopie/v1/check`).
//!
//! Both need the session token and answer only for the session it matches.
//! Neither dials an upstream, reads a credential, counts against a rate
//! limit, or creates an approval. A service's credential header, prefix and
//! file name are not included, and neither is an SSH key's file or secret.

use serde_json::json;

use super::policy::{self, Verdict, Why};
use super::sessions::Session;
use super::{Console, Stop, config, lock, rate_stop};
use crate::agent_api::{
    CheckReport, Decision, Outcome, ServiceInfo, SessionReport, SessionState, SshHostInfo,
    SshKeyInfo, SshRepoInfo, ToolInfo,
};
use crate::util::{rfc3339, unix_now};

impl Console {
    pub(crate) fn session_report(&self, token: &str, route: &str) -> Result<SessionReport, Stop> {
        let now = unix_now();
        let session = self.session_for(token, route)?;
        let state = session_state(&session, now);
        let vault = self
            .config
            .vault(&session.vault)
            .filter(|_| state == SessionState::Open);
        let services = vault
            .map(|vault| {
                vault
                    .services
                    .iter()
                    .filter(|service| session.services.contains(&service.name))
                    .map(|service| service_info(&session, service))
                    .collect()
            })
            .unwrap_or_default();
        let ssh_keys = vault
            .map(|vault| {
                vault
                    .ssh_keys
                    .iter()
                    .filter(|key| session.ssh_keys.contains(&key.name))
                    .map(ssh_key_info)
                    .collect()
            })
            .unwrap_or_default();
        Ok(SessionReport {
            id: session.id.clone(),
            label: session.label.clone(),
            vault: session.vault.clone(),
            state,
            ends_unix: session.ends_unix,
            ends: rfc3339(session.ends_unix),
            services,
            ssh_keys,
        })
    }

    /// The policy for one call, as [`Console::start_request`] would run it,
    /// with nothing sent, held, or counted.
    pub(crate) fn check_call(
        &self,
        token: &str,
        route: &str,
        method: &str,
        host: &str,
        path: &str,
    ) -> Result<CheckReport, Stop> {
        let now = unix_now();
        let session = self.session_for(token, route)?;
        let (verdict, why) = {
            let inner = lock(&self.inner);
            policy::decide(
                &self.config,
                &session,
                policy::Query {
                    method,
                    host,
                    path,
                    now,
                    approved: false,
                },
                &inner.rates,
            )
        };
        Ok(check_report(verdict, why, method, host, path))
    }

    fn session_for(&self, token: &str, route: &str) -> Result<Session, Stop> {
        let found = lock(&self.inner).sessions.find_token(token).cloned();
        found.ok_or_else(|| {
            self.audit_deny(
                "anon\tsession refused",
                json!({"route": route, "message": "session refused"}),
            );
            Stop {
                status: 407,
                message: "session refused".into(),
                retry_after: None,
                decision: Decision::Unauthenticated,
            }
        })
    }
}

fn session_state(session: &Session, now: u64) -> SessionState {
    if session.stopped {
        SessionState::Ended
    } else if session.is_open(now) {
        SessionState::Open
    } else {
        SessionState::Expired
    }
}

fn service_info(session: &Session, service: &config::Service) -> ServiceInfo {
    ServiceInfo {
        name: service.name.clone(),
        host: service.host.clone(),
        scheme: service.scheme.clone(),
        permission: policy::listed_permission(session, service, None),
        tools: service
            .tools
            .iter()
            .map(|tool| ToolInfo {
                name: tool.name.clone(),
                methods: tool.methods.clone(),
                path: tool.path.clone(),
                permission: policy::listed_permission(session, service, Some(tool)),
            })
            .collect(),
    }
}

fn ssh_key_info(key: &config::SshKey) -> SshKeyInfo {
    SshKeyInfo {
        name: key.name.clone(),
        public_key: key.public.line(&key.name),
        fingerprint: key.public.fingerprint(),
        hosts: key
            .hosts
            .iter()
            .map(|host| SshHostInfo {
                name: host.name.clone(),
                host_key_fingerprint: host.host_key.fingerprint(),
                users: host.users.clone(),
                permission: host.permission,
            })
            .collect(),
        repos: key
            .repos
            .iter()
            .map(|repo| SshRepoInfo {
                repo: repo.repo.clone(),
                permission: repo.permission,
            })
            .collect(),
    }
}

fn check_report(verdict: Verdict, why: Why, method: &str, host: &str, path: &str) -> CheckReport {
    let (outcome, message, retry_after) = match verdict {
        Verdict::Forward(_) => (Outcome::Allow, describe(&why, "allowed"), None),
        Verdict::Hold(_) => (Outcome::Approval, describe(&why, "needs approval"), None),
        Verdict::Deny { message, .. } => (Outcome::Deny, message, None),
        Verdict::RateLimited(limit) => {
            let retry = limit.retry_after;
            (Outcome::RateLimited, rate_stop(limit).message, Some(retry))
        }
    };
    CheckReport {
        outcome,
        method: method.to_string(),
        host: host.to_string(),
        path: path.to_string(),
        step: why.step,
        reason: why.reason.to_string(),
        message,
        service: why.service,
        rule: why.rule,
        tools: why.tools,
        permission: why.permission,
        retry_after,
    }
}

fn describe(why: &Why, what: &str) -> String {
    match (why.reason, &why.rule) {
        ("allow_rule", Some(rule)) => format!("allowed by {rule}"),
        ("approval_rule", Some(rule)) => format!("rule {rule} needs approval"),
        ("grant_approval", _) => "a session grant needs approval".to_string(),
        ("grant", _) => format!("{what} by a session grant"),
        ("tool_permission", _) => format!("{what} by tool {}", why.tools.join(", ")),
        _ => format!("{what} by the service permission"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(stopped: bool, ends_unix: u64) -> Session {
        Session {
            id: "a".repeat(32),
            token_hash: "b".repeat(64),
            label: "agent".into(),
            started_by: "a@example.com".into(),
            vault: "agents".into(),
            services: vec!["example-api".into()],
            ssh_keys: Vec::new(),
            grants: Vec::new(),
            ends_unix,
            stopped,
            closed_unix: None,
            created_unix: 1_000,
        }
    }

    #[test]
    fn state_tells_expired_from_ended() {
        assert_eq!(
            session_state(&session(false, 2_000), 1_500),
            SessionState::Open
        );
        assert_eq!(
            session_state(&session(false, 2_000), 2_000),
            SessionState::Expired
        );
        assert_eq!(
            session_state(&session(true, 2_000), 1_500),
            SessionState::Ended
        );
        assert_eq!(
            session_state(&session(true, 2_000), 2_500),
            SessionState::Ended
        );
    }

    #[test]
    fn the_service_listing_has_no_credential_fields() {
        let cfg = config::TrustConfig::parse(include_bytes!("../../examples/trust.json"))
            .expect("example");
        for service in &cfg.vaults[0].services {
            let info = service_info(&session(false, 2_000), service);
            let text = serde_json::to_string(&info).expect("encode");
            for needle in [
                "example-api.token",
                "example-reports.password",
                "EXAMPLE_SEARCH_KEY",
                "EXAMPLE_BOT_TOKEN",
                "EXAMPLE_GIT_TOKEN",
                "private-token",
                "gitlab",
                "value_file",
                "secret",
                "placement",
                "param",
                "api_key",
                "template",
                "{value}",
                "prefix",
                "header",
                "authorization",
            ] {
                assert!(!text.contains(needle), "{needle} in {text}");
            }
        }
        let service = &cfg.vaults[0].services[0];
        let info = service_info(&session(false, 2_000), service);
        assert_eq!(info.tools.len(), 2);
        assert_eq!(
            info.tools[1].methods,
            vec!["POST", "PUT", "PATCH", "DELETE"]
        );
    }
}
