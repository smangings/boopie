//! What the proxy answers about the caller's own session: its state and
//! services (`GET /.boopie/v1/session`), and what the policy would do with
//! one call (`POST /.boopie/v1/check`).
//!
//! Both need the session token and answer only for the session it matches.
//! Neither dials an upstream, reads a credential, counts against a rate
//! limit, or creates an approval. A service's credential header, prefix and
//! file name are not included.

use serde_json::json;

use super::policy::{self, Verdict, Why};
use super::sessions::Session;
use super::{Console, Inner, Stop, config, decide_now, lock, rate_stop};
use crate::agent_api::{
    CheckReport, Decision, Outcome, ServiceInfo, SessionReport, SessionState, SshHostInfo,
    SshKeyInfo, SshRepoInfo, ToolInfo,
};
use crate::util::{rfc3339, unix_now};

impl Console {
    pub(crate) fn session_report(&self, token: &str, route: &str) -> Result<SessionReport, Stop> {
        let (session, config) = self.with_session(token, route, |inner, session| {
            (session.clone(), std::sync::Arc::clone(&inner.config))
        })?;
        let state = session_state(&session, unix_now());
        let services = if state == SessionState::Open {
            config
                .vault(&session.vault)
                .map(|vault| {
                    vault
                        .services
                        .iter()
                        .filter(|service| session.services.contains(&service.name))
                        .map(|service| service_info(&session, service))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(SessionReport {
            id: session.id.clone(),
            label: session.label.clone(),
            vault: session.vault.clone(),
            state,
            ends_unix: session.ends_unix,
            ends: rfc3339(session.ends_unix),
            services,
            ssh_keys: ssh_key_infos(&config, &session, state),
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
        self.with_session(token, route, |inner, session| {
            Self::predict(inner, session, method, host, path, None)
        })
    }

    pub(super) fn predict(
        inner: &Inner,
        session: &Session,
        method: &str,
        host: &str,
        path: &str,
        evidence: Option<&super::body::Evidence>,
    ) -> CheckReport {
        let now = unix_now();
        let (verdict, mut why, held) =
            decide_now(inner, session, method, host, path, evidence, now);
        if why.canary.is_some() {
            let query = policy::Query {
                method,
                host,
                path,
                now,
                evidence,
                approved: false,
                standing: false,
            };
            let (verdict, why) =
                policy::preview_canary(&inner.config, session, query, &inner.rates);
            return check_report(verdict, why, method, host, path);
        }
        if let Some(until) = held.and_then(|held| held.window_until) {
            why.reason = "approval_window";
            let mut report = check_report(verdict, why, method, host, path);
            report.message = format!("allowed by an approval window until {}", rfc3339(until));
            return report;
        }
        check_report(verdict, why, method, host, path)
    }

    // Never combine a session's pre-reload grants with the post-reload policy.
    fn with_session<T>(
        &self,
        token: &str,
        route: &str,
        read: impl FnOnce(&Inner, &Session) -> T,
    ) -> Result<T, Stop> {
        let found = {
            let inner = lock(&self.inner);
            if self.require_running(&inner).is_err() {
                return Err(super::deny_stop(403, "releases paused".into()));
            }
            inner
                .sessions
                .find_token(token)
                .map(|session| read(&inner, session))
        };
        found.ok_or_else(|| {
            self.audit_throttled(
                "proxy_deny",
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

fn ssh_key_infos(
    config: &config::TrustConfig,
    session: &Session,
    state: SessionState,
) -> Vec<SshKeyInfo> {
    if state != SessionState::Open || session.machine_id.is_some() || session.process_bound {
        return Vec::new();
    }
    config
        .vault(&session.vault)
        .map(|vault| {
            vault
                .ssh_keys
                .iter()
                .filter(|key| session.ssh_keys.contains(&key.name))
                .map(|key| SshKeyInfo {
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
                })
                .collect()
        })
        .unwrap_or_default()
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

pub(super) fn service_info(session: &Session, service: &config::Service) -> ServiceInfo {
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

/// The check route's answer for one decision. `boopie config test` reports
/// each case with this too.
pub(super) fn check_report<T>(
    verdict: Verdict<T>,
    why: Why,
    method: &str,
    host: &str,
    path: &str,
) -> CheckReport {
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
        rule_scope: why.scope.map(|scope| scope.as_str().to_string()),
        rule: why.rule,
        tools: why.tools,
        permission: why.permission,
        retry_after,
    }
}

fn describe(why: &Why, what: &str) -> String {
    let scope = why.scope.unwrap_or(config::RuleScope::Service);
    match (why.reason, &why.rule) {
        ("allow_rule", Some(rule)) => format!("allowed by {rule}"),
        ("approval_rule", Some(rule)) if scope == config::RuleScope::Service => {
            format!("rule {rule} needs approval")
        }
        ("approval_rule", Some(rule)) => format!("{} needs approval", scope.label(rule)),
        ("grant_approval", _) => "a session grant needs approval".to_string(),
        ("grant", _) => format!("{what} by a session grant"),
        ("step_up", _) => "passkey verification required".into(),
        ("two_person", _) => "two different approvers required".into(),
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
            machine_id: None,
            process_bound: false,
            spend: None,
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
